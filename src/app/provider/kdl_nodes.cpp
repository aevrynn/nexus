module provider;
import std;
import crypto;
import encoding.hex;
import glaze;
import provider.import_policy;
import provider.workspace_json;
import provider.kdl_escape;
import provider.secret_file;
import provider.node_convert;
import :detail;

namespace provider {
    namespace detail {
        auto stage_provider_secret(ConvertOptions const& opts,
            std::set<std::string> const& committed_secrets, std::set<std::string>& pending_secrets,
            std::vector<StagedSecret>& staged, std::string_view hint, std::string_view content)
            -> std::expected<std::string, std::string> {
            std::string clean = sanitize_tag(hint, "secret");
            if (opts.inline_placeholders || opts.secrets_dir.empty()) {
                std::string unique = clean;
                for (std::size_t n = 2; committed_secrets.contains(unique) || pending_secrets.contains(unique); ++n)
                    unique = clean + "-" + std::to_string(n);
                pending_secrets.insert(unique);
                auto path = "/etc/nexus/secrets/" + unique + ".secret";
                staged.push_back({std::move(unique), path, {}});
                return path;
            }
            if (clean.size() > 32u) clean.resize(32u);
            auto digest = crypto::digest(crypto::Hash::sha256, std::span<std::uint8_t const>(
                reinterpret_cast<std::uint8_t const*>(content.data()), content.size()));
            if (!digest || digest->size() < 16u)
                return provider_error("SHA-256 digest failed for provider secret");
            std::string unique = clean + "-" + encoding::hex_encode(std::span<std::uint8_t const>(digest->data(), 16u));

            auto dir_r = resolve_secrets_dir_lexical(opts.secrets_dir);
            if (!dir_r) return std::unexpected(dir_r.error());
            auto path = (*dir_r / (unique + ".secret")).string();
            if (!is_host_absolute_path(path))
                return provider_error("resolved secret path is not absolute: ", path);
            for (auto const& existing : staged) {
                if (existing.unique == unique) {
                    if (existing.content != content)
                        return provider_error("content-addressed secret collision for: ", path);
                    return existing.path;
                }
            }
            pending_secrets.insert(unique);
            staged.push_back({std::move(unique), path, std::string(content)});
            return path;
        }

        auto commit_provider_secrets(ConvertOptions const& opts,
            std::set<std::string>& committed_secrets, std::vector<StagedSecret> const& staged,
            std::vector<std::string>* written_paths)
            -> std::expected<void, std::string> {
            if (staged.empty()) return {};
            if (opts.inline_placeholders || opts.secrets_dir.empty()) {
                for (auto const& s : staged) committed_secrets.insert(s.unique);
                return {};
            }
            auto dir_r = resolve_secrets_dir_lexical(opts.secrets_dir);
            if (!dir_r) return std::unexpected(dir_r.error());
            std::vector<SecretFileWrite> writes;
            writes.reserve(staged.size());
            for (auto const& s : staged) writes.push_back({s.unique + ".secret", s.content, s.path});
            if (auto ok = write_secret_files_batch(*dir_r, writes); !ok) return std::unexpected(ok.error());
            for (auto const& s : staged) {
                committed_secrets.insert(s.unique);
                if (written_paths) written_paths->push_back(s.path);
            }
            return {};
        }
    }

    auto visit_converted_nodes(std::string_view input, ConvertOptions const& opts, ConvertedNodeSink emit)
        -> std::expected<std::vector<std::string>, std::string> {
        auto parsed = parse_subscription(input, opts.format, opts.allow_external_files);
        if (!parsed) return std::unexpected(parsed.error());
        if (!parsed->tailscale_exits.empty())
            return std::unexpected("Tailscale exit references require a full configuration or workspace import");
        auto doc = std::move(*parsed);
        if (auto ok = apply_filter(doc.proxies, opts.filter); !ok) return std::unexpected(ok.error());
        if (doc.proxies.empty()) return provider_error("no matching proxies after filtering");

        // A node is returned outside its enclosing outbounds/endpoints block.
        auto dedent_two = [](std::string& kdl) {
            std::size_t written = 0;
            for (std::size_t pos = 0; pos < kdl.size();) {
                auto nl = kdl.find('\n', pos);
                auto end = nl == kdl.npos ? kdl.size() : nl + 1;
                if (std::string_view(kdl).substr(pos).starts_with("  ")) pos += 2;
                if (written != pos) std::char_traits<char>::move(kdl.data() + written, kdl.data() + pos, end - pos);
                written += end - pos;
                pos = end;
            }
            kdl.resize(written);
        };

        std::set<std::string> used_secrets;
        auto const& fallback_ca = !opts.ca_file.empty() ? opts.ca_file : opts.filter.ca_file;
        ConvertOptions const placeholders{.inline_placeholders = true};
        std::size_t emitted = 0;
        bool any_insecure = false;
        for (auto const& p : doc.proxies) {
            if (p.skip_cert_verify) any_insecure = true;
            // Decide structured vs custom_kdl BEFORE writing files to secrets_dir so structured-only
            // imports never leave unused duplicate secret files on disk (and honor fallback --ca-file).
            bool structured = can_emit_lossless_structured_node(p, fallback_ca);
            auto const& node_opts = structured ? placeholders : opts;
            std::set<std::string> pending_secrets;
            std::vector<detail::StagedSecret> staged_secrets;
            SecretWriter writer = [&](std::string_view hint, std::string_view content) -> std::expected<std::string, std::string> {
                return detail::stage_provider_secret(node_opts, used_secrets, pending_secrets, staged_secrets, hint, content);
            };
            auto kdl = emit_outbound_kdl(p, writer, fallback_ca);
            if (!kdl) {
                doc.warnings.push_back(kdl.error());
                continue;
            }
            std::vector<std::string> node_secrets;
            if (!structured) {
                if (auto committed = detail::commit_provider_secrets(opts, used_secrets, staged_secrets, &node_secrets); !committed) {
                    doc.warnings.push_back(committed.error());
                    continue;
                }
            }
            dedent_two(*kdl);
            emit(p, structured, std::move(*kdl), node_secrets);
            ++emitted;
        }
        if (emitted == 0 && !doc.warnings.empty())
            return provider_error("no valid proxies could be emitted: ", doc.warnings.back());
        if (emitted == 0) return provider_error("no valid proxies could be emitted");
        if (any_insecure)
            doc.warnings.push_back("upstream skip-cert-verify/insecure was upgraded to verified TLS (specify --ca-file or trust system CAs)");
        return std::move(doc.warnings);
    }

    auto convert_config_to_nodes_json(std::string_view input, ConvertOptions const& opts)
        -> std::expected<std::pair<std::string, std::vector<std::string>>, std::string> {
        std::string json = "{\"nodes\":[";
        bool first = true;
        auto append = [&](ParsedProxy const& p, bool structured, std::string&& standalone,
                          std::span<std::string const> node_secrets) {
            if (!std::exchange(first, false)) json.push_back(',');
            std::string_view primary_secret = node_secrets.empty() ? std::string_view{} : std::string_view(node_secrets.front());
            std::string_view disp = p.display_name.empty() ? std::string_view(p.tag) : std::string_view(p.display_name);
            json += "{\"tag\":";
            json += detail::json_escape(p.tag);
            json += ",\"display_name\":";
            json += detail::json_escape(disp);
            json += ",\"kind\":";
            json += structured ? "\"protocol\"" : "\"custom_kdl\"";
            json += ",\"protocol\":";
            json += detail::json_escape(detail::protocol_kdl_name(p.protocol));
            json += ",\"host\":";
            json += detail::json_escape(p.host);
            json += ",\"port\":";
            json += std::to_string(p.port);
            json += ",\"secret_file\":";
            json += detail::json_escape(primary_secret);
            json += ",\"secret_files\":[";
            for (std::size_t i = 0; i < node_secrets.size(); ++i) {
                if (i) json.push_back(',');
                json += detail::json_escape(node_secrets[i]);
            }
            json += "],\"kdl\":";
            json += detail::json_escape(standalone);
            if (structured) {
                auto const ws_node = convert_parsed_proxy_to_workspace_node(p);
                if (auto node_json = write_workspace_json(ws_node); node_json) {
                    json += ",\"node\":";
                    sanitize_json_payload(*node_json);
                    json += *node_json;
                }
            }
            json.push_back('}');
        };
        auto warnings = visit_converted_nodes(input, opts, append);
        if (!warnings) return std::unexpected(std::move(warnings.error()));
        json += "]}\n";
        return std::pair{std::move(json), std::move(*warnings)};
    }
}
