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

    auto expand_provider_views(std::string_view raw_kdl,ProviderKdlViews const& provider_outbounds_kdl)
        -> std::expected<std::string, std::string> {
        auto doc = glaze::read_kdl_document(raw_kdl);
        if (!doc) return std::unexpected(glaze::format_error(doc.error(), raw_kdl));
        std::erase_if(*doc, [](glaze::KdlNode const& n) {
            return n.name == "proxy-providers";
        });

        auto node_str = [](glaze::KdlValue const& v) -> std::string const* {
            return v.tag ? nullptr : std::get_if<std::string>(&v.data);
        };
        auto outbound_name = [&](glaze::KdlNode const& n) -> std::string {
            if (!n.tag && n.arguments.size() == 1)
                if (auto* s = node_str(n.arguments.front())) return *s;
            return {};
        };

        auto is_outbound_dial_default = [](std::string_view name) noexcept -> bool {
            return name == "auto-detect-interface" || name == "interface" || name == "mark" ||
                   name == "network-type" || name == "network-strategy";
        };
        std::set<std::string, std::less<>> libraries;
        std::set<std::string> static_outbounds;
        // Appending either missing block may reallocate the document.
        std::optional<std::size_t> outbounds_index, endpoints_index;
        auto scan_existing = [&](glaze::KdlNode const& n) {
            if (is_outbound_dial_default(n.name)) return;
            auto tag = outbound_name(n);
            if (!tag.empty()) static_outbounds.insert(tag);
            else if (n.name == "direct" || n.name == "block") static_outbounds.insert(n.name);
        };
        for (std::size_t i = 0; i < doc->size(); ++i) {
            auto const& top = (*doc)[i];
            if (top.name == "libraries") {
                for (auto const& entry : top.children) {
                    if (entry.name != "-") continue;
                    if (auto name = outbound_name(entry); !name.empty()) libraries.insert(std::move(name));
                }
            } else if (top.name == "outbounds") {
                if (!outbounds_index) outbounds_index = i;
                for (auto const& ch : top.children) scan_existing(ch);
            } else if (top.name == "endpoints") {
                if (!endpoints_index) endpoints_index = i;
                for (auto const& ch : top.children) scan_existing(ch);
            }
        }
        if (!outbounds_index) {
            outbounds_index = doc->size();
            doc->push_back(glaze::KdlNode{.name = "outbounds"});
        }

        std::map<std::string, std::size_t> provider_tag_counts;
        for (auto const& [pname, items] : provider_outbounds_kdl) {
            (void)pname;
            for (auto const& [tag, _] : items) ++provider_tag_counts[tag];
        }
        std::set<std::string> ambiguous_tags;
        for (auto const& [tag, count] : provider_tag_counts) {
            if (count > 1 && !static_outbounds.contains(tag)) ambiguous_tags.insert(tag);
        }
        std::set<std::string> reserved_tags = static_outbounds;
        for (auto const& [tag, count] : provider_tag_counts) {
            if (count == 1 && !static_outbounds.contains(tag)) reserved_tags.insert(tag);
        }

        std::map<std::string_view, std::vector<std::string>> provider_effective_tags;
        for (auto const& [pname, items] : provider_outbounds_kdl) {
            std::vector<std::string> eff_tags;
            eff_tags.reserve(items.size());
            std::map<std::string, std::string> local_rename;
            std::string prefix = detail::sanitize_tag(pname, "provider");
            for (auto const& [orig_tag, _] : items) {
                std::string eff;
                if (!static_outbounds.contains(orig_tag) && provider_tag_counts[orig_tag] == 1) {
                    eff = orig_tag;
                } else {
                    std::string stem = prefix + "-" + orig_tag;
                    if (stem.size() > 240) stem.resize(240);
                    eff = stem;
                    for (std::size_t n = 2; !reserved_tags.insert(eff).second; ++n)
                        eff = stem + "-" + std::to_string(n);
                    local_rename.try_emplace(orig_tag, eff);
                }
                eff_tags.push_back(std::move(eff));
            }
            for (std::size_t i = 0; i < items.size(); ++i) {
                auto const& [orig_tag, kdl] = items[i];
                auto const& eff_tag = eff_tags[i];
                auto sub = glaze::read_kdl_document(kdl);
                if (!sub || sub->empty()) return provider_error("internal error parsing provider outbound ", orig_tag);
                for (auto& ob : *sub) {
                    if (plugin_selector(ob.name) || contains_plugin_directive(ob) ||
                        libraries.contains(std::string_view(ob.name).substr(0, ob.name.find('.'))))
                        return provider_error("provider cannot install a plugin: ", orig_tag);
                    if (eff_tag != orig_tag && (ob.name == "outbound" || ob.name == "endpoint") && !ob.arguments.empty())
                        ob.arguments.front().data = eff_tag;
                    if (!local_rename.empty()) {
                        for (auto& ch : ob.children) {
                            if (ch.name == "detour" && ch.arguments.size() == 1) {
                                if (auto* ds = node_str(ch.arguments.front())) {
                                    if (auto rit = local_rename.find(*ds); rit != local_rename.end())
                                        ch.arguments.front().data = rit->second;
                                }
                            }
                        }
                    }
                    if (ob.name == "endpoint") {
                        if (!endpoints_index) {
                            endpoints_index = doc->size();
                            doc->push_back(glaze::KdlNode{.name = "endpoints"});
                        }
                        (*doc)[*endpoints_index].children.push_back(std::move(ob));
                    } else {
                        (*doc)[*outbounds_index].children.push_back(std::move(ob));
                    }
                }
            }
            provider_effective_tags.emplace(pname, std::move(eff_tags));
        }

        auto expand_group = [&](glaze::KdlNode& group) -> std::expected<void, std::string> {
            bool is_group = group.name == "selector" || group.name == "fallback" ||
                            group.name == "url-test" || group.name == "load-balance";
            if (!is_group && group.name == "outbound") {
                for (auto const& [k, v] : group.properties) {
                    if (k == "type") {
                        if (auto* ts = node_str(v); ts && (*ts == "selector" || *ts == "fallback" ||
                            *ts == "url-test" || *ts == "load-balance")) is_group = true;
                    }
                }
            }
            if (!is_group) return {};
            auto group_name = outbound_name(group);
            std::set<std::string> seen_members;
            std::set<std::string> from_use;
            std::vector<glaze::KdlNode> next_children;
            for (auto& c : group.children) {
                if (c.name == "member" || c.name == "members") {
                    std::vector<glaze::KdlValue> kept_args;
                    kept_args.reserve(c.arguments.size());
                    for (auto& a : c.arguments) {
                        if (auto* s = node_str(a)) {
                            if (ambiguous_tags.contains(*s))
                                return std::unexpected("ambiguous outbound tag '" + *s +
                                    "' defined by multiple proxy-providers; set tag-prefix or reference via use");
                            if (from_use.contains(*s)) continue;
                            seen_members.insert(*s);
                        }
                        kept_args.push_back(std::move(a));
                    }
                    if (!kept_args.empty()) {
                        c.arguments = std::move(kept_args);
                        next_children.push_back(std::move(c));
                    }
                } else if (c.name == "selected") {
                    if (c.arguments.size() == 1) {
                        if (auto* s = node_str(c.arguments.front()); s && ambiguous_tags.contains(*s))
                            return std::unexpected("ambiguous outbound tag '" + *s +
                                "' defined by multiple proxy-providers; set tag-prefix or reference via use");
                    }
                    next_children.push_back(std::move(c));
                } else if (c.name == "use") {
                    if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                        return provider_error("outbound group '", group_name, "' has invalid use directive");
                    for (auto const& a : c.arguments) {
                        auto* pn = node_str(a);
                        if (!pn || pn->empty())
                            return provider_error("outbound group '", group_name, "' has invalid use provider name");
                        auto it = provider_effective_tags.find(*pn);
                        if (it == provider_effective_tags.end())
                            return std::unexpected("outbound group '" + group_name + "' references unknown proxy-provider: " + *pn);
                        for (auto const& tag : it->second) {
                            if (seen_members.insert(tag).second) {
                                from_use.insert(tag);
                                next_children.push_back(glaze::KdlNode{
                                    .name = "member",
                                    .arguments = {glaze::KdlValue{tag, {}}}});
                            }
                        }
                    }
                } else {
                    next_children.push_back(std::move(c));
                }
            }
            group.children = std::move(next_children);
            return {};
        };

        for (auto& top : *doc) {
            if (top.name == "outbounds") {
                for (auto& ch : top.children)
                    if (auto ok = expand_group(ch); !ok) return std::unexpected(ok.error());
            }
        }
        auto written = glaze::write_kdl_document(*doc);
        if (!written) return provider_error("cannot serialize expanded KDL configuration");
        return *written;
    }
}
