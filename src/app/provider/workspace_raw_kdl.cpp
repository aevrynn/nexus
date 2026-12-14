// Sandboxed raw_kdl --host-override AST validator/merger.
module provider.workspace_compose;
import std;
import config;
import crypto;
import encoding.base64;
import encoding.hex;
import functional;
import glaze;
import platform.ip_address;
import provider.secret_file;
import :detail;

namespace provider::ws_detail {
    namespace {
        auto is_forbidden_local_file_key(std::string_view key) noexcept -> bool {
            return key.ends_with("-file") || key.ends_with("-dir") || key.ends_with("-directory") ||
                   key.ends_with("-root") || key.ends_with("-path") || key == "netns";
        }

        struct UntrustedCtx {
            bool in_ruleset = false;
            bool in_log = false;
            bool in_control = false;
            bool in_state = false;
            bool in_servers = false;
            bool in_proxy_providers = false;
        };

        auto check_untrusted_node(glaze::KdlNode const& node, UntrustedCtx ctx)
            -> std::expected<void, std::string> {
            auto const& nm = node.name;
            if (nm == "services" || nm == "certificate-providers")
                return std::unexpected("sandbox rejected untrusted privileged block: " + nm);
            if (is_forbidden_local_file_key(nm))
                return std::unexpected("sandbox rejected untrusted local host path directive: " + nm);
            for (auto const& [k, _] : node.properties) {
                if (is_forbidden_local_file_key(k))
                    return std::unexpected("sandbox rejected untrusted local host path property: " + k);
            }

            UntrustedCtx next = ctx;
            if (nm == "rulesets" || nm == "rule-sets" || nm == "rule-set") next.in_ruleset = true;
            if (nm == "log") next.in_log = true;
            if (nm == "control") next.in_control = true;
            if (nm == "state") next.in_state = true;
            if (nm == "servers") next.in_servers = true;
            if (nm == "proxy-providers") next.in_proxy_providers = true;

            if (next.in_ruleset) {
                if (nm == "path")
                    return std::unexpected("sandbox rejected untrusted rule-set path directive");
                for (auto const& [k, v] : node.properties) {
                    if (k == "path")
                        return std::unexpected("sandbox rejected untrusted rule-set path= directive");
                    if (k == "type") {
                        if (auto* s = std::get_if<std::string>(&v.data); s && lower_ascii(*s) == "local")
                            return std::unexpected("sandbox rejected untrusted local rule-set type=\"local\"");
                    }
                }
                if (nm == "type" && !node.arguments.empty()) {
                    if (auto* s = std::get_if<std::string>(&node.arguments.front().data); s && lower_ascii(*s) == "local")
                        return std::unexpected("sandbox rejected untrusted local rule-set type \"local\"");
                }
            }

            if (next.in_log) {
                if (nm == "file" || nm == "path")
                    return std::unexpected("sandbox rejected untrusted log " + nm + " directive");
                for (auto const& [k, _] : node.properties) {
                    if (k == "file" || k == "path")
                        return std::unexpected("sandbox rejected untrusted log " + k + "= directive");
                }
                if (nm == "sink" && !node.arguments.empty()) {
                    if (auto* s = std::get_if<std::string>(&node.arguments.front().data); s && lower_ascii(*s) == "file")
                        return std::unexpected("sandbox rejected untrusted log sink \"file\" directive");
                }
            }

            if (next.in_control) {
                constexpr std::array<std::string_view, 5> kBadCtrl{
                    "socket", "http-listen", "dashboard-root", "selector-state-directory", "cors-allow-origin"
                };
                if (std::ranges::contains(kBadCtrl, nm))
                    return std::unexpected("sandbox rejected untrusted control " + nm + " directive");
                for (auto const& [k, _] : node.properties) {
                    if (std::ranges::contains(kBadCtrl, k))
                        return std::unexpected("sandbox rejected untrusted control " + k + "= directive");
                }
            }

            if (next.in_state) {
                if (nm == "directory" || nm == "cache-directory")
                    return std::unexpected("sandbox rejected untrusted state " + nm + " directive");
                for (auto const& [k, _] : node.properties) {
                    if (k == "directory" || k == "cache-directory")
                        return std::unexpected("sandbox rejected untrusted state " + k + "= directive");
                }
            }

            if (next.in_servers || nm == "server" || nm == "hosts") {
                if (nm == "file")
                    return std::unexpected("sandbox rejected untrusted hosts file directive");
                for (auto const& [k, _] : node.properties) {
                    if (k == "file")
                        return std::unexpected("sandbox rejected untrusted hosts file= directive");
                }
            }

            if (next.in_proxy_providers) {
                if (nm == "file" || nm == "path" || nm == "cache-dir")
                    return std::unexpected("sandbox rejected untrusted proxy-providers " + nm + " directive");
                for (auto const& [k, v] : node.properties) {
                    if (k == "path" || k == "cache-dir" || k == "file")
                        return std::unexpected("sandbox rejected untrusted proxy-providers " + k + "= directive");
                    if (k == "type") {
                        if (auto* s = std::get_if<std::string>(&v.data); s && lower_ascii(*s) == "file")
                            return std::unexpected("sandbox rejected untrusted local file proxy-provider");
                    }
                }
                if (nm == "type" && !node.arguments.empty()) {
                    if (auto* s = std::get_if<std::string>(&node.arguments.front().data); s && lower_ascii(*s) == "file")
                        return std::unexpected("sandbox rejected untrusted local file proxy-provider");
                }
            }

            for (auto const& ch : node.children) {
                if (auto ok = check_untrusted_node(ch, next); !ok) return ok;
            }
            return {};
        }
    }

    auto validate_untrusted_raw_kdl(std::string_view raw_kdl) -> std::expected<void, std::string> {
        if (raw_kdl.size() > kMaxWorkspaceJsonBytes)
            return std::unexpected("raw_kdl exceeds 8 MiB limit");
        auto doc = glaze::read_kdl<glaze::KdlDocument>(raw_kdl);
        if (!doc) return std::unexpected("raw_kdl has invalid KDL syntax");
        for (auto const& node : *doc) {
            if (auto ok = check_untrusted_node(node, {}); !ok) return ok;
        }
        return {};
    }

    auto compose_raw_kdl_with_host_override(ComposeContext& ctx, std::string_view raw_kdl,
                                            bool untrusted, bool override_dns)
        -> std::expected<std::string, std::string> {
        if (raw_kdl.size() > kMaxWorkspaceJsonBytes)
            return std::unexpected("raw_kdl exceeds 8 MiB limit");
        auto base_doc = glaze::read_kdl<glaze::KdlDocument>(raw_kdl);
        if (!base_doc) return std::unexpected("raw_kdl has invalid KDL syntax");

        if (untrusted) {
            for (auto const& node : *base_doc) {
                if (auto ok = check_untrusted_node(node, {}); !ok) return std::unexpected(ok.error());
            }
            std::erase_if(*base_doc, [](auto const& n) {
                return n.name == "services" || n.name == "certificate-providers" ||
                       n.name == "control" || n.name == "state" || n.name == "log";
            });
        }

        auto upsert = [&](std::string_view kdl_snippet, std::string_view name) {
            auto sub = glaze::read_kdl<glaze::KdlDocument>(kdl_snippet);
            if (!sub || sub->empty()) return;
            auto it = std::ranges::find(*base_doc, name, &glaze::KdlNode::name);
            if (it != base_doc->end()) {
                *it = std::move(sub->front());
                base_doc->erase(std::remove_if(std::next(it), base_doc->end(),
                    [&](auto const& n) { return n.name == name; }), base_doc->end());
            } else {
                base_doc->push_back(std::move(sub->front()));
            }
        };

        auto const& h = ctx.host;
        // 1. workers
        if (!h.workers_spec.empty()) {
            std::string w = "workers " + kdl_quote(h.workers_spec);
            if (h.workers_max >= 1) w += " max=" + std::to_string(h.workers_max);
            upsert(w + "\n", "workers");
        } else if (h.workers >= 1) {
            upsert("workers " + std::to_string(h.workers) + "\n", "workers");
        }
        // 2. certificate
        if (!h.ca_file.empty()) {
            upsert("certificate {\n  ca-file " + kdl_quote(h.ca_file) + "\n}\n", "certificate");
        } else if (!ctx.resolved_ca_file.empty()) {
            upsert("certificate {\n  store \"system\"\n}\n", "certificate");
        }
        // 3. control
        if (!h.control_socket.empty() || !h.control_http_listen.empty()) {
            std::string c = "control";
            if (!h.control_socket.empty()) c += " socket=" + kdl_quote(h.control_socket);
            if (!h.control_http_listen.empty()) c += " http-listen=" + kdl_quote(h.control_http_listen) + " metrics=#true";
            if (!h.control_bearer_file.empty() && !h.control_http_listen.empty())
                c += " bearer-token-file=" + kdl_quote(h.control_bearer_file);
            upsert(c + "\n", "control");
        }
        // 4. state
        if ((!h.state_dir.empty() && is_host_absolute_path(h.state_dir)) || (!h.cache_dir.empty() && is_host_absolute_path(h.cache_dir))) {
            std::string s = "state {\n";
            if (!h.state_dir.empty() && is_host_absolute_path(h.state_dir)) s += "  directory " + kdl_quote(h.state_dir) + "\n";
            if (!h.cache_dir.empty() && is_host_absolute_path(h.cache_dir)) s += "  cache-directory " + kdl_quote(h.cache_dir) + "\n";
            upsert(s + "}\n", "state");
        }
        // 5. log
        if (!h.log_level.empty() || !h.log_file.empty()) {
            auto lvl = lower_ascii(h.log_level);
            if (lvl != "trace" && lvl != "debug" && lvl != "info" && lvl != "warn" && lvl != "error" && lvl != "off") lvl = "info";
            std::string l = "log {\n  level " + kdl_quote(lvl) + "\n";
            if (!h.log_file.empty() && is_host_absolute_path(h.log_file)) l += "  sink \"file\" path=" + kdl_quote(h.log_file) + "\n";
            upsert(l + "}\n", "log");
        }
        // 6. optional dns override (must run BEFORE inbounds so ctx.fake_ip_active is accurate!)
        if (override_dns) {
            std::ostringstream dns_os;
            bool dns_remote = false;
            WorkspaceRoutingScheme empty_scheme{.id = "raw", .default_target = "direct"};
            if (auto ok = emit_dns_block(ctx, empty_scheme, "direct", dns_os, dns_remote); !ok)
                return std::unexpected(ok.error());
            if (!dns_os.str().empty()) upsert(dns_os.str(), "dns");
        }
        // 7. inbounds
        std::ostringstream in_os;
        if (auto ok = emit_host_inbounds(ctx, in_os); !ok) return std::unexpected(ok.error());
        upsert(in_os.str(), "inbounds");

        auto written = glaze::write_kdl(*base_doc);
        if (!written) return std::unexpected("failed to serialize host-overridden raw_kdl");
        return std::move(*written);
    }
}

namespace provider {
    using namespace ws_detail;

    auto compose_raw_kdl_override(std::string_view raw_kdl, std::string_view host_json,
                                  WorkspaceComposeOptions const& opts, std::string_view dns_workspace_json)
        -> WorkspaceComposeResult {
        WorkspaceComposeResult res{};
        if (host_json.size() > kMaxWorkspaceJsonBytes) { res.errors.push_back("host.json exceeds 8 MiB limit"); return res; }
        HostConfig host{.schema_version = 0};
        if (auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(host, host_json)) {
            res.errors.push_back("invalid host.json: " + format_json_error(
                static_cast<std::uint32_t>(err.ec), err.count, err.custom_error_message, host_json));
            return res;
        }
        if (host.schema_version != 2) {
            res.errors.push_back(std::format(
                "unsupported host schema_version {} (only schema_version 2 is supported)", host.schema_version));
            return res;
        }
        if (!host.workers_spec.empty() && !config::validate_workers_spec(host.workers_spec)) {
            res.errors.push_back("invalid host workers_spec: " + host.workers_spec);
            return res;
        }
        Workspace ws{};
        if (!dns_workspace_json.empty()) {
            auto loaded = load_workspace_v2(dns_workspace_json);
            if (!loaded) { res.errors.push_back(loaded.error()); return res; }
            ws = std::move(*loaded);
        }
        ComposeContext ctx{ws, host, opts};
        ctx.resolved_ca_file = !host.ca_file.empty() ? host.ca_file : system_ca_path();
        auto fail = [&](std::string msg) {
            ctx.rollback_secrets();
            res.warnings = std::move(ctx.warnings);
            res.diagnostics = std::move(ctx.diagnostics);
            res.errors.push_back(std::move(msg));
            return res;
        };
        auto overridden = compose_raw_kdl_with_host_override(ctx, raw_kdl, opts.untrusted_raw_kdl, opts.override_dns);
        if (!overridden) return fail(overridden.error());
        auto validated = config::parse_kdl(*overridden);
        if (!validated) return fail("KDL validation failed: " + validated.error());
        res.ok = true;
        res.warnings = std::move(ctx.warnings);
        res.diagnostics = std::move(ctx.diagnostics);
        res.secret_files = std::move(ctx.secret_files);
        res.kdl = std::move(*overridden);
        return res;
    }
}

namespace provider::ws_detail {
    namespace {
        constexpr std::size_t kMaxSingleSyncSecretBytes = 1024u * 1024u;
        constexpr std::size_t kMaxTotalSyncSecretBytes = 4u * 1024u * 1024u;
        constexpr std::size_t kMaxSyncSecretCount = 256u;
        constexpr std::string_view kSyncSecretPrefix = "nexus-sync-secret://";

        auto managed_secret_ext(std::string_view fname) noexcept -> std::string_view {
            if (fname.ends_with(".secret")) return ".secret";
            if (fname.ends_with(".pem")) return ".pem";
            if (fname.ends_with(".ech")) return ".ech";
            return {};
        }

        auto valid_bundled_secret_key(std::string_view key) noexcept -> bool {
            if (key.empty() || key.size() > 128u || key == "." || key == ".." || managed_secret_ext(key).empty())
                return false;
            return std::ranges::all_of(key, [](unsigned char c) noexcept {
                return std::isalnum(c) || c == '-' || c == '_' || c == '.';
            });
        }

        auto lexical_relative_under(std::filesystem::path const& base_dir, std::filesystem::path const& target)
            -> std::optional<std::filesystem::path> {
            std::vector<std::filesystem::path> bp, tp;
            for (auto const& c : base_dir) { if (c.empty() || c == ".") continue; if (c == "..") return std::nullopt; bp.push_back(c); }
            for (auto const& c : target) { if (c.empty() || c == ".") continue; if (c == "..") return std::nullopt; tp.push_back(c); }
            if (bp.empty() || tp.size() <= bp.size()) return std::nullopt;
            for (std::size_t i = 0; i < bp.size(); ++i) if (tp[i] != bp[i]) return std::nullopt;
            std::filesystem::path rel;
            for (std::size_t i = bp.size(); i < tp.size(); ++i) rel /= tp[i];
            return rel;
        }

        auto walk_kdl_file_refs(glaze::KdlNode& node,
            functional::function_ref<std::expected<bool, std::string>(std::string&)> visit)
            -> std::expected<bool, std::string> {
            bool mod = false;
            if (node.name.ends_with("-file") && !node.arguments.empty())
                if (auto* s = std::get_if<std::string>(&node.arguments.front().data)) {
                    auto r = visit(*s); if (!r) return std::unexpected(r.error()); mod = mod || *r;
                }
            for (auto& [k, v] : node.properties)
                if (k.ends_with("-file"))
                    if (auto* s = std::get_if<std::string>(&v.data)) {
                        auto r = visit(*s); if (!r) return std::unexpected(r.error()); mod = mod || *r;
                    }
            for (auto& ch : node.children) {
                auto r = walk_kdl_file_refs(ch, visit); if (!r) return std::unexpected(r.error()); mod = mod || *r;
            }
            return mod;
        }
    }

    auto bundle_custom_kdl_secrets(
        Workspace& ws, std::string_view secrets_dir,
        std::map<std::string, std::string>& bundled_secrets,
        std::vector<std::string>& warnings) -> std::expected<void, std::string> {
        std::optional<std::filesystem::path> abs_base;
        if (!secrets_dir.empty()) {
            auto base_r = resolve_secrets_dir_lexical(secrets_dir);
            if (!base_r) return std::unexpected(base_r.error());
            abs_base = std::move(*base_r);
        }
        std::size_t total_bytes = 0;
        for (auto& ob : ws.outbounds) {
            if (ob.kind != "custom_kdl" || ob.custom_kdl.empty()) continue;
            auto doc = glaze::read_kdl<glaze::KdlDocument>(ob.custom_kdl);
            if (!doc) continue;
            bool changed = false;
            auto visit = [&](std::string& ref) -> std::expected<bool, std::string> {
                if (ref.starts_with(kSyncSecretPrefix))
                    return std::unexpected("unexpected unresolved sync-secret token in custom_kdl on '" + ob.id + "'");
                if (!is_host_absolute_path(ref)) return false;
                std::filesystem::path target_p(ref);
                auto ext = managed_secret_ext(target_p.filename().string());
                if (ext.empty()) return false;
                if (!abs_base) {
                    warnings.push_back("custom_kdl on '" + ob.id + "' references managed secret '" +
                                       ref + "' which cannot be bundled without secrets_dir");
                    return false;
                }
                auto rel = lexical_relative_under(*abs_base, target_p);
                if (!rel) return false;
                auto content = read_safe_secret_file(*abs_base, *rel, kMaxSingleSyncSecretBytes);
                if (!content)
                    return std::unexpected("cannot bundle managed secret '" + ref + "' on '" + ob.id + "': " + content.error());
                struct Wipe { std::string& s; ~Wipe() { if (!s.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.data()), s.size()}); } } w{*content};
                auto d = crypto::digest(crypto::Hash::sha256, std::span<std::uint8_t const>(
                    reinterpret_cast<std::uint8_t const*>(content->data()), content->size()));
                if (!d || d->size() < 16u) return std::unexpected("SHA-256 digest failed");
                std::string key = "sec-" + encoding::hex_encode(std::span<std::uint8_t const>(d->data(), 16u)) + std::string(ext);
                if (!bundled_secrets.contains(key)) {
                    if (bundled_secrets.size() >= kMaxSyncSecretCount || total_bytes + content->size() > kMaxTotalSyncSecretBytes)
                        return std::unexpected("bundled custom_kdl secrets exceed sync size or count limit");
                    total_bytes += content->size();
                    bundled_secrets.emplace(key, encoding::encode_base64(
                        std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(content->data()), content->size()),
                        false, true));
                }
                ref = std::string(kSyncSecretPrefix) + key;
                return true;
            };
            for (auto& node : *doc) {
                auto r = walk_kdl_file_refs(node, visit);
                if (!r) return std::unexpected(r.error());
                changed = changed || *r;
            }
            if (changed) {
                auto rewritten = glaze::write_kdl(*doc);
                if (!rewritten) return std::unexpected("failed to rewrite custom_kdl on '" + ob.id + "'");
                ob.custom_kdl = std::move(*rewritten);
            }
        }
        return {};
    }

    auto restore_custom_kdl_secrets(
        Workspace& ws, std::map<std::string, std::string> const& bundled_secrets,
        std::string_view secrets_dir, std::vector<std::string>& restored_paths,
        bool dry_run, PendingSyncSecretBatch* deferred) -> std::expected<void, std::string> {
        bool any_token = std::ranges::any_of(ws.outbounds, [](auto const& ob) {
            return ob.kind == "custom_kdl" && ob.custom_kdl.contains(kSyncSecretPrefix);
        });
        if (bundled_secrets.empty() && !any_token) return {};
        if (bundled_secrets.size() > kMaxSyncSecretCount)
            return std::unexpected("sync envelope exceeds maximum bundled secret count");
        if (secrets_dir.empty())
            return std::unexpected("sync envelope contains bundled custom_kdl secrets; destination secrets_dir is required");
        auto abs_dest_r = resolve_secrets_dir_lexical(secrets_dir);
        if (!abs_dest_r) return std::unexpected(abs_dest_r.error());
        auto const& abs_dest = *abs_dest_r;

        struct DecodedSecret { std::string key, dest_path, raw; };
        std::vector<DecodedSecret> decoded;
        decoded.reserve(bundled_secrets.size());
        struct WipeAll {
            std::vector<DecodedSecret>& v;
            ~WipeAll() { for (auto& d : v) if (!d.raw.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(d.raw.data()), d.raw.size()}); }
        } wipe_decoded{decoded};

        std::size_t total_bytes = 0;
        std::unordered_map<std::string, std::string> key_to_dest;
        for (auto const& [key, b64] : bundled_secrets) {
            if (!valid_bundled_secret_key(key))
                return std::unexpected("invalid bundled secret key in sync envelope: " + key);
            std::vector<std::uint8_t> raw_bytes;
            struct WipeB { std::vector<std::uint8_t>& b; ~WipeB() { crypto::cleanse(b); } } wb{raw_bytes};
            if (!encoding::decode_base64_strict(b64, raw_bytes))
                return std::unexpected("invalid base64 payload for bundled secret: " + key);
            if (raw_bytes.size() > kMaxSingleSyncSecretBytes || total_bytes + raw_bytes.size() > kMaxTotalSyncSecretBytes)
                return std::unexpected("bundled secret payload exceeds sync size limit");
            total_bytes += raw_bytes.size();
            auto dest = (abs_dest / key).string();
            if (!is_host_absolute_path(dest))
                return std::unexpected("destination secret path is not host-absolute: " + dest);
            key_to_dest.emplace(key, dest);
            decoded.push_back({key, std::move(dest), std::string(reinterpret_cast<char const*>(raw_bytes.data()), raw_bytes.size())});
        }

        std::vector<std::pair<std::size_t, std::string>> rewritten_kdl;
        for (std::size_t i = 0; i < ws.outbounds.size(); ++i) {
            auto const& ob = ws.outbounds[i];
            if (ob.kind != "custom_kdl" || !ob.custom_kdl.contains(kSyncSecretPrefix)) continue;
            auto doc = glaze::read_kdl<glaze::KdlDocument>(ob.custom_kdl);
            if (!doc) return std::unexpected("invalid custom_kdl in sync envelope on '" + ob.id + "'");
            bool changed = false;
            auto visit = [&](std::string& ref) -> std::expected<bool, std::string> {
                if (!ref.starts_with(kSyncSecretPrefix)) return false;
                auto key = ref.substr(kSyncSecretPrefix.size());
                auto it = key_to_dest.find(key);
                if (it == key_to_dest.end())
                    return std::unexpected("custom_kdl on '" + ob.id + "' references missing bundled secret '" + key + "'");
                ref = it->second;
                return true;
            };
            for (auto& node : *doc) {
                auto r = walk_kdl_file_refs(node, visit);
                if (!r) return std::unexpected(r.error());
                changed = changed || *r;
            }
            if (!changed)
                return std::unexpected("custom_kdl on '" + ob.id + "' contains unresolved sync-secret reference");
            auto out_kdl = glaze::write_kdl(*doc);
            if (!out_kdl) return std::unexpected("failed to serialize restored custom_kdl on '" + ob.id + "'");
            if (out_kdl->contains(kSyncSecretPrefix))
                return std::unexpected("custom_kdl on '" + ob.id + "' retains unresolved sync-secret token");
            rewritten_kdl.emplace_back(i, std::move(*out_kdl));
        }
        restored_paths.reserve(restored_paths.size() + decoded.size());
        for (auto const& d : decoded) restored_paths.push_back(d.dest_path);
        if (!dry_run) {
            if (deferred) {
                deferred->dir = abs_dest;
                deferred->items.reserve(decoded.size());
                for (auto& d : decoded) deferred->items.push_back({std::move(d.key), std::move(d.raw), std::move(d.dest_path)});
            } else {
                std::vector<SecretFileWrite> writes;
                writes.reserve(decoded.size());
                for (auto const& d : decoded) writes.push_back({d.key, d.raw, d.dest_path});
                if (auto ok = write_secret_files_batch(abs_dest, writes); !ok) return std::unexpected(ok.error());
            }
        }
        for (auto& [idx, kdl] : rewritten_kdl) ws.outbounds[idx].custom_kdl = std::move(kdl);
        return {};
    }
}
