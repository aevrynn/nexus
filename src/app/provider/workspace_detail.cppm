// Internal helpers & shared state for Workspace v2 compiler, matcher, share & sync.
module provider.workspace_compose:detail;
import std;
import glaze;
import provider.import_policy;
import crypto;
import encoding.base64;
import encoding.hex;
import encoding.json;
import platform.ip_address;
import provider.kdl_escape;
import provider.secret_file;
import provider.types;
import provider.workspace_types;

namespace provider::ws_detail {
    inline constexpr std::size_t kMaxWorkspaceJsonBytes = 8u * 1024u * 1024u;

    inline auto trim(std::string_view s) noexcept -> std::string_view {
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
        while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
        return s;
    }

    inline auto lower_ascii(std::string_view s) -> std::string {
        std::string out(s);
        for (char& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        return out;
    }

    inline auto valid_ws_early_header(std::string_view name) -> bool {
        if (name.empty() || name.size() > 128) return false;
        for (char c : name)
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                  std::string_view("!#$%&'*+-.^_`|~").contains(c))) return false;
        auto l = lower_ascii(name);
        constexpr std::array<std::string_view, 12> kBad{"host", "connection", "upgrade", "content-length",
            "transfer-encoding", "expect", "trailer", "proxy-connection", "sec-websocket-key",
            "sec-websocket-version", "sec-websocket-accept", "sec-websocket-extensions"};
        return !std::ranges::contains(kBad, std::string_view(l));
    }

    inline auto sanitize_display_label(std::string_view s) -> std::string {
        std::string out;
        out.reserve(std::min<std::size_t>(s.size(), 512u));
        for (unsigned char c : s) {
            if (c < 0x20u || c == 0x7fu) continue;
            if (out.size() >= 512u) break;
            out.push_back(static_cast<char>(c));
        }
        return sanitize_utf8_text(out);
    }

    inline auto json_quote(std::string_view s) -> std::string {
        return encoding::json_quote(s);
    }

    inline auto is_valid_utf8(std::string_view s) noexcept -> bool {
        auto cont = [](unsigned char b) noexcept { return (b & 0xC0u) == 0x80u; };
        for (std::size_t i = 0; i < s.size();) {
            auto c = static_cast<unsigned char>(s[i]);
            if (c < 0x80u) { ++i; continue; }
            if (c >= 0xC2u && c <= 0xDFu && i + 1 < s.size() && cont(static_cast<unsigned char>(s[i + 1]))) { i += 2; continue; }
            if (c >= 0xE0u && c <= 0xEFu && i + 2 < s.size()) {
                auto b1 = static_cast<unsigned char>(s[i + 1]), b2 = static_cast<unsigned char>(s[i + 2]);
                if (cont(b1) && cont(b2) && !(c == 0xE0u && b1 < 0xA0u) && !(c == 0xEDu && b1 >= 0xA0u)) { i += 3; continue; }
                return false;
            }
            if (c >= 0xF0u && c <= 0xF4u && i + 3 < s.size()) {
                auto b1 = static_cast<unsigned char>(s[i + 1]), b2 = static_cast<unsigned char>(s[i + 2]), b3 = static_cast<unsigned char>(s[i + 3]);
                if (cont(b1) && cont(b2) && cont(b3) && !(c == 0xF0u && b1 < 0x90u) && !(c == 0xF4u && b1 >= 0x90u)) { i += 4; continue; }
                return false;
            }
            return false;
        }
        return true;
    }

    inline auto append_json_string_array(std::string& out, std::vector<std::string> const& items) -> void {
        out.push_back('[');
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (i) out.push_back(',');
            out += json_quote(items[i]);
        }
        out.push_back(']');
    }

    inline auto append_json_diagnostics(std::string& out, std::vector<WorkspaceDiagnostic> const& items) -> void {
        out.push_back('[');
        for (std::size_t i = 0; i < items.size(); ++i) {
            if (i) out.push_back(',');
            out += "{\"code\":"; out += json_quote(items[i].code);
            out += ",\"entity_id\":"; out += json_quote(items[i].entity_id);
            out += ",\"message\":"; out += json_quote(items[i].message);
            out.push_back('}');
        }
        out.push_back(']');
    }

    inline auto format_json_error(std::uint32_t code, std::size_t byte_offset,
                                  std::string_view custom_msg, std::string_view input) -> std::string {
        std::size_t pos = std::min(byte_offset, input.size());
        std::size_t line = 1, col = 1;
        for (std::size_t i = 0; i < pos; ++i) {
            if (input[i] == '\n') { ++line; col = 1; }
            else ++col;
        }
        if (!custom_msg.empty())
            return std::format("JSON parse error (code {}): {} at line {}, column {}", code, custom_msg, line, col);
        return std::format("JSON parse error (code {}) at line {}, column {}", code, line, col);
    }

    inline auto sha256_hex_16(std::string_view input) -> std::string {
        auto span = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(input.data()), input.size());
        if (auto d = crypto::digest(crypto::Hash::sha256, span); d && d->size() >= 8u)
            return encoding::hex_encode(std::span<std::uint8_t const>(d->data(), 8u));
        return "0000000000000000";
    }

    inline auto is_valid_hostname(std::string_view name) noexcept -> bool {
        if (name.empty() || name.size() > 253) return false;
        std::size_t start = 0;
        for (std::size_t i = 0; i <= name.size(); ++i) {
            if (i == name.size() || name[i] == '.') {
                if (i == start || i - start > 63 || name[start] == '-' || name[i - 1] == '-') return false;
                start = i + 1;
            } else {
                auto c = static_cast<unsigned char>(name[i]);
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
            }
        }
        return true;
    }

    inline auto is_loopback_host(std::string_view host) noexcept -> bool {
        auto l = lower_ascii(host);
        if (l == "localhost" || l == "::1") return true;
        if (auto ip = platform::parse_ip_address(l)) {
            if (ip->size == 4) return ip->bytes[0] == 127;
            return std::ranges::all_of(std::span(ip->bytes).first<15>(), [](auto b) { return b == 0; }) && ip->bytes[15] == 1;
        }
        return false;
    }

    inline auto sanitize_tag(std::string_view raw, std::string_view fallback) -> std::string {
        std::string out;
        for (unsigned char c : raw) {
            if (std::isalnum(c) || c == '-' || c == '_') out.push_back(static_cast<char>(c));
            else if (c == ' ' || c == '.' || c == '+' || c == '/') out.push_back('-');
        }
        while (!out.empty() && out.front() == '-') out.erase(out.begin());
        while (!out.empty() && out.back() == '-') out.pop_back();
        if (out.empty()) out = std::string(fallback);
        if (out.size() > 56) out.resize(56);
        if (out == "direct" || out == "block" || out == "proxy") out += "-node";
        return out;
    }

    inline auto is_clean_tag(std::string_view tag) noexcept -> bool {
        if (tag.empty() || tag.size() > 64) return false;
        return std::ranges::all_of(tag, [](unsigned char c) noexcept {
            return std::isalnum(c) || c == '-' || c == '_';
        });
    }

    // Collision-free immutable tag: "<prefix>" + slug(id, 44) + "_" + sha256(id)[:8]
    inline auto make_collision_free_tag(std::string_view prefix, std::string_view id) -> std::string {
        std::string slug;
        slug.reserve(std::min<std::size_t>(id.size(), 44u));
        for (unsigned char c : id) {
            if (slug.size() >= 44u) break;
            if (std::isalnum(c) || c == '-' || c == '_') slug.push_back(static_cast<char>(c));
            else if ((c == ' ' || c == '.' || c == '+' || c == '/') && !slug.empty() && slug.back() != '-') slug.push_back('-');
        }
        while (!slug.empty() && slug.front() == '-') slug.erase(slug.begin());
        while (!slug.empty() && slug.back() == '-') slug.pop_back();
        if (slug.empty()) slug = "item";
        return std::string(prefix) + slug + "_" + sha256_hex_16(id).substr(0, 8u);
    }

    inline auto make_fresh_v2_id(std::string_view prefix, std::unordered_set<std::string>& used)
        -> std::expected<std::string, std::string> {
        for (int tries = 0; tries < 64; ++tries) {
            std::array<std::uint8_t, 6> rnd{};
            if (!crypto::random_bytes(rnd)) return provider_error("random_bytes failed");
            auto id = std::string(prefix) + encoding::hex_encode(rnd);
            if (used.insert(id).second) return id;
        }
        return provider_error("failed to allocate unique v2 id");
    }

    inline auto normalize_reality_pbk(std::string_view pbk) -> std::optional<std::string> {
        if (pbk.size() == 64 && std::ranges::all_of(pbk, [](char c) { return encoding::hex_value(c) >= 0; }))
            return lower_ascii(pbk);
        if (auto raw = encoding::decode_base64_flexible(pbk); raw && raw->size() == 32)
            return encoding::hex_encode({reinterpret_cast<std::uint8_t const*>(raw->data()), raw->size()});
        return std::nullopt;
    }

    inline auto normalize_kx(std::string_view raw) -> std::string_view {
        auto l = lower_ascii(raw);
        if (l == "x25519") return "x25519";
        if (l == "x25519-mlkem768" || l == "mlkem768") return "x25519-mlkem768";
        if (l == "x25519-mlkem768-only") return "x25519-mlkem768-only";
        return {};
    }

    inline auto normalize_sha256(std::string_view raw) -> std::optional<std::string> {
        auto s = trim(raw);
        if (s.starts_with("sha256:") || s.starts_with("SHA256:")) s.remove_prefix(7);
        if (s.size() == 64 && std::ranges::all_of(s, [](char c) { return encoding::hex_value(c) >= 0; }))
            return lower_ascii(s);
        if (s.size() == 95) {
            for (std::size_t i = 0; i < 32; ++i) {
                if (encoding::hex_value(s[i * 3]) < 0 || encoding::hex_value(s[i * 3 + 1]) < 0) return std::nullopt;
                if (i < 31 && s[i * 3 + 2] != ':') return std::nullopt;
            }
            return std::string(s);
        }
        return std::nullopt;
    }

    inline auto system_ca_path() -> std::string {
        for (std::string_view p : {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"}) {
            std::error_code ec;
            if (std::filesystem::is_regular_file(p, ec) && !ec) return std::string(p);
        }
        return {};
    }

    inline auto normalize_target_ref(std::string_view raw) -> std::string {
        auto t = trim(raw);
        auto l = lower_ascii(t);
        if (l == "direct") return "direct";
        if (l == "block" || l == "reject") return "block";
        if (l == "proxy") return std::string(kCanonicalProxyGroupId);
        return std::string(t);
    }

    struct ComposeContext {
        Workspace const& ws;
        HostConfig const& host;
        WorkspaceComposeOptions const& opts;
        bool eff_auto_detect_interface = false;
        bool eff_find_process = false;
        std::unordered_map<std::string, WorkspaceOutbound const*> outbound_by_id;
        std::unordered_map<std::string, WorkspaceGroup const*> group_by_id;
        std::unordered_map<std::string, WorkspaceSubscription const*> sub_by_id;
        std::unordered_map<std::string, WorkspaceRuleSetAsset const*> asset_by_tag;
        std::unordered_map<std::string, std::string> target_tag_by_id; // id -> emitted KDL tag ("direct"/"block"/tag)
        std::unordered_set<std::string> datagram_capable_tags;
        std::unordered_set<std::string> non_manual_group_tags;
        std::vector<std::string> protect_domains;
        std::unordered_set<std::string> protect_domain_set;
        std::vector<WorkspaceDiagnostic> diagnostics;
        std::vector<std::string> warnings;
        std::vector<std::string> errors;
        std::vector<std::string> secret_files;
        std::unordered_set<std::string> secret_file_set;
        struct CachedSecretEntry {
            std::string path;
            SecretFileIdentity identity{};
        };
        std::vector<std::pair<std::string, std::string>> created_secrets; // {cache_key, full_path}
        std::unordered_map<std::string, CachedSecretEntry> secret_path_cache;
        std::filesystem::path cached_secrets_dir;
        bool secrets_dir_ready = false;
        std::vector<std::string> emitted_outbound_tags;
        std::vector<std::string> omitted_group_ids;
        std::vector<std::string> quarantined_rule_ids;
        bool fake_ip_active = false;
        bool dns_emitted = false;
        bool any_workspace_remote_ruleset = false;
        std::string resolved_ca_file;
        std::string direct_dns_primary;
        std::string remote_dns_primary;
        bool android_mesh_dns = false;
        bool android_tailscale_endpoint = false;
        std::unordered_set<std::string> mesh_resolvers;
        std::unordered_set<std::string> emitted_dns_server_tags;
        std::unordered_map<std::string, std::string> http_client_kdl_tag_by_raw;

        struct Checkpoint {
            std::size_t created_n, secret_n, protect_n;
        };

        auto checkpoint() const noexcept -> Checkpoint {
            return {created_secrets.size(), secret_files.size(), protect_domains.size()};
        }

        auto rollback_to(Checkpoint const& cp) noexcept -> void {
            std::error_code ec;
            while (created_secrets.size() > cp.created_n) {
                auto const& [fname, full] = created_secrets.back();
                secret_path_cache.erase(fname);
                if (secrets_dir_ready) (void)remove_safe_secret_file(cached_secrets_dir, fname);
                else std::filesystem::remove(full, ec);
                created_secrets.pop_back();
            }
            while (secret_files.size() > cp.secret_n) {
                secret_file_set.erase(secret_files.back());
                secret_files.pop_back();
            }
            while (protect_domains.size() > cp.protect_n) {
                protect_domain_set.erase(protect_domains.back());
                protect_domains.pop_back();
            }
        }

        auto add_diagnostic(std::string code, std::string entity_id, std::string message) -> void {
            warnings.push_back(message);
            diagnostics.push_back({std::move(code), std::move(entity_id), std::move(message)});
        }

        auto note_protect_host(std::string_view host_str) -> void {
            auto h = lower_ascii(trim(host_str));
            if (h.empty() || platform::parse_ip_address(h) || is_loopback_host(h) || !is_valid_hostname(h)) return;
            if (protect_domain_set.insert(h).second) protect_domains.push_back(std::move(h));
        }

        auto resolve_target_tag(std::string_view target_ref) const -> std::string {
            auto norm = normalize_target_ref(target_ref);
            if (norm == "direct" || norm == "block") return norm;
            if (auto it = target_tag_by_id.find(norm); it != target_tag_by_id.end()) return it->second;
            return {};
        }

        auto write_hashed_secret(std::string_view kind, std::string_view content, std::string_view ext = ".secret")
            -> std::expected<std::string, std::string>;

        auto rollback_secrets() noexcept -> void {
            std::error_code ec;
            for (auto const& [fname, path] : created_secrets) {
                if (secrets_dir_ready) (void)remove_safe_secret_file(cached_secrets_dir, fname);
                else std::filesystem::remove(path, ec);
            }
            created_secrets.clear();
            secret_files.clear();
            secret_file_set.clear();
            secret_path_cache.clear();
        }
    };

    auto parse_host_config(std::string_view host_json) -> std::expected<HostConfig, std::string>;

    // Implemented in workspace_reconcile.cpp
    [[nodiscard]] auto encode_workspace(Workspace const& ws) -> glaze::WriteResult;
    // Reject native code in imported workspaces, including inactive profiles which
    // could be selected later. Parse KDL to cover quoted and escaped identifiers.
    inline auto validate_workspace_plugins(Workspace const& ws) -> std::expected<void, std::string> {
        auto check = [](std::string_view text) -> std::expected<void, std::string> {
            bool const declaration = text.contains("plugin") || text.contains("librar") || text.contains('\\');
            if (!declaration && !text.contains("type")) return {};
            auto doc = glaze::read_kdl_document(text);
            if (!doc) {
                // Preserve per-node diagnostics for malformed optional
                // outbounds that do not contain a library declaration.
                if (declaration) return provider_error("invalid workspace KDL");
                return {};
            }
            if (std::ranges::any_of(*doc, contains_plugin_directive))
                return provider_error("workspace cannot import plugins");
            return {};
        };
        for (auto const& ob : ws.outbounds) {
            if (plugin_selector(ob.node.protocol)) return provider_error("workspace cannot import plugins");
            if (auto ok = check(ob.custom_kdl); !ok) return ok;
        }
        for (auto const& raw : ws.raw_configs)
            if (auto ok = check(raw.kdl); !ok) return ok;
        return check(ws.dns.raw_kdl);
    }

    [[nodiscard]] auto normalize_workspace(Workspace& ws) -> std::expected<void, std::string>;
    auto load_workspace_v2(std::string_view workspace_json)
        -> std::expected<Workspace, std::string>;
    auto ensure_canonical_proxy_group(Workspace& ws) -> void;
    auto map_parsed_rule_to_v2(
        ParsedRule const& r, std::size_t idx, bool is_singbox,
        std::unordered_map<std::string, std::string> const& raw_to_ref)
        -> std::expected<WorkspaceRoutingRule, std::string>;

    // Implemented in workspace_emit.cpp & workspace_emit_endpoints.cpp
    auto outbound_is_xhttp_vless(WorkspaceOutbound const& ob) noexcept -> bool;
    auto node_is_datagram_capable(WorkspaceNode const& n) noexcept -> bool;
    auto is_workspace_endpoint_protocol(std::string_view proto, std::string_view masque_mode) noexcept -> bool;
    auto emit_node_endpoint(ComposeContext& ctx, WorkspaceNode const& n, std::string_view proto,
                            std::string_view tag, std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string>;
    auto emit_node_outbound(ComposeContext& ctx, WorkspaceNode const& n, std::string_view tag,
                            std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string>;

    // Implemented in workspace_host.cpp
    inline constexpr std::string_view mesh_resolver = "android.mesh.bootstrap";
    auto apply_android_mesh_options(ComposeContext& ctx, glaze::KdlNode& node) -> std::expected<void, std::string>;
    auto apply_android_mesh_dns(ComposeContext const& ctx, glaze::KdlDocument& nodes)
        -> std::expected<void, std::string>;
    auto emit_direct_and_block(ComposeContext& ctx, kdl_emit::Writer& out) -> void;
    auto expand_custom_outbound(std::string_view raw_kdl, std::string_view tag, std::string_view detour)
        -> std::expected<glaze::KdlDocument, std::string>;
    auto emit_custom_outbound(ComposeContext& ctx, glaze::KdlDocument& doc, std::string_view tag,
                              std::string_view display_name, std::string_view detour)
        -> std::expected<std::string, std::string>;
    auto emit_group_outbound(WorkspaceGroup const& g, std::string_view tag,
                             std::vector<std::string> const& member_tags,
                             std::string_view selected_tag) -> std::string;
    auto emit_host_header(ComposeContext const& ctx, kdl_emit::Writer& out) -> void;
    [[gnu::cold]] auto emit_host_inbounds(ComposeContext& ctx, kdl_emit::Writer& out) -> std::expected<void, std::string>;

    // Implemented in workspace_raw_kdl.cpp
    auto validate_untrusted_raw_kdl(std::string_view raw_kdl) -> std::expected<void, std::string>;
    auto compose_raw_kdl_with_host_override(ComposeContext& ctx, std::string_view raw_kdl,
                                            bool untrusted, bool override_dns)
        -> std::expected<std::string, std::string>;
    auto bundle_custom_kdl_secrets(
        Workspace& ws, std::string_view secrets_dir,
        std::map<std::string, std::string>& bundled_secrets,
        std::vector<std::string>& warnings) -> std::expected<void, std::string>;
    struct PendingSyncSecretBatch {
        struct Item { std::string filename, raw, display_path; };
        std::filesystem::path dir;
        std::vector<Item> items;
        PendingSyncSecretBatch() = default;
        PendingSyncSecretBatch(PendingSyncSecretBatch const&) = delete;
        auto operator=(PendingSyncSecretBatch const&) -> PendingSyncSecretBatch& = delete;
        PendingSyncSecretBatch(PendingSyncSecretBatch&&) noexcept = default;
        auto operator=(PendingSyncSecretBatch&&) noexcept -> PendingSyncSecretBatch& = default;
        ~PendingSyncSecretBatch() { cleanse(); }
        auto cleanse() noexcept -> void {
            for (auto& it : items)
                if (!it.raw.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(it.raw.data()), it.raw.size()});
        }
        [[nodiscard]] auto empty() const noexcept -> bool { return items.empty(); }
        [[nodiscard]] auto commit() -> std::expected<void, std::string> {
            if (items.empty()) return {};
            std::vector<SecretFileWrite> writes;
            writes.reserve(items.size());
            for (auto const& it : items) writes.push_back({it.filename, it.raw, it.display_path});
            auto r = write_secret_files_batch(dir, writes);
            cleanse();
            items.clear();
            return r;
        }
    };

    auto restore_custom_kdl_secrets(
        Workspace& ws,
        std::map<std::string, std::string> const& bundled_secrets,
        std::string_view secrets_dir,
        std::vector<std::string>& restored_paths,
        bool dry_run = false,
        PendingSyncSecretBatch* deferred = nullptr) -> std::expected<void, std::string>;

    struct DomainAtom { std::string kind, value; };
    auto parse_domain_expr(std::string_view raw) -> std::optional<DomainAtom>;
    auto prepare_workspace_http_client_tags(ComposeContext& ctx) -> std::expected<void, std::string>;
    auto valid_ruleset_asset(ComposeContext const& ctx, WorkspaceRuleSetAsset const& a, bool is_dns, std::string& why) -> bool;
    auto emit_ruleset_decl(ComposeContext const& ctx, kdl_emit::Writer& os, WorkspaceRuleSetAsset const& a,
                           bool is_dns, bool& has_remote) -> void;

    inline auto emit_physical_socket_opts(ComposeContext const& ctx, kdl_emit::Writer& os,
                                          std::string_view server, std::string_view detour) -> void {
        if (!detour.empty() || (!server.empty() && is_loopback_host(server))) return;
        if (ctx.host.platform == "android") {
            if (!ctx.host.android.protect_socket_path.empty())
                os.quoted_line("    protect-path ", ctx.host.android.protect_socket_path);
        } else if (ctx.host.platform.starts_with("desktop-")) {
            if (!ctx.host.desktop.bind_interface.empty())
                os.quoted_line("    bind-interface ", ctx.host.desktop.bind_interface);
            if (!ctx.host.desktop.inet4_bind_address.empty())
                os.quoted_line("    inet4-bind-address ", ctx.host.desktop.inet4_bind_address);
            if (!ctx.host.desktop.inet6_bind_address.empty())
                os.quoted_line("    inet6-bind-address ", ctx.host.desktop.inet6_bind_address);
        }
    }

    // Implemented in workspace_dns.cpp & workspace_route_dns.cpp
    [[gnu::cold]] auto emit_dns_block(ComposeContext& ctx, WorkspaceRoutingScheme const& scheme,
                        std::string_view resolved_default_tag,
                        kdl_emit::Writer& dns_out, bool& dns_has_remote) -> std::expected<void, std::string>;
    [[gnu::cold]] auto emit_routing_and_dns(ComposeContext& ctx, WorkspaceRoutingScheme const& scheme,
                              kdl_emit::Writer& routing_out, kdl_emit::Writer& dns_out,
                              kdl_emit::Writer& http_clients_out) -> std::expected<void, std::string>;
}
