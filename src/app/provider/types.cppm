export module provider.types;
import std;
import rules.regex;

export namespace provider {
    // Keep diagnostic string construction out of each import and KDL emission branch.
    [[gnu::cold, gnu::noinline]] auto provider_error(std::string_view message) -> std::unexpected<std::string> {
        return std::unexpected<std::string>(std::in_place, message);
    }
    [[gnu::cold, gnu::noinline]] auto provider_error(std::string_view prefix, std::string_view value,
                                                     std::string_view suffix = {}) -> std::unexpected<std::string> {
        std::string message;
        message.reserve(prefix.size() + value.size() + suffix.size());
        message.append(prefix).append(value).append(suffix);
        return std::unexpected(std::move(message));
    }

    struct SubscriptionUserinfo {
        std::optional<std::uint64_t> upload;
        std::optional<std::uint64_t> download;
        std::optional<std::uint64_t> total;
        std::optional<std::uint64_t> expire;
        auto operator==(SubscriptionUserinfo const&) const -> bool = default;
    };

    // Feed every decoded field, including repeated keys. Each native gRPC
    // message carries one Hunk, and /<service>/Tun preserves service name case.
    class GrpcImport {
        using Query = std::span<std::pair<std::string, std::string> const>;
        bool named_ = false;
        static constexpr auto equal(std::string_view text, std::string_view lower) noexcept -> bool {
            return std::ranges::equal(text, lower, [](char c, char expected) {
                return (c >= 'A' && c <= 'Z' ? c + ('a' - 'A') : c) == expected;
            });
        }
    public:
        std::string service_name;
        [[nodiscard]] auto named() const noexcept -> bool { return named_; }
        [[nodiscard]] static auto is_grpc(Query query) noexcept -> bool {
            constexpr std::string_view spaces = " \t\r\n\f\v";
            for (auto const& [key, value] : query | std::views::reverse) {
                if (!equal(key, "type")) continue;
                auto first = value.find_first_not_of(spaces);
                if (first == value.npos) continue;
                return equal(std::string_view(value).substr(first, value.find_last_not_of(spaces) - first + 1), "grpc");
            }
            return false;
        }
        [[nodiscard]] static constexpr auto multi_key(std::string_view key) noexcept -> bool {
            return equal(key, "multimode") || equal(key, "multi-mode") || equal(key, "multi_mode");
        }
        [[nodiscard]] static constexpr auto service_key(std::string_view key) noexcept -> bool {
            return equal(key, "servicename") || equal(key, "service-name") || equal(key, "service_name");
        }
        [[nodiscard]] auto accept(std::string_view key, std::string_view value)
            -> std::expected<void, std::string> {
            if (multi_key(key)) {
                if (value == "0" || equal(value, "false") || equal(value, "no")) return {};
                return provider_error("unsupported gRPC multiMode (expected false)");
            }
            if (equal(key, "mode")) {
                if (value.empty() || equal(value, "gun")) return {};
                if (equal(value, "multi")) return provider_error("unsupported gRPC mode=multi");
                return provider_error("unsupported gRPC mode (only gun is supported)");
            }
            if (value.empty() || (!service_key(key) && !equal(key, "path"))) return {};
            if (value.starts_with('/')) {
                value.remove_prefix(1);
                if (!value.ends_with("/Tun")) return provider_error("unsupported custom gRPC path");
                value.remove_suffix(4);
            }
            if (value.size() > 255 || !std::ranges::all_of(value, [](char c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                       c == '_' || c == '-' || c == '.';
            })) return provider_error("unsupported gRPC service name or custom path");
            if (named_ && service_name != value) return provider_error("conflicting gRPC service names or paths");
            service_name = value;
            named_ = true;
            return {};
        }
        [[nodiscard]] auto accept(Query query) -> std::expected<void, std::string> {
            for (auto const& [key, value] : query)
                if (auto ok = accept(key, value); !ok) return ok;
            return {};
        }
    };

    enum class ProxyProtocol {
        vless, trojan, shadowsocks, hysteria2, tuic, anytls,
        snell, naive, ssh, socks5, http_connect, shadowtls, tor,
        wireguard, tailscale, netbird, openvpn_client, openconnect, masque_client
    };

    enum class ProviderFormat {
        auto_detect, uri_list, base64_uri, clash_yaml, singbox_json, sip008_json, ovpn
    };

    [[nodiscard]] inline auto parse_format(std::string_view fmt, bool allow_empty = false) noexcept
        -> std::optional<ProviderFormat> {
        if (fmt == "auto" || (allow_empty && fmt.empty())) return ProviderFormat::auto_detect;
        if (fmt == "uri" || fmt == "uri-list") return ProviderFormat::uri_list;
        if (fmt == "base64") return ProviderFormat::base64_uri;
        if (fmt == "clash" || fmt == "clash-yaml") return ProviderFormat::clash_yaml;
        if (fmt == "sing-box" || fmt == "singbox" || fmt == "singbox-json") return ProviderFormat::singbox_json;
        if (fmt == "sip008") return ProviderFormat::sip008_json;
        if (fmt == "ovpn" || fmt == "openvpn") return ProviderFormat::ovpn;
        return std::nullopt;
    }

    struct ParsedWireGuardPeer {
        std::string host;
        std::uint16_t port = 0;
        std::string public_key;
        std::string preshared_key;
        std::vector<std::string> allowed_ips;
        std::array<std::uint8_t, 3> reserved{};
        std::uint16_t keepalive_s = 0;
        auto operator==(ParsedWireGuardPeer const&) const -> bool = default;
    };

    struct ParsedOvpnRemote {
        std::string host;
        std::uint16_t port = 1194;
        std::string transport; // "", "udp", "tcp"
        auto operator==(ParsedOvpnRemote const&) const -> bool = default;
    };

    struct ParsedOvpnPullFilter {
        std::string action; // "accept" | "ignore" | "reject"
        std::string prefix;
        auto operator==(ParsedOvpnPullFilter const&) const -> bool = default;
    };

    struct ParsedProxy {
        std::string tag;
        std::string display_name;
        ProxyProtocol protocol = ProxyProtocol::vless;
        std::string host;
        std::uint16_t port = 0;
        std::string username, secret, method;
        std::string sni, fingerprint;
        std::string ca_file, ca_pem;
        std::string client_cert_file, client_key_file;
        std::string client_cert_pem, client_key_pem;
        std::vector<std::string> certificate_sha256;
        std::vector<std::string> alpn;
        bool tls_enabled = true;
        bool skip_cert_verify = false;
        bool tls_fragment = false;
        bool tls_record_fragment = false;
        bool ech_dns = false;
        std::string ech_config_file, ech_config_pem, ech_query_server_name;
        std::string transport, path, host_header, service_name, xhttp_mode, flow;
        std::uint32_t ws_max_early_data = 0;
        std::string ws_early_data_header_name;
        std::uint32_t grpc_idle_timeout_ms = 0, grpc_ping_timeout_ms = 0;
        bool grpc_permit_without_stream = false;
        std::string reality_public_key, reality_short_id, reality_mldsa65_verify;
        std::string vless_encryption;
        bool udp = true, uot = false;
        std::string obfs, obfs_password, obfs_uri;
        std::string hy2_ports;
        std::uint32_t hy2_hop_interval_ms = 0, hy2_up_mbps = 0, hy2_down_mbps = 0;
        std::string congestion_control, udp_relay_mode;
        int snell_version = 5;
        std::string snell_mode, snell_userkey;
        std::optional<bool> snell_reuse;
        bool shadowtls_strict_tls13 = true;
        std::string naive_protocol = "h2";
        std::uint32_t naive_stream_window = 0, naive_connection_window = 0;
        bool padding = true;
        bool mux_enabled = false;
        std::string mux_protocol = "h2mux";
        std::uint32_t mux_max_connections = 0, mux_min_streams = 0, mux_max_streams = 0;
        bool mux_padding = false, mux_only_tcp = false;
        std::string detour, detour_raw, domain_resolver;
        bool detour_is_direct = false;
        // Shared L3 endpoint fields
        bool ep_system = false, ep_on_demand = false;
        std::string ep_interface_name;
        std::uint16_t ep_listen_port = 0;
        std::uint32_t l3_idle_timeout_s = 0;
        // WireGuard endpoint fields
        std::string wg_private_key, wg_peer_public_key, wg_preshared_key;
        std::string wg_local_ipv4, wg_local_ipv6;
        std::uint16_t wg_mtu = 1420;
        std::array<std::uint8_t, 3> wg_reserved{};
        std::uint16_t wg_keepalive_s = 0;
        std::vector<ParsedWireGuardPeer> wg_peers;
        // Tailscale endpoint fields
        std::string ts_control_url, ts_auth_key, ts_state_dir, ts_hostname, ts_exit_node;
        std::string nb_control_url, nb_setup_key, nb_state_dir, nb_hostname, nb_exit_node, nb_relay_detour;
        bool ts_ephemeral = false, ts_accept_routes = false, ts_exit_node_allow_lan = false;
        std::vector<std::string> ts_advertise_routes;
        // OpenVPN client endpoint fields
        std::string ovpn_transport = "udp";
        std::string ovpn_cipher;
        std::vector<std::string> ovpn_data_ciphers;
        std::string ovpn_tls_auth_mode;
        std::string ovpn_static_key_file, ovpn_static_key_pem;
        std::optional<int> ovpn_key_direction;
        bool ovpn_tls_auth_sha1 = false, ovpn_remote_random = false, ovpn_route_no_pull = false;
        std::uint16_t ovpn_mtu = 0, ovpn_mss_fix = 0;
        std::uint16_t ovpn_keepalive_s = 0;
        std::uint32_t ovpn_keepalive_timeout_s = 0;
        std::uint32_t ovpn_reneg_sec = 0;
        std::uint64_t ovpn_reneg_bytes = 0, ovpn_reneg_pkts = 0;
        std::uint8_t ovpn_explicit_exit_notify = 0;
        std::vector<ParsedOvpnRemote> ovpn_remotes;
        std::vector<ParsedOvpnPullFilter> ovpn_pull_filters;
        // OpenConnect endpoint fields
        std::string oc_group, oc_cookie, oc_token_mode, oc_token_secret, oc_user_agent;
        bool oc_dtls = true;
        std::uint16_t oc_mtu = 0;
        // MASQUE client endpoint fields
        std::string masque_authority, masque_path, masque_protocol, masque_remote_public_key;
        std::uint8_t masque_version = 3;
        bool masque_disable_version_fallback = false;
        std::uint16_t masque_mtu = 0;
        std::vector<std::string> masque_local_addresses, masque_advertise_routes;
        // SSH Wave 8 fields
        std::string ssh_private_key_passphrase, ssh_client_version;
    };

    struct ProviderFilter {
        std::string tag_prefix, detour, ca_file;
        std::vector<std::string> include_regexes, exclude_regexes;
        auto operator==(ProviderFilter const&) const -> bool = default;
    };

    // Compiles a provider include/exclude regex up to 4096 bytes into bounded Thompson NFAs
    // (splitting long top-level '|' alternations into <=255B / <=192-state chunks while preserving ReDoS bounds).
    [[nodiscard]] inline auto compile_filter_regex(std::string_view pattern)
        -> std::expected<std::vector<rules::BoundedRegex>, std::string> {
        if (pattern.empty() || pattern.size() > 4096 || pattern.contains('\0'))
            return provider_error("invalid regular expression");
        if (pattern.size() <= 255) {
            if (auto r = rules::BoundedRegex::compile(pattern)) {
                std::vector<rules::BoundedRegex> out;
                out.push_back(std::move(*r));
                return out;
            }
        }
        auto unescaped = [](std::string_view s, std::size_t pos) noexcept -> bool {
            std::size_t bs = 0;
            while (pos > bs && s[pos - 1 - bs] == '\\') ++bs;
            return (bs % 2) == 0;
        };
        auto wraps_whole_group = [&](std::string_view s) noexcept -> bool {
            if (s.size() < 2 || s.front() != '(' || s.back() != ')') return false;
            int depth = 0;
            bool in_class = false;
            for (std::size_t i = 0; i < s.size(); ++i) {
                char c = s[i];
                if (c == '\\' && i + 1 < s.size()) { ++i; continue; }
                if (in_class) { if (c == ']') in_class = false; continue; }
                if (c == '[') { in_class = true; continue; }
                if (c == '(') ++depth;
                else if (c == ')') {
                    --depth;
                    if (depth == 0) return i + 1 == s.size();
                    if (depth < 0) return false;
                }
            }
            return false;
        };
        std::string prefix, suffix;
        std::string_view body = pattern;
        bool const lead = body.starts_with('^');
        bool const trail = !body.empty() && body.back() == '$' && unescaped(body, body.size() - 1);
        auto inner = body.substr(lead ? 1 : 0, body.size() - (lead ? 1 : 0) - (trail ? 1 : 0));
        if (wraps_whole_group(inner)) {
            prefix = lead ? "^(" : "(";
            suffix = trail ? ")$" : ")";
            body = inner.substr(1, inner.size() - 2);
        }
        std::vector<std::string_view> branches;
        {
            int depth = 0;
            bool in_class = false;
            std::size_t start = 0;
            for (std::size_t i = 0; i < body.size(); ++i) {
                char c = body[i];
                if (c == '\\' && i + 1 < body.size()) { ++i; continue; }
                if (in_class) { if (c == ']') in_class = false; continue; }
                if (c == '[') { in_class = true; continue; }
                if (c == '(') ++depth;
                else if (c == ')') { if (--depth < 0) return provider_error("invalid regular expression"); }
                else if (c == '|' && depth == 0) {
                    branches.push_back(body.substr(start, i - start));
                    start = i + 1;
                }
            }
            if (in_class || depth != 0) return provider_error("invalid regular expression");
            branches.push_back(body.substr(start));
        }
        if (branches.size() < 2)
            return provider_error("regular expression exceeds bounded NFA limit");
        std::vector<rules::BoundedRegex> out;
        std::string cur_body;
        std::optional<rules::BoundedRegex> cur_re;
        for (auto b : branches) {
            if (b.empty()) return provider_error("invalid empty regex alternation branch");
            std::string cand = prefix;
            if (!cur_body.empty()) { cand.append(cur_body); cand.push_back('|'); }
            cand.append(b);
            cand.append(suffix);
            if (cand.size() <= 255) {
                if (auto r = rules::BoundedRegex::compile(cand)) {
                    if (!cur_body.empty()) cur_body.push_back('|');
                    cur_body.append(b);
                    cur_re = std::move(*r);
                    continue;
                }
            }
            if (cur_re) {
                if (out.size() >= 64) return provider_error("regular expression exceeds chunk limit");
                out.push_back(std::move(*cur_re));
                cur_body.clear();
                cur_re.reset();
            }
            std::string single = prefix;
            single.append(b);
            single.append(suffix);
            auto r = rules::BoundedRegex::compile(single);
            if (!r) return std::unexpected(std::string(r.error()));
            cur_body.assign(b);
            cur_re = std::move(*r);
        }
        if (cur_re) {
            if (out.size() >= 64) return provider_error("regular expression exceeds chunk limit");
            out.push_back(std::move(*cur_re));
        }
        return out;
    }

    struct ParsedGroup {
        std::string name;
        std::string display_name;
        std::string type = "selector";
        std::vector<std::string> members, use_providers;
        std::string selected;
        std::string probe_url = "https://www.gstatic.com/generate_204";
        std::string expected_status;
        std::uint32_t interval_ms = 180000;
        std::uint32_t timeout_ms = 5000;
        std::uint32_t tolerance_ms = 50;
        bool has_timeout = false;
        bool has_filter = false;
        bool interrupt_exist_connections = false;
    };

    struct ParsedRuleSet {
        std::string tag;
        std::string source_type = "remote";
        std::string format = "srs";
        std::string path;
        std::string url;
        std::string sha256;
        std::string http_client;
        bool has_http_client = false;
        std::uint32_t update_interval_ms = 3600000;
        auto operator==(ParsedRuleSet const&) const -> bool = default;
    };

    struct ParsedRuleAtom {
        std::string kind;
        std::string value;
        auto operator==(ParsedRuleAtom const&) const -> bool = default;
    };

    struct ParsedRulePredicate {
        std::string kind;
        std::vector<std::string> values;
        std::vector<ParsedRuleAtom> atoms;
        auto operator==(ParsedRulePredicate const&) const -> bool = default;
    };

    struct ParsedRuleBranch {
        bool invert = false;
        std::vector<ParsedRulePredicate> predicates;
        auto operator==(ParsedRuleBranch const&) const -> bool = default;
    };

    struct ParsedRule {
        std::string kind, value, target;
        bool invert = false;
        std::string target_raw;
        std::vector<ParsedRulePredicate> predicates;
        std::string action; // ""/"route"|"route-options"|"bypass"|"reject"|"hijack-dns"|"sniff"|"resolve"
        std::string reject_method; // ""|"default"|"drop"
        bool reject_no_drop = false;
        std::string override_address;
        std::uint16_t override_port = 0;
        std::uint32_t udp_timeout_ms = 0;
        bool udp_disable_domain_unmapping = false;
        bool tls_record_fragment = false;
        std::string fallback_delay;
        std::uint32_t connect_timeout_ms = 0;
        std::string sniffer;
        std::uint32_t sniff_timeout_ms = 0;
        bool sniff_override_destination = false;
        std::string resolve_strategy;
        std::string resolve_server;
        bool resolve_disable_cache = false;
        std::uint32_t resolve_rewrite_ttl = 0;
        std::string resolve_client_subnet;
        bool ip_cidr_match_source = false;
        bool target_is_direct = false;
        bool target_is_block = false;
        std::vector<ParsedRuleBranch> or_branches;
        auto operator==(ParsedRule const&) const -> bool = default;
    };

    struct ParsedDnsServer {
        std::string tag;
        std::string type; // local|udp|tcp|tls|https|quic|https3|dhcp|mdns|tailscale|openvpn|openconnect
        std::string host;
        std::uint16_t port = 0;
        std::string path;
        std::string server_name;
        std::string detour;
        std::string domain_resolver;
        std::string endpoint_tag;
        bool accept_default_resolvers = false;
        bool accept_search_domain = false;
        std::string detour_raw;
        bool detour_is_direct = false;
        auto operator==(ParsedDnsServer const&) const -> bool = default;
    };

    struct ParsedHttpClient {
        std::string tag;
        std::string detour = "direct";
        std::string detour_raw;
        std::string domain_resolver;
        std::string ca_file;
        std::string raw_tag;
        bool detour_is_direct = false;
        auto operator==(ParsedHttpClient const&) const -> bool = default;
    };

    struct ParsedTailscaleExit {
        std::string tag, display_name, endpoint_tag, exit_node;
    };

    struct ParsedDocument {
        ProviderFormat detected_format = ProviderFormat::auto_detect;
        std::vector<ParsedProxy> proxies;
        std::vector<ParsedTailscaleExit> tailscale_exits;
        std::vector<ParsedGroup> groups;
        std::vector<ParsedRule> rules;
        std::vector<ParsedRuleSet> rule_sets;
        std::vector<ParsedDnsServer> dns_servers;
        std::vector<ParsedHttpClient> http_clients;
        std::set<std::string> direct_aliases;
        std::string dns_final;
        std::string default_http_client;
        std::string default_domain_resolver;
        std::string default_outbound = "direct";
        std::string default_outbound_raw = "direct";
        bool default_outbound_is_direct = false;
        bool default_outbound_is_block = false;
        bool builtin_outbounds_only = false;
        std::uint16_t inbound_port = 7890;
        std::string inbound_type = "mixed";
        std::string inbound_tag;
        std::vector<std::string> warnings;
    };

    struct ConvertOptions {
        ProviderFormat format = ProviderFormat::auto_detect;
        std::string secrets_dir;
        bool inline_placeholders = false;
        bool allow_external_files = false;
        std::string inbound_listen = "127.0.0.1:7890";
        std::string inbound_type = "mixed";
        std::string default_group;
        std::string ca_file;
        ProviderFilter filter;
    };
}
