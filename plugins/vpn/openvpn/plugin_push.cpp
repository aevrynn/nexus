module;
#include <nexus/protocol_keyed.h>
module plugin.openvpn.wire;
import std;

namespace ovpn {
    namespace {
        auto split_ws(std::string_view sv) -> std::vector<std::string_view> {
            std::vector<std::string_view> out;
            std::size_t i = 0;
            while (i < sv.size()) {
                while (i < sv.size() && (sv[i] == ' ' || sv[i] == '\t')) ++i;
                auto s = i;
                while (i < sv.size() && sv[i] != ' ' && sv[i] != '\t') ++i;
                if (i > s) out.push_back(sv.substr(s, i - s));
            }
            return out;
        }

        auto trim_left_ws(std::string_view sv) noexcept -> std::string_view {
            while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n'))
                sv.remove_prefix(1);
            return sv;
        }

        auto trim_ctrl(std::string_view sv) noexcept -> std::string_view {
            while (!sv.empty() && (sv.back() == '\0' || sv.back() == '\r' || sv.back() == '\n' || sv.back() == ' ' || sv.back() == '\t'))
                sv.remove_suffix(1);
            return trim_left_ws(sv);
        }

        auto eq_icase(std::string_view a, std::string_view b) noexcept -> bool {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                unsigned char ca = static_cast<unsigned char>(a[i]), cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                if (ca != cb) return false;
            }
            return true;
        }

        auto starts_with_icase(std::string_view s, std::string_view pfx) noexcept -> bool {
            return s.size() >= pfx.size() && eq_icase(s.substr(0, pfx.size()), pfx);
        }

        auto parse_v4(Services const& api, std::string_view input) -> std::optional<std::array<std::uint8_t, 4>> {
            auto ip = parse_address(api, input);
            if (!ip || ip->family != 4) return std::nullopt;
            std::array<std::uint8_t, 4> out{};
            std::copy_n(ip->bytes, 4, out.begin());
            return out;
        }

        auto parse_v6(Services const& api, std::string_view input) -> std::optional<std::array<std::uint8_t, 16>> {
            auto ip = parse_address(api, input);
            if (!ip || ip->family != 6) return std::nullopt;
            return std::to_array(ip->bytes);
        }

        auto parse_u32(std::string_view s) noexcept -> std::optional<std::uint32_t> {
            std::uint32_t v = 0;
            auto [end, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
            if (ec != std::errc{} || end != s.data() + s.size()) return std::nullopt;
            return v;
        }

        auto mask_from_prefix_v4(unsigned prefix) noexcept -> std::array<std::uint8_t, 4> {
            std::uint32_t m = prefix == 0 ? 0u : (~std::uint32_t{0} << (32u - prefix));
            return {static_cast<std::uint8_t>(m >> 24), static_cast<std::uint8_t>(m >> 16),
                    static_cast<std::uint8_t>(m >> 8), static_cast<std::uint8_t>(m)};
        }

        auto safe_tok(std::string_view s) noexcept -> bool {
            return !s.empty() && std::ranges::none_of(s, [](char c) { return c == ',' || c == '\r' || c == '\n' || c == '\0'; });
        }

        auto valid_dns_addr_or_hostport(Services const& api, std::string_view s) -> bool {
            if (parse_address(api, s).has_value()) return true;
            if (s.starts_with('[')) {
                auto rb = s.find("]:");
                if (rb == std::string_view::npos) return false;
                auto ip = parse_address(api, s.substr(1, rb - 1));
                auto port = parse_u32(s.substr(rb + 2));
                return ip && ip->family == 6 && port && *port >= 1 && *port <= 65535;
            }
            auto colon = s.rfind(':');
            if (colon == std::string_view::npos) return false;
            auto ip = parse_address(api, s.substr(0, colon));
            auto port = parse_u32(s.substr(colon + 1));
            return ip && ip->family == 4 && port && *port >= 1 && *port <= 65535;
        }

        auto append_tokens(std::string& out, std::string_view prefix, std::vector<std::string> const& vals,
                           std::optional<std::uint8_t> priority = {}) -> void {
            bool first = true;
            for (auto const& v : vals) {
                if (!safe_tok(v)) continue;
                if (first) {
                    if (priority) append_decimal(out, ",dns server ", *priority);
                    out += prefix;
                    first = false;
                }
                out.append(" ").append(v);
            }
        }

        auto parse_dns_v2_option(Services const& api, PushConfig& cfg, std::vector<std::string_view> const& toks) -> std::expected<void, std::string> {
            if (toks.size() < 3) return std::unexpected("invalid PUSH_REPLY dns option");
            if (eq_icase(toks[1], "search-domains")) {
                for (std::size_t i = 2; i < toks.size(); ++i) {
                    if (!safe_tok(toks[i])) return std::unexpected("invalid PUSH_REPLY dns search-domain");
                    if (!std::ranges::contains(cfg.dns_search_domains_v2, toks[i]))
                        cfg.dns_search_domains_v2.emplace_back(toks[i]);
                }
                return {};
            }
            if (!eq_icase(toks[1], "server") || toks.size() < 4)
                return std::unexpected("invalid PUSH_REPLY dns server option");
            auto prio = parse_u32(toks[2]);
            if (!prio || *prio > 127) return std::unexpected("invalid PUSH_REPLY dns server priority");
            PushedDnsServer* srv = nullptr;
            for (auto& s : cfg.dns_servers_v2) if (s.priority == *prio) { srv = &s; break; }
            if (!srv) { cfg.dns_servers_v2.push_back(PushedDnsServer{.priority = static_cast<std::uint8_t>(*prio)}); srv = &cfg.dns_servers_v2.back(); }

            if (eq_icase(toks[3], "address") && toks.size() >= 5) {
                for (std::size_t i = 4; i < toks.size(); ++i) {
                    if (!valid_dns_addr_or_hostport(api, toks[i])) return std::unexpected("invalid PUSH_REPLY dns server address");
                    srv->addresses.emplace_back(toks[i]);
                }
            } else if (eq_icase(toks[3], "resolve-domains") && toks.size() >= 5) {
                for (std::size_t i = 4; i < toks.size(); ++i) {
                    if (!safe_tok(toks[i])) return std::unexpected("invalid PUSH_REPLY dns resolve-domain");
                    srv->resolve_domains.emplace_back(toks[i]);
                }
            } else if (eq_icase(toks[3], "dnssec") && toks.size() == 5) {
                if (eq_icase(toks[4], "yes")) srv->dnssec = "yes";
                else if (eq_icase(toks[4], "optional")) srv->dnssec = "optional";
                else if (eq_icase(toks[4], "no")) srv->dnssec = "no";
                else return std::unexpected("invalid PUSH_REPLY dns server dnssec");
            } else if (eq_icase(toks[3], "transport") && toks.size() == 5) {
                if (eq_icase(toks[4], "plain")) srv->transport = "plain";
                else if (eq_icase(toks[4], "DoT")) srv->transport = "DoT";
                else if (eq_icase(toks[4], "DoH")) srv->transport = "DoH";
                else return std::unexpected("invalid PUSH_REPLY dns server transport");
            } else if (eq_icase(toks[3], "sni") && toks.size() == 5 && safe_tok(toks[4])) {
                srv->sni = std::string(toks[4]);
            } else {
                return std::unexpected("unsupported PUSH_REPLY dns server sub-option");
            }
            return {};
        }
    }

    auto apply_pull_filters(std::span<PullFilter const> filters, std::string_view option_line) noexcept -> PullFilterAction {
        auto trimmed = trim_left_ws(option_line);
        for (auto const& f : filters) if (trimmed.starts_with(f.prefix)) return f.action;
        return PullFilterAction::accept;
    }

    auto append_push_reply(Services const& api, PushConfig& cfg, std::string_view text, std::span<PullFilter const> filters)
        -> std::expected<void, std::string> {
        text = trim_ctrl(text);
        if (classify_control_message(text) != ControlMessageKind::push_reply)
            return std::unexpected("expected PUSH_REPLY");
        cfg.push_continuation.reset();
        std::size_t pos = 10;
        while (pos < text.size()) {
            if (text[pos] == ',') ++pos;
            auto next = text.find(',', pos);
            auto item = (next == std::string_view::npos) ? text.substr(pos) : text.substr(pos, next - pos);
            pos = (next == std::string_view::npos) ? text.size() : next;

            auto trimmed_item = trim_ctrl(item);
            if (trimmed_item.empty()) continue;
            auto verdict = apply_pull_filters(filters, trimmed_item);
            if (verdict == PullFilterAction::reject)
                return std::unexpected("PUSH_REPLY option rejected by pull-filter");
            if (verdict == PullFilterAction::ignore) continue;

            if (!safe_tok(trimmed_item)) return std::unexpected("invalid PUSH_REPLY option");
            auto toks = split_ws(trimmed_item);
            if (toks.empty()) continue;

            if (eq_icase(toks[0], "ifconfig") && toks.size() >= 3) {
                auto ip = parse_v4(api, toks[1]);
                if (!ip) return std::unexpected("invalid PUSH_REPLY IPv4 address");
                cfg.local_v4 = *ip;
                if (auto mask = parse_v4(api, toks[2])) cfg.netmask_v4 = *mask;
            } else if (eq_icase(toks[0], "ifconfig-ipv6") && toks.size() >= 2) {
                auto addr = toks[1];
                std::uint8_t pfx = 64;
                if (auto slash = addr.find('/'); slash != std::string_view::npos) {
                    auto p = parse_u32(addr.substr(slash + 1));
                    if (!p || *p > 128) return std::unexpected("invalid PUSH_REPLY IPv6 prefix");
                    pfx = static_cast<std::uint8_t>(*p);
                    addr = addr.substr(0, slash);
                }
                auto ip = parse_v6(api, addr);
                if (!ip) return std::unexpected("invalid PUSH_REPLY IPv6 address");
                cfg.local_v6 = *ip;
                cfg.prefix_v6 = pfx;
                if (toks.size() >= 3) { if (auto gw = parse_v6(api, toks[2])) cfg.gateway_v6 = *gw; }
            } else if (eq_icase(toks[0], "route-gateway") && toks.size() >= 2) {
                if (auto gw = parse_v4(api, toks[1])) cfg.gateway_v4 = *gw;
            } else if (eq_icase(toks[0], "route") && toks.size() >= 2) {
                RouteV4 r{};
                auto net_str = toks[1];
                if (auto slash = net_str.find('/'); slash != std::string_view::npos) {
                    auto p = parse_u32(net_str.substr(slash + 1));
                    if (!p || *p > 32) return std::unexpected("invalid PUSH_REPLY route prefix");
                    r.netmask = mask_from_prefix_v4(*p);
                    net_str = net_str.substr(0, slash);
                }
                auto net = parse_v4(api, net_str);
                if (!net) return std::unexpected("invalid PUSH_REPLY route network");
                r.network = *net;
                if (toks.size() >= 3) { if (auto mask = parse_v4(api, toks[2])) r.netmask = *mask; }
                if (toks.size() >= 4) { if (auto gw = parse_v4(api, toks[3])) r.gateway = *gw; }
                cfg.routes_v4.push_back(r);
            } else if (eq_icase(toks[0], "route-ipv6") && toks.size() >= 2) {
                auto cidr = toks[1];
                std::uint8_t pfx = 128;
                if (auto slash = cidr.find('/'); slash != std::string_view::npos) {
                    auto p = parse_u32(cidr.substr(slash + 1));
                    if (!p || *p > 128) return std::unexpected("invalid PUSH_REPLY route-ipv6 prefix");
                    pfx = static_cast<std::uint8_t>(*p);
                    cidr = cidr.substr(0, slash);
                }
                auto net = parse_v6(api, cidr);
                if (!net) return std::unexpected("invalid PUSH_REPLY route-ipv6 network");
                RouteV6 r{*net, pfx, std::nullopt};
                if (toks.size() >= 3) { if (auto gw = parse_v6(api, toks[2])) r.gateway = *gw; }
                cfg.routes_v6.push_back(r);
            } else if (eq_icase(toks[0], "redirect-gateway")) {
                bool saw_v6 = false;
                bool disable_v4 = false;
                for (std::size_t i = 1; i < toks.size(); ++i) {
                    if (eq_icase(toks[i], "ipv6")) saw_v6 = true;
                    else if (eq_icase(toks[i], "!ipv4")) disable_v4 = true;
                }
                if (!disable_v4) cfg.redirect_gateway = true;
                if (saw_v6) cfg.redirect_gateway_v6 = true;
            } else if (eq_icase(toks[0], "dhcp-option") && toks.size() >= 3) {
                if (eq_icase(toks[1], "DNS") || eq_icase(toks[1], "DNS6")) cfg.dns_servers.emplace_back(toks[2]);
                else if (eq_icase(toks[1], "DOMAIN") || eq_icase(toks[1], "DOMAIN-SEARCH")) cfg.search_domains.emplace_back(toks[2]);
            } else if (eq_icase(toks[0], "dns")) {
                if (auto ok = parse_dns_v2_option(api, cfg, toks); !ok) return std::unexpected(ok.error());
            } else if (eq_icase(toks[0], "topology") && toks.size() >= 2) {
                if (eq_icase(toks[1], "subnet")) cfg.topology_subnet = true;
            } else if (eq_icase(toks[0], "peer-id")) {
                if (toks.size() < 2) return std::unexpected("missing PUSH_REPLY peer-id");
                auto pid = parse_u32(toks[1]);
                if (!pid || *pid > 0xffffffu) return std::unexpected("invalid PUSH_REPLY peer-id");
                cfg.peer_id = *pid;
            } else if (eq_icase(toks[0], "cipher")) {
                if (toks.size() < 2) return std::unexpected("missing PUSH_REPLY cipher");
                auto c = parse_cipher(toks[1]);
                if (!c) return std::unexpected("unsupported PUSH_REPLY cipher");
                cfg.cipher = *c;
            } else if (eq_icase(toks[0], "tun-mtu")) {
                if (toks.size() < 2) return std::unexpected("missing PUSH_REPLY tun-mtu");
                auto mtu = parse_u32(toks[1]);
                if (!mtu || *mtu < 576 || *mtu > 9000) return std::unexpected("invalid PUSH_REPLY tun-mtu");
                cfg.mtu = static_cast<std::uint16_t>(*mtu);
            } else if (eq_icase(toks[0], "ping") && toks.size() >= 2) {
                if (auto v = parse_u32(toks[1]); v && *v <= 65535) cfg.ping_s = static_cast<std::uint16_t>(*v);
            } else if (eq_icase(toks[0], "ping-restart")) {
                auto timeout = toks.size() == 2 ? parse_u32(toks[1]) : std::nullopt;
                if (!timeout || *timeout > 86400) return std::unexpected("invalid PUSH_REPLY ping-restart");
                cfg.ping_restart_s = *timeout;
            } else if (eq_icase(toks[0], "auth-token") && toks.size() >= 2) {
                if (auto val = trim_ctrl(trimmed_item.substr(10)); !val.empty()) cfg.auth_token = std::string(val);
            } else if (eq_icase(toks[0], "auth-token-user") && toks.size() >= 2) {
                cfg.auth_token_user = std::string(toks[1]);
            } else if (eq_icase(toks[0], "auth-nocache")) {
                cfg.auth_nocache = true;
            } else if (eq_icase(toks[0], "block-outside-dns")) {
                cfg.block_outside_dns = true;
            } else if (eq_icase(toks[0], "explicit-exit-notify")) {
                std::uint32_t v = 1;
                if (toks.size() >= 2) { if (auto parsed = parse_u32(toks[1]); parsed && *parsed <= 65535) v = *parsed; }
                cfg.explicit_exit_notify = static_cast<std::uint16_t>(v);
            } else if (eq_icase(toks[0], "push-continuation")) {
                if (toks.size() < 2) return std::unexpected("missing PUSH_REPLY push-continuation");
                auto v = parse_u32(toks[1]);
                if (!v || *v > 2) return std::unexpected("invalid PUSH_REPLY continuation");
                cfg.push_continuation = static_cast<std::uint8_t>(*v);
            } else if (eq_icase(toks[0], "comp-lzo") || eq_icase(toks[0], "compress")) {
                if (eq_icase(toks[0], "comp-lzo") && toks.size() >= 2 && eq_icase(toks[1], "no")) {
                    cfg.compression = CompressionFraming::stub_v1_fa;
                } else if (eq_icase(toks[0], "compress") && toks.size() == 1) {
                    cfg.compression = CompressionFraming::none;
                } else if (eq_icase(toks[0], "compress") && toks.size() >= 2 && eq_icase(toks[1], "stub")) {
                    cfg.compression = CompressionFraming::stub_v1_fa;
                } else if (eq_icase(toks[0], "compress") && toks.size() >= 2 && eq_icase(toks[1], "stub-v2")) {
                    cfg.compression = CompressionFraming::stub_v2;
                } else {
                    return std::unexpected("unsupported legacy compression pushed by server");
                }
            }
        }
        return {};
    }

    auto encode_push_reply(Services const& api, PushConfig const& cfg) -> std::string {
        std::string out = "PUSH_REPLY";
        out.reserve(256);
        if (cfg.topology_subnet) out += ",topology subnet";
        if (cfg.gateway_v4) append_address(out, ",route-gateway ", api, *cfg.gateway_v4);
        if (cfg.local_v4) {
            auto mask = cfg.netmask_v4.value_or(std::array<std::uint8_t, 4>{255, 255, 255, 0});
            append_address(out, ",ifconfig ", api, *cfg.local_v4);
            append_address(out, " ", api, mask);
        }
        if (cfg.local_v6) {
            append_address(out, ",ifconfig-ipv6 ", api, *cfg.local_v6);
            append_decimal(out, "/", cfg.prefix_v6);
            if (cfg.gateway_v6) append_address(out, " ", api, *cfg.gateway_v6);
        }
        if (cfg.redirect_gateway && cfg.redirect_gateway_v6) out += ",redirect-gateway def1 ipv6";
        else if (cfg.redirect_gateway) out += ",redirect-gateway def1";
        else if (cfg.redirect_gateway_v6) out += ",redirect-gateway !ipv4 ipv6";
        for (auto const& r : cfg.routes_v4) {
            append_address(out, ",route ", api, r.network);
            append_address(out, " ", api, r.netmask);
            if (r.gateway) append_address(out, " ", api, *r.gateway);
        }
        for (auto const& r : cfg.routes_v6) {
            append_address(out, ",route-ipv6 ", api, r.network);
            append_decimal(out, "/", r.prefix_len);
            if (r.gateway) append_address(out, " ", api, *r.gateway);
        }
        for (auto const& dns : cfg.dns_servers) {
            if (!safe_tok(dns)) continue;
            auto parsed = parse_address(api, dns);
            out += parsed && parsed->family == 6 ? ",dhcp-option DNS6 " : ",dhcp-option DNS ";
            out += dns;
        }
        for (auto const& dom : cfg.search_domains) if (safe_tok(dom)) out.append(",dhcp-option DOMAIN ").append(dom);
        append_tokens(out, ",dns search-domains", cfg.dns_search_domains_v2);
        for (auto const& srv : cfg.dns_servers_v2) {
            append_tokens(out, " address", srv.addresses, srv.priority);
            append_tokens(out, " resolve-domains", srv.resolve_domains, srv.priority);
            auto option = [&](std::string_view name, std::string_view value) {
                if (!safe_tok(value)) return;
                append_decimal(out, ",dns server ", srv.priority);
                out.append(name).append(value);
            };
            option(" dnssec ", srv.dnssec);
            option(" transport ", srv.transport);
            option(" sni ", srv.sni);
        }
        if (cfg.block_outside_dns) out += ",block-outside-dns";
        if (cfg.mtu) append_decimal(out, ",tun-mtu ", *cfg.mtu);
        if (cfg.ping_s) append_decimal(out, ",ping ", *cfg.ping_s);
        if (cfg.ping_restart_s) append_decimal(out, ",ping-restart ", *cfg.ping_restart_s);
        if (cfg.auth_token && safe_tok(*cfg.auth_token)) out.append(",auth-token ").append(*cfg.auth_token);
        if (cfg.auth_token_user && safe_tok(*cfg.auth_token_user)) out.append(",auth-token-user ").append(*cfg.auth_token_user);
        if (cfg.auth_nocache) out += ",auth-nocache";
        if (cfg.explicit_exit_notify) append_decimal(out, ",explicit-exit-notify ", *cfg.explicit_exit_notify);
        if (cfg.peer_id) append_decimal(out, ",peer-id ", *cfg.peer_id);
        if (cfg.cipher) { out += ",cipher "; out += cipher_name(*cfg.cipher); }
        if (cfg.compression == CompressionFraming::stub_v1_fa) out += ",compress stub";
        if (cfg.compression == CompressionFraming::stub_v2) out += ",compress stub-v2";
        if (cfg.push_continuation) append_decimal(out, ",push-continuation ", *cfg.push_continuation);
        return out;
    }

    auto classify_control_message(std::string_view msg) noexcept -> ControlMessageKind {
        auto s = trim_ctrl(msg);
        if (s.empty()) return ControlMessageKind::unknown;
        auto match = [&](std::string_view kw) {
            return eq_icase(s, kw) || (starts_with_icase(s, kw) && s.size() > kw.size() && s[kw.size()] == ',');
        };
        if (match("PUSH_REQUEST") || match("PULL_REQUEST")) return ControlMessageKind::push_request;
        if (match("PUSH_REPLY")) return ControlMessageKind::push_reply;
        if (match("AUTH_FAILED")) return ControlMessageKind::auth_failed;
        if (match("AUTH_PENDING")) return ControlMessageKind::auth_pending;
        if (match("RESTART")) return ControlMessageKind::restart;
        if (match("HALT")) return ControlMessageKind::halt;
        if (match("EXIT")) return ControlMessageKind::exit_notify;
        return ControlMessageKind::unknown;
    }

    auto parse_auth_failed(std::string_view msg) -> std::expected<AuthFailedInfo, std::string> {
        auto s = trim_ctrl(msg);
        if (!eq_icase(s, "AUTH_FAILED") && !starts_with_icase(s, "AUTH_FAILED,"))
            return std::unexpected("expected AUTH_FAILED message");
        AuthFailedInfo info{};
        if (s.size() == 11) return info;
        auto rest = trim_left_ws(s.substr(12));
        if (!starts_with_icase(rest, "TEMP")) { info.reason = std::string(rest); return info; }
        info.temporary = true;
        rest = rest.substr(4);
        if (rest.starts_with('[')) {
            if (auto rb = rest.find(']'); rb != std::string_view::npos) {
                auto flags = rest.substr(1, rb - 1);
                std::size_t p = 0;
                while (p < flags.size()) {
                    auto c = flags.find(',', p);
                    auto entry = trim_ctrl(c == std::string_view::npos ? flags.substr(p) : flags.substr(p, c - p));
                    p = c == std::string_view::npos ? flags.size() : c + 1;
                    auto toks = split_ws(entry);
                    if (toks.size() >= 2 && eq_icase(toks[0], "backoff")) {
                        if (auto v = parse_u32(toks[1])) info.backoff_s = *v;
                    } else if (toks.size() >= 2 && eq_icase(toks[0], "advance")) {
                        if (eq_icase(toks[1], "no")) info.advance = "no";
                        else if (eq_icase(toks[1], "remote")) info.advance = "remote";
                        else if (eq_icase(toks[1], "addr")) info.advance = "addr";
                    }
                }
                rest = rest.substr(rb + 1);
            }
        }
        if (rest.starts_with(':')) rest.remove_prefix(1);
        info.reason = std::string(trim_left_ws(rest));
        return info;
    }

    auto encode_auth_failed(std::string_view reason) -> std::string {
        auto r = trim_ctrl(reason);
        return (r.empty() || !safe_tok(r)) ? "AUTH_FAILED" : ("AUTH_FAILED," + std::string(r));
    }

    auto parse_auth_pending(std::string_view msg) -> std::expected<AuthPendingInfo, std::string> {
        auto s = trim_ctrl(msg);
        if (!eq_icase(s, "AUTH_PENDING") && !starts_with_icase(s, "AUTH_PENDING,"))
            return std::unexpected("expected AUTH_PENDING message");
        AuthPendingInfo info{};
        if (s.size() == 12) return info;
        auto rest = s.substr(13);
        info.raw_params = std::string(rest);
        std::size_t p = 0;
        while (p < rest.size()) {
            auto c = rest.find(',', p);
            auto entry = trim_ctrl(c == std::string_view::npos ? rest.substr(p) : rest.substr(p, c - p));
            p = c == std::string_view::npos ? rest.size() : c + 1;
            if (starts_with_icase(entry, "timeout")) {
                auto val = trim_left_ws(entry.substr(7));
                if (val.starts_with('=')) val = trim_left_ws(val.substr(1));
                if (auto v = parse_u32(val)) info.timeout_s = *v;
            }
        }
        return info;
    }

    auto encode_auth_pending(std::optional<std::uint32_t> timeout_s) -> std::string {
        std::string out = "AUTH_PENDING";
        if (timeout_s) append_decimal(out, ",timeout ", *timeout_s);
        return out;
    }

    auto decode_auth_token_user(std::string_view encoded_b64) -> std::optional<std::string> {
        auto trimmed = trim_ctrl(encoded_b64);
        if (trimmed.empty()) return std::nullopt;
        auto bytes = decode_base64_pem(trimmed);
        if (!bytes || bytes->empty()) return std::nullopt;
        auto nul = std::ranges::find(*bytes, std::uint8_t{0});
        auto len = static_cast<std::size_t>(nul - bytes->begin());
        if (len == 0) return std::nullopt;
        return std::string(reinterpret_cast<char const*>(bytes->data()), len);
    }

    auto resolve_auth_token_credentials(PushConfig const& pushed, std::string_view fallback_username)
        -> std::optional<std::pair<std::string, std::string>> {
        if (!pushed.auth_token || pushed.auth_token->empty()) return std::nullopt;
        if (pushed.auth_token_user && !pushed.auth_token_user->empty()) {
            auto user = decode_auth_token_user(*pushed.auth_token_user);
            if (!user) return std::nullopt;
            return std::pair{std::move(*user), *pushed.auth_token};
        }
        if (fallback_username.empty()) return std::nullopt;
        return std::pair{std::string(fallback_username), *pushed.auth_token};
    }
}
