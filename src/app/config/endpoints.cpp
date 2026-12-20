// Top-level endpoints {} (WireGuard, Tailscale, dispatch) and certificate-providers {} parsing.
module config;
import std;
import config.kdl_common;
import encoding.base64;
import glaze;
import platform.ip_address;

namespace config {
    using namespace config::kdl;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t, 4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t, 16>>;
    auto parse_tcp_dial_option(g::KdlNode const&, TcpSocketOptions&) -> std::expected<bool, std::string>;
    auto parse_tailscale_endpoint(Node const&) -> std::expected<TailscaleEndpoint, std::string>;
    auto parse_openvpn_client_endpoint(Node const&) -> std::expected<OpenVpnClientEndpoint, std::string>;
    auto parse_openvpn_server_endpoint(Node const&) -> std::expected<OpenVpnServerEndpoint, std::string>;
    auto parse_openconnect_endpoint(Node const&) -> std::expected<OpenConnectEndpoint, std::string>;
    auto parse_masque_client_endpoint(Node const&) -> std::expected<MasqueClientEndpoint, std::string>;
    auto parse_masque_server_endpoint(Node const&) -> std::expected<MasqueServerEndpoint, std::string>;

    auto parse_udp_nat_behavior(std::string_view text) noexcept -> std::optional<UdpNatBehavior> {
        if (text == "endpoint-independent") return UdpNatBehavior::endpoint_independent;
        if (text == "address-dependent") return UdpNatBehavior::address_dependent;
        if (text == "address-port-dependent") return UdpNatBehavior::address_port_dependent;
        return {};
    }

    auto valid_ep_ifname(std::string_view name) noexcept -> bool {
        return !name.empty() && name.size() <= 15 && name != "." && name != ".." &&
               std::ranges::all_of(name, [](unsigned char c) noexcept {
                   return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                          (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.';
               });
    }

    auto valid_ep_cidr(std::string_view text, bool allow_zero = false, bool strict_network = true) -> bool {
        auto slash = text.find('/');
        if (slash == text.npos || slash == 0 || slash + 1 >= text.size()) return false;
        unsigned bits = 0;
        auto ps = text.substr(slash + 1);
        auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
        if (ec != std::errc{} || end != ps.data() + ps.size()) return false;
        auto ip = platform::parse_ip_address(text.substr(0, slash));
        if (!ip) return false;
        unsigned max_bits = ip->size == 4 ? 32u : 128u;
        if ((!allow_zero && bits == 0) || bits > max_bits) return false;
        if (strict_network) {
            std::size_t full = bits / 8u, rem = bits % 8u;
            if (rem != 0 && (ip->bytes[full] & static_cast<std::uint8_t>((1u << (8u - rem)) - 1u)) != 0) return false;
            for (std::size_t i = full + (rem != 0 ? 1u : 0u); i < ip->size; ++i)
                if (ip->bytes[i] != 0) return false;
        }
        return true;
    }

    auto parse_ep_ip_or_cidr(std::string_view text, std::array<std::uint8_t, 4>& v4, bool& has_v4,
                             std::array<std::uint8_t, 16>& v6, bool& has_v6,
                             bool& explicit_v4, bool& explicit_v6,
                             std::uint8_t* pfx_v4 = nullptr, std::uint8_t* pfx_v6 = nullptr) -> std::expected<void, std::string> {
        auto slash = text.find('/');
        auto host = slash == text.npos ? text : text.substr(0, slash);
        if (slash != text.npos) {
            auto ps = text.substr(slash + 1);
            unsigned bits = 0;
            auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
            if (ec != std::errc{} || end != ps.data() + ps.size() || !bits)
                return error("invalid CIDR prefix in local-address");
            if (auto a4 = dns_ipv4(host)) {
                if (bits > 32) return error("invalid IPv4 prefix length");
                if (explicit_v4) return error("duplicate IPv4 local-address");
                v4 = *a4; has_v4 = explicit_v4 = true;
                if (pfx_v4) *pfx_v4 = static_cast<std::uint8_t>(bits);
                return {};
            }
            if (auto a6 = dns_ipv6(host)) {
                if (bits > 128) return error("invalid IPv6 prefix length");
                if (explicit_v6) return error("duplicate IPv6 local-address");
                v6 = *a6; has_v6 = explicit_v6 = true;
                if (pfx_v6) *pfx_v6 = static_cast<std::uint8_t>(bits);
                return {};
            }
            return error("invalid local-address CIDR");
        }
        if (auto a4 = dns_ipv4(host)) {
            if (explicit_v4) return error("duplicate IPv4 local-address");
            v4 = *a4; has_v4 = explicit_v4 = true;
            if (pfx_v4) *pfx_v4 = 32;
            return {};
        }
        if (auto a6 = dns_ipv6(host)) {
            if (explicit_v6) return error("duplicate IPv6 local-address");
            v6 = *a6; has_v6 = explicit_v6 = true;
            if (pfx_v6) *pfx_v6 = 128;
            return {};
        }
        return error("invalid local-address IP");
    }

    auto parse_endpoint_l3_field(Node const& c, EndpointL3Options& l3, std::uint16_t& seen,
                                 std::uint16_t min_mtu = 68, std::uint16_t max_mtu = 65535)
        -> std::expected<bool, std::string> {
        auto bit = [&](unsigned b) noexcept -> bool { return (seen & (1u << b)) != 0; };
        auto mark = [&](unsigned b) noexcept { seen |= static_cast<std::uint16_t>(1u << b); };
        if (c.name == "system") {
            auto v = boolean(c);
            if (bit(0) || !v) return error("endpoint system requires one boolean");
            l3.system = *v; mark(0); return true;
        }
        if (c.name == "interface-name") {
            auto v = scalar(c);
            if (bit(1) || !v || !valid_ep_ifname(*v)) return error("invalid endpoint interface-name");
            l3.interface_name = *v; mark(1); return true;
        }
        if (c.name == "mtu") {
            auto v = integer(c);
            if (bit(2) || !v || *v < min_mtu || *v > max_mtu)
                return error(std::format("endpoint mtu must be {}..{}", min_mtu, max_mtu));
            l3.mtu = static_cast<std::uint16_t>(*v); mark(2); return true;
        }
        if (c.name == "udp-mapping") {
            auto v = scalar(c);
            auto parsed = v ? parse_udp_nat_behavior(*v) : std::nullopt;
            if (bit(3) || !parsed) return error("invalid endpoint udp-mapping");
            l3.udp_mapping = *parsed; mark(3); return true;
        }
        if (c.name == "udp-filtering") {
            auto v = scalar(c);
            auto parsed = v ? parse_udp_nat_behavior(*v) : std::nullopt;
            if (bit(4) || !parsed) return error("invalid endpoint udp-filtering");
            l3.udp_filtering = *parsed; mark(4); return true;
        }
        if (c.name == "udp-nat-max") {
            auto v = integer(c);
            if (bit(5) || !v || *v < 1 || *v > 1048576) return error("endpoint udp-nat-max must be 1..1048576");
            l3.udp_nat_max = static_cast<std::size_t>(*v); mark(5); return true;
        }
        if (c.name == "udp-timeout-ms") {
            auto v = integer(c);
            if (bit(6) || !v || *v < 1000 || *v > 3600000) return error("endpoint udp-timeout-ms must be 1000..3600000");
            l3.udp_timeout_ms = static_cast<std::uint32_t>(*v); mark(6); return true;
        }
        if (c.name == "on-demand") {
            auto v = boolean(c);
            if (bit(7) || !v) return error("endpoint on-demand requires one boolean");
            l3.on_demand = *v; mark(7); return true;
        }
        if (c.name == "idle-timeout-s" || c.name == "idle-timeout") {
            auto v = integer(c);
            if (bit(8) || !v || *v < 10 || *v > 86400) return error("endpoint idle-timeout-s must be 10..86400");
            l3.idle_timeout_s = static_cast<std::uint32_t>(*v); mark(8); return true;
        }
        return false;
    }

    auto parse_endpoint_dial_field(Node const& c, std::optional<std::string>& detour,
                                   std::optional<std::string>& bootstrap_resolver,
                                   TcpSocketOptions& tcp_options, std::string_view label)
        -> std::expected<void, std::string> {
        if (c.name == "detour") {
            auto v = scalar(c);
            if (detour || !v || !valid_name(*v)) return error("invalid " + std::string(label) + " detour");
            detour = *v;
            return {};
        }
        if (c.name == "bootstrap-resolver" || c.name == "domain-resolver") {
            auto v = scalar(c);
            if (bootstrap_resolver || !v || !valid_name(*v))
                return error("invalid " + std::string(label) + " bootstrap-resolver");
            bootstrap_resolver = *v;
            return {};
        }
        auto opt = parse_tcp_dial_option(c, tcp_options);
        if (!opt) return std::unexpected(opt.error());
        if (!*opt) return error("unsupported " + std::string(label) + " endpoint field: " + c.name);
        return {};
    }

    namespace {
        auto parse_wg_reserved(Node const& c, std::array<std::uint8_t, 3>& out) -> std::expected<void, std::string> {
            if (c.tag || !c.properties.empty() || !c.children.empty())
                return error("WireGuard reserved takes arguments only");
            if (c.arguments.size() == 1) {
                if (auto s = string(c.arguments[0])) {
                    auto dec = encoding::decode_base64_flexible(*s);
                    if (!dec || dec->size() != 3) return error("invalid WireGuard reserved base64");
                    std::copy_n(dec->begin(), 3, out.begin());
                    return {};
                }
            }
            if (c.arguments.size() != 3) return error("WireGuard reserved requires 3 bytes (0..255)");
            for (std::size_t i = 0; i < 3; ++i) {
                auto v = integer(c.arguments[i]);
                if (!v || *v > 255) return error("WireGuard reserved byte out of range");
                out[i] = static_cast<std::uint8_t>(*v);
            }
            return {};
        }

        auto parse_wg_peer(Node const& pnode) -> std::expected<WireGuardPeer, std::string> {
            if (pnode.tag || !pnode.arguments.empty() || !pnode.properties.empty())
                return error("WireGuard peer block takes no arguments or properties");
            WireGuardPeer p;
            bool srv = false, pub = false, psk = false, res = false, warp = false, ka = false;
            for (auto const& c : pnode.children) {
                if (c.name == "server") {
                    auto h = text_property(c, "host");
                    auto pv = property(c, "port");
                    auto port = pv ? integer(*pv) : std::nullopt;
                    if (srv || c.tag || !c.arguments.empty() || !c.children.empty() ||
                        c.properties.size() != 2 || !h || !endpoint_name(*h) || !port || !*port || *port > 65535)
                        return error("invalid WireGuard peer server");
                    p.host = *h; p.port = static_cast<std::uint16_t>(*port); srv = true;
                } else if (c.name == "peer-public-key-file" || c.name == "public-key-file") {
                    auto v = scalar(c);
                    if (pub || !v || !absolute_path(*v)) return error("invalid WireGuard peer public key file");
                    p.peer_public_key_file = *v; pub = true;
                } else if (c.name == "preshared-key-file") {
                    auto v = scalar(c);
                    if (psk || !v || !absolute_path(*v)) return error("invalid WireGuard peer preshared-key-file");
                    p.preshared_key_file = *v; psk = true;
                } else if (c.name == "allowed-ips" || c.name == "allowed-ip") {
                    if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                        return error("invalid WireGuard peer allowed-ips");
                    for (auto const& a : c.arguments) {
                        auto s = string(a);
                        if (!s || !valid_ep_cidr(*s, true)) return error("invalid WireGuard peer allowed-ip CIDR");
                        p.allowed_ips.push_back(*s);
                    }
                } else if (c.name == "mtu") {
                    auto v = integer(c);
                    if (p.mtu || !v || *v < 68 || *v > 1500) return error("WireGuard peer mtu must be 68..1500");
                    p.mtu = static_cast<std::uint16_t>(*v);
                } else if (c.name == "reserved") {
                    if (res) return error("duplicate WireGuard peer reserved");
                    if (auto ok = parse_wg_reserved(c, p.reserved); !ok) return std::unexpected(ok.error());
                    if (p.reserved != std::array<std::uint8_t, 3>{}) p.warp = true;
                    res = true;
                } else if (c.name == "warp") {
                    auto v = boolean(c);
                    if (warp || !v) return error("invalid WireGuard peer warp");
                    p.warp = *v; warp = true;
                } else if (c.name == "keepalive-s" || c.name == "persistent-keepalive-s" || c.name == "persistent-keepalive") {
                    auto v = integer(c);
                    if (ka || !v || *v > 65535) return error("invalid WireGuard peer keepalive-s");
                    p.keepalive_s = static_cast<std::uint16_t>(*v); ka = true;
                } else {
                    return error("unsupported WireGuard peer field: " + c.name);
                }
            }
            if (!srv || !pub) return error("WireGuard peer requires server and public-key-file");
            return p;
        }

        auto parse_wireguard_endpoint(Node const& node) -> std::expected<WireGuardEndpoint, std::string> {
            WireGuardEndpoint out;
            std::uint16_t l3_seen = 0;
            bool srv = false, priv = false, pub = false, psk = false, res = false, warp = false;
            bool ka = false, timeout = false, lp = false, v4_set = false, v6_set = false;
            for (auto const& c : node.children) {
                if (auto matched = parse_endpoint_l3_field(c, out.l3, l3_seen, 68, 1500); !matched)
                    return std::unexpected(matched.error());
                else if (*matched) continue;

                if (c.name == "server") {
                    auto h = text_property(c, "host");
                    auto pv = property(c, "port");
                    auto port = pv ? integer(*pv) : std::nullopt;
                    if (srv || c.tag || !c.arguments.empty() || !c.children.empty() ||
                        c.properties.size() != 2 || !h || !endpoint_name(*h) || !port || !*port || *port > 65535)
                        return error("invalid WireGuard server");
                    out.host = *h; out.port = static_cast<std::uint16_t>(*port); srv = true;
                } else if (c.name == "listen-port") {
                    auto v = integer(c);
                    if (lp || !v || *v > 65535) return error("invalid WireGuard listen-port");
                    out.listen_port = static_cast<std::uint16_t>(*v); lp = true;
                } else if (c.name == "private-key-file") {
                    auto v = scalar(c);
                    if (priv || !v || !absolute_path(*v)) return error("invalid WireGuard private-key-file");
                    out.private_key_file = *v; priv = true;
                } else if (c.name == "peer-public-key-file") {
                    auto v = scalar(c);
                    if (pub || !v || !absolute_path(*v)) return error("invalid WireGuard peer-public-key-file");
                    out.peer_public_key_file = *v; pub = true;
                } else if (c.name == "preshared-key-file") {
                    auto v = scalar(c);
                    if (psk || !v || !absolute_path(*v)) return error("invalid WireGuard preshared-key-file");
                    out.preshared_key_file = *v; psk = true;
                } else if (c.name == "local-address" || c.name == "address") {
                    if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                        return error("invalid WireGuard local-address");
                    for (auto const& a : c.arguments) {
                        auto s = string(a);
                        if (!s) return error("invalid WireGuard local-address");
                        if (auto ok = parse_ep_ip_or_cidr(*s, out.local_v4, out.has_v4, out.local_v6, out.has_v6, v4_set, v6_set); !ok)
                            return std::unexpected(ok.error());
                        out.addresses.push_back(*s);
                    }
                } else if (c.name == "reserved") {
                    if (res) return error("duplicate WireGuard reserved");
                    if (auto ok = parse_wg_reserved(c, out.reserved); !ok) return std::unexpected(ok.error());
                    if (out.reserved != std::array<std::uint8_t, 3>{}) out.warp = true;
                    res = true;
                } else if (c.name == "warp") {
                    auto v = boolean(c);
                    if (warp || !v) return error("invalid WireGuard warp");
                    out.warp = *v; warp = true;
                } else if (c.name == "keepalive-s" || c.name == "persistent-keepalive-s" || c.name == "persistent-keepalive") {
                    auto v = integer(c);
                    if (ka || !v || *v > 65535) return error("invalid WireGuard keepalive-s");
                    out.keepalive_s = static_cast<std::uint16_t>(*v); ka = true;
                } else if (c.name == "connect-timeout-ms") {
                    auto v = connect_timeout(c);
                    if (timeout || !v) return error("invalid WireGuard connect-timeout-ms");
                    out.connect_timeout_ms = *v; timeout = true;
                } else if (c.name == "route-exclude") {
                    if (c.tag || !c.properties.empty() || !c.children.empty() || c.arguments.empty())
                        return error("invalid WireGuard route-exclude");
                    for (auto const& a : c.arguments) {
                        auto s = string(a);
                        if (!s || !valid_ep_cidr(*s, false)) return error("invalid WireGuard route-exclude CIDR");
                        out.route_excludes.push_back(*s);
                    }
                } else if (c.name == "peer") {
                    auto p = parse_wg_peer(c);
                    if (!p) return std::unexpected(p.error());
                    out.peers.push_back(std::move(*p));
                } else if (c.name == "peers") {
                    if (c.tag || !c.arguments.empty() || !c.properties.empty() || c.children.empty())
                        return error("invalid WireGuard peers block");
                    for (auto const& pc : c.children) {
                        if (pc.name != "peer") return error("invalid WireGuard peer entry");
                        auto p = parse_wg_peer(pc);
                        if (!p) return std::unexpected(p.error());
                        out.peers.push_back(std::move(*p));
                    }
                } else if (auto ok = parse_endpoint_dial_field(c, out.detour, out.bootstrap_resolver, out.tcp_options, "WireGuard"); !ok) {
                    return std::unexpected(ok.error());
                }
            }
            if (!priv) return error("WireGuard endpoint requires private-key-file");
            if (out.peers.empty() && (!srv || !pub))
                return error("WireGuard endpoint requires server and peer-public-key-file (or peer blocks)");
            if (!out.peers.empty() && (srv || pub))
                return error("WireGuard endpoint cannot mix top-level server/peer-public-key-file with peer blocks");
            if (!v4_set && v6_set) out.has_v4 = false;
            if (!out.has_v4 && !out.has_v6) return error("WireGuard endpoint requires at least one local-address");
            if (!out.peers.empty()) {
                for (auto const& peer : out.peers) {
                    if (!peer.mtu) continue;
                    bool ipv6 = peer.allowed_ips.empty() ? out.has_v6 :
                        std::ranges::any_of(peer.allowed_ips, [](auto const& ip) { return ip.contains(':'); });
                    if (*peer.mtu > out.l3.mtu || (ipv6 && *peer.mtu < 1280))
                        return error("WireGuard peer mtu exceeds interface mtu or is below IPv6 minimum");
                }
                out.host = out.peers.front().host;
                out.port = out.peers.front().port;
                out.peer_public_key_file = out.peers.front().peer_public_key_file;
                out.preshared_key_file = out.peers.front().preshared_key_file;
                if (!res) out.reserved = out.peers.front().reserved;
                if (!warp && !res) out.warp = out.peers.front().warp;
                if (!ka) out.keepalive_s = out.peers.front().keepalive_s;
            }
            if (out.l3.on_demand && out.detour)
                return error("WireGuard on-demand cannot be combined with detour");
            if (out.l3.system && out.l3.interface_name.empty()) out.l3.interface_name = "wg0";
            return out;
        }
    }

    auto parse_endpoint_node(Node const& node) -> std::expected<NamedEndpoint, std::string> {
        auto name = argument(node);
        auto type = text_property(node, "type");
        if (!name || !valid_name(*name) || !type || node.properties.size() != 1)
            return error("endpoint requires a unique tag and type property");
        auto kind = parse_endpoint_kind(*type);
        if (!kind) return error("unsupported endpoint type: " + *type);
        switch (*kind) {
        case EndpointKind::wireguard: {
            auto r = parse_wireguard_endpoint(node);
            if (!r) return std::unexpected(r.error());
            r->l3.tag = *name;
            return NamedEndpoint{*name, *kind, std::move(*r)};
        }
        case EndpointKind::tailscale: {
            auto r = parse_tailscale_endpoint(node);
            if (!r) return std::unexpected(r.error());
            r->l3.tag = *name;
            return NamedEndpoint{*name, *kind, std::move(*r)};
        }
        case EndpointKind::openvpn_client: {
            auto r = parse_openvpn_client_endpoint(node);
            if (!r) return std::unexpected(r.error());
            r->l3.tag = *name;
            return NamedEndpoint{*name, *kind, std::move(*r)};
        }
        case EndpointKind::openvpn_server: {
            auto r = parse_openvpn_server_endpoint(node);
            if (!r) return std::unexpected(r.error());
            r->l3.tag = *name;
            return NamedEndpoint{*name, *kind, std::move(*r)};
        }
        case EndpointKind::openconnect: {
            auto r = parse_openconnect_endpoint(node);
            if (!r) return std::unexpected(r.error());
            r->l3.tag = *name;
            return NamedEndpoint{*name, *kind, std::move(*r)};
        }
        case EndpointKind::masque_client: {
            auto r = parse_masque_client_endpoint(node);
            if (!r) return std::unexpected(r.error());
            r->l3.tag = *name;
            return NamedEndpoint{*name, *kind, std::move(*r)};
        }
        case EndpointKind::masque_server: {
            auto r = parse_masque_server_endpoint(node);
            if (!r) return std::unexpected(r.error());
            r->l3.tag = *name;
            return NamedEndpoint{*name, *kind, std::move(*r)};
        }
        }
        return error("unsupported endpoint type");
    }

    auto parse_certificate_providers_node(Node const& block, std::vector<CertificateProviderConfig>& out)
        -> std::expected<void, std::string> {
        if (block.tag || !block.arguments.empty() || !block.properties.empty())
            return error("certificate-providers takes child nodes only");
        for (auto const& c : block.children) {
            std::string tag, kind_str;
            if (c.name == "certificate-provider") {
                auto n = argument(c);
                auto t = text_property(c, "type");
                if (!n || !valid_name(*n) || !t) return error("certificate-provider requires tag and type");
                tag = *n; kind_str = *t;
            } else if (c.name == "tailscale") {
                auto n = argument(c);
                if (!n || !valid_name(*n)) return error("tailscale certificate-provider requires tag");
                tag = *n; kind_str = "tailscale";
            } else {
                return error("unsupported certificate-provider entry: " + c.name);
            }
            if (kind_str != "tailscale")
                return error("unsupported certificate-provider type: " + kind_str);
            if (tag == "acme" || std::ranges::any_of(out, [&](auto const& p) { return p.name == tag; }))
                return error("duplicate or reserved certificate-provider tag: " + tag);
            std::string ep_tag;
            std::size_t expected_props = c.name == "certificate-provider" ? 1u : 0u;
            if (auto ep_prop = text_property(c, "endpoint")) {
                if (!valid_name(*ep_prop)) return error("invalid certificate-provider endpoint");
                ep_tag = *ep_prop;
                ++expected_props;
            }
            if (c.properties.size() != expected_props)
                return error("unsupported property on certificate-provider " + tag);
            for (auto const& ch : c.children) {
                if (ch.name == "endpoint") {
                    auto v = scalar(ch);
                    if (!ep_tag.empty() || !v || !valid_name(*v))
                        return error("invalid or duplicate certificate-provider endpoint");
                    ep_tag = *v;
                } else {
                    return error("unsupported certificate-provider field: " + ch.name);
                }
            }
            if (ep_tag.empty()) return error("tailscale certificate-provider requires endpoint");
            out.push_back({std::move(tag), CertificateProviderKind::tailscale, std::move(ep_tag)});
        }
        return {};
    }
}
