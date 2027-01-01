// KDL 2.0 parser for orthogonal FinalMask (`finalmask { tcp { ... }; udp { ... }; }`).
module config;
import std;
import glaze;
import config.kdl_common;
import net.finalmask_config;

namespace config {
    using namespace config::kdl;

    namespace {
        auto parse_u32_range(std::string_view text, std::uint32_t max_val) -> std::optional<net::finalmask::Range> {
            if (text.empty()) return std::nullopt;
            auto parse_one = [&](std::string_view s) -> std::optional<std::uint32_t> {
                if (s.empty()) return std::nullopt;
                std::uint32_t v = 0;
                auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
                if (ec != std::errc{} || ptr != s.data() + s.size() || v > max_val) return std::nullopt;
                return v;
            };
            auto dash = text.find('-');
            if (dash == std::string_view::npos) {
                auto v = parse_one(text);
                if (!v) return std::nullopt;
                return net::finalmask::Range{*v, *v};
            }
            auto lo = parse_one(text.substr(0, dash));
            auto hi = parse_one(text.substr(dash + 1));
            if (!lo || !hi || *lo > *hi) return std::nullopt;
            return net::finalmask::Range{*lo, *hi};
        }

        auto parse_hex_vec(std::string_view text) -> std::optional<std::vector<std::uint8_t>> {
            if (text.empty() || (text.size() % 2) != 0 || text.size() > 8192) return std::nullopt;
            std::vector<std::uint8_t> out(text.size() / 2);
            auto n = parse_hex_bytes(text, out);
            if (!n || *n != out.size()) return std::nullopt;
            return out;
        }

        auto parse_tcp_mask(Node const& item, net::finalmask::Config& out) -> std::expected<void, std::string> {
            if (item.name == "fragment") {
                if (item.tag || !item.arguments.empty() || !item.children.empty())
                    return error("invalid finalmask tcp fragment");
                net::finalmask::TcpFragmentConfig cfg{};
                for (auto const& [k, v] : item.properties) {
                    if (k == "packets") {
                        auto s = string(v);
                        if (!s) return error("finalmask fragment packets must be a string");
                        if (*s == "tlshello") { cfg.tls_hello_only = true; }
                        else {
                            auto r = parse_u32_range(*s, 65535);
                            if (!r || r->from == 0) return error("invalid finalmask fragment packets range");
                            cfg.tls_hello_only = false; cfg.packets = *r;
                        }
                    } else if (k == "length") {
                        auto s = string(v);
                        auto r = s ? parse_u32_range(*s, 65535) : std::nullopt;
                        if (!r || r->from == 0) return error("invalid finalmask fragment length range");
                        cfg.length = *r;
                    } else if (k == "interval-ms") {
                        auto s = string(v);
                        auto r = s ? parse_u32_range(*s, 60000) : std::nullopt;
                        if (!r) return error("invalid finalmask fragment interval-ms range");
                        cfg.interval_ms = *r;
                    } else if (k == "max-split") {
                        auto n = integer(v);
                        if (!n || *n > 65535) return error("invalid finalmask fragment max-split");
                        cfg.max_split = static_cast<std::uint32_t>(*n);
                    } else return error("unsupported finalmask fragment property: ", k);
                }
                out.tcp.push_back({net::finalmask::TcpMaskKind::fragment, cfg, {}});
                return {};
            }
            if (item.name == "header") {
                if (item.tag || !item.arguments.empty() || !item.children.empty())
                    return error("invalid finalmask tcp header");
                auto type = text_property(item, "type");
                net::finalmask::TcpHeaderConfig hdr{};
                if (type && *type == "http") {
                    auto host = text_property(item, "host");
                    auto path = text_property(item, "path");
                    auto role = text_property(item, "role");
                    hdr = (role && *role == "response")
                        ? net::finalmask::TcpHeaderConfig::http_response()
                        : net::finalmask::TcpHeaderConfig::http_request(host ? *host : "www.example.com", path ? *path : "/");
                } else if (!type || *type == "raw") {
                    if (auto hex = text_property(item, "prefix-hex")) {
                        auto bytes = parse_hex_vec(*hex);
                        if (!bytes) return error("invalid finalmask tcp header prefix-hex");
                        hdr.send_prefix = std::move(*bytes);
                    }
                    if (auto delim = text_property(item, "recv-delimiter-hex")) {
                        auto bytes = parse_hex_vec(*delim);
                        if (!bytes) return error("invalid finalmask tcp header recv-delimiter-hex");
                        hdr.recv_delimiter = std::move(*bytes);
                    }
                    if (auto strip = property(item, "strip-bytes")) {
                        auto n = integer(*strip);
                        if (!n || *n > 16384) return error("invalid finalmask tcp header strip-bytes");
                        hdr.recv_strip_bytes = static_cast<std::size_t>(*n);
                    }
                    if (hdr.send_prefix.empty() && hdr.recv_delimiter.empty() && hdr.recv_strip_bytes == 0)
                        return error("finalmask raw tcp header requires prefix-hex, recv-delimiter-hex or strip-bytes");
                } else return error("unsupported finalmask tcp header type");
                out.tcp.push_back({net::finalmask::TcpMaskKind::header, {}, std::move(hdr)});
                return {};
            }
            return error("unsupported finalmask tcp mask: ", item.name);
        }

        auto parse_udp_mask(Node const& item, net::finalmask::Config& out) -> std::expected<void, std::string> {
            if (item.name == "header") {
                auto type = text_property(item, "type");
                if (item.tag || !item.arguments.empty() || !item.children.empty() || !type)
                    return error("invalid finalmask udp header");
                net::finalmask::UdpHeaderConfig cfg{};
                if (*type == "dtls") cfg.kind = net::finalmask::UdpHeaderKind::dtls;
                else if (*type == "srtp") cfg.kind = net::finalmask::UdpHeaderKind::srtp;
                else if (*type == "utp") cfg.kind = net::finalmask::UdpHeaderKind::utp;
                else if (*type == "wechat-video") cfg.kind = net::finalmask::UdpHeaderKind::wechat_video;
                else if (*type == "wireguard") cfg.kind = net::finalmask::UdpHeaderKind::wireguard;
                else if (*type == "dns") {
                    cfg.kind = net::finalmask::UdpHeaderKind::dns;
                    if (auto dom = text_property(item, "domain")) {
                        if (!endpoint_name(*dom)) return error("invalid finalmask dns header domain");
                        cfg.dns_domain = *dom;
                    }
                } else return error("unsupported finalmask udp header type: ", *type);
                out.udp.push_back({net::finalmask::UdpMaskKind::header, std::move(cfg), {}, {}});
                return {};
            }
            if (item.name == "salamander") {
                auto pw = text_property(item, "password");
                auto file = text_property(item, "password-file");
                if (item.tag || !item.arguments.empty() || !item.children.empty() || (bool(pw) == bool(file)))
                    return error("finalmask salamander requires exactly one of password or password-file");
                net::finalmask::UdpSalamanderConfig cfg{};
                if (pw) {
                    if (pw->size() < 4 || pw->size() > 1024) return error("finalmask salamander password must be 4..1024 bytes");
                    cfg.password = *pw;
                } else {
                    if (!absolute_path(*file)) return error("finalmask salamander password-file must be absolute");
                    cfg.password_file = *file;
                }
                out.udp.push_back({net::finalmask::UdpMaskKind::salamander, {}, std::move(cfg), {}});
                return {};
            }
            if (item.name == "noise") {
                if (item.tag || !item.arguments.empty() || item.children.empty())
                    return error("finalmask udp noise requires at least one packet child");
                net::finalmask::UdpNoiseConfig cfg{};
                if (auto rs = text_property(item, "reset-s")) {
                    auto r = parse_u32_range(*rs, 86400);
                    if (!r) return error("invalid finalmask noise reset-s range");
                    cfg.reset_seconds = *r;
                }
                for (auto const& pkt : item.children) {
                    if (pkt.name != "packet" || pkt.tag || !pkt.arguments.empty() || !pkt.children.empty())
                        return error("invalid finalmask noise packet");
                    net::finalmask::UdpNoiseItem ni{};
                    if (auto hex = text_property(pkt, "hex")) {
                        auto b = parse_hex_vec(*hex);
                        if (!b) return error("invalid finalmask noise packet hex");
                        ni.fixed = std::move(*b);
                    } else if (auto str = text_property(pkt, "str")) {
                        if (str->empty() || str->size() > 1400) return error("invalid finalmask noise packet str");
                        ni.fixed.assign(str->begin(), str->end());
                    } else if (auto rnd = text_property(pkt, "rand")) {
                        auto r = parse_u32_range(*rnd, 1400);
                        if (!r || r->to == 0) return error("invalid finalmask noise packet rand range");
                        ni.rand_len = *r;
                    } else return error("finalmask noise packet requires hex, str or rand");
                    if (auto br = text_property(pkt, "byte-range")) {
                        auto r = parse_u32_range(*br, 255);
                        if (!r) return error("invalid finalmask noise packet byte-range");
                        ni.byte_min = static_cast<std::uint8_t>(r->from);
                        ni.byte_max = static_cast<std::uint8_t>(r->to);
                    }
                    if (auto dl = text_property(pkt, "delay-ms")) {
                        auto r = parse_u32_range(*dl, 10000);
                        if (!r) return error("invalid finalmask noise packet delay-ms");
                        ni.delay_ms = *r;
                    }
                    cfg.items.push_back(std::move(ni));
                }
                out.udp.push_back({net::finalmask::UdpMaskKind::noise, {}, {}, std::move(cfg)});
                return {};
            }
            return error("unsupported finalmask udp mask: ", item.name);
        }
    }

    [[gnu::cold, clang::minsize]] auto parse_finalmask(Node const& node) -> std::expected<net::finalmask::Config, std::string> {
        if (node.tag || !node.arguments.empty() || !node.properties.empty() || node.children.empty())
            return error("invalid finalmask block");
        net::finalmask::Config cfg;
        bool tcp_seen = false, udp_seen = false;
        for (auto const& sec : node.children) {
            if (sec.name == "tcp") {
                if (tcp_seen || sec.tag || !sec.arguments.empty() || !sec.properties.empty() || sec.children.empty())
                    return error("invalid finalmask tcp block");
                for (auto const& item : sec.children)
                    if (auto ok = parse_tcp_mask(item, cfg); !ok) return std::unexpected(std::move(ok.error()));
                tcp_seen = true;
            } else if (sec.name == "udp") {
                if (udp_seen || sec.tag || !sec.arguments.empty() || !sec.properties.empty() || sec.children.empty())
                    return error("invalid finalmask udp block");
                for (auto const& item : sec.children)
                    if (auto ok = parse_udp_mask(item, cfg); !ok) return std::unexpected(std::move(ok.error()));
                udp_seen = true;
            } else return error("unsupported finalmask section: ", sec.name);
        }
        return cfg;
    }
}
