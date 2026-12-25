module desktop.desktop_host_config:inbounds;

import std;
import desktop.desktop_host_config;
import desktop.loopback_ipv6;
import desktop.mini_json;

namespace desktop::host_detail {
    auto trim_ws(std::string_view sv) noexcept -> std::string_view {
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.front()))) sv.remove_prefix(1);
        while (!sv.empty() && std::isspace(static_cast<unsigned char>(sv.back()))) sv.remove_suffix(1);
        return sv;
    }

    auto lower_ascii_str(std::string_view sv) -> std::string {
        std::string out(sv);
        for (char& c : out) {
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        }
        return out;
    }

    auto is_ipv4_loopback(std::string_view host) noexcept -> bool {
        std::array<unsigned, 4> octets{};
        std::size_t idx = 0;
        std::size_t pos = 0;
        while (idx < 4) {
            auto dot = (idx < 3) ? host.find('.', pos) : std::string_view::npos;
            if (idx < 3 && dot == std::string_view::npos) return false;
            auto part = (idx < 3) ? host.substr(pos, dot - pos) : host.substr(pos);
            if (part.empty() || part.size() > 3) return false;
            for (char c : part) if (c < '0' || c > '9') return false;
            unsigned val = 0;
            auto [ptr, ec] = std::from_chars(part.data(), part.data() + part.size(), val);
            if (ec != std::errc{} || ptr != part.data() + part.size() || val > 255) return false;
            octets[idx++] = val;
            if (idx < 4) pos = dot + 1;
        }
        return octets[0] == 127;
    }

    auto is_valid_listen_port(std::string_view port_text) noexcept -> bool {
        if (port_text.empty() || port_text.size() > 5 || port_text.front() == '0') return false;
        for (char c : port_text) {
            if (c < '0' || c > '9') return false;
        }
        unsigned port = 0;
        auto [ptr, ec] = std::from_chars(port_text.data(), port_text.data() + port_text.size(), port);
        return ec == std::errc{} && ptr == port_text.data() + port_text.size() && port >= 1u && port <= 65535u;
    }

    auto is_loopback_listen_endpoint(std::string_view spec) noexcept -> bool {
        auto sv = trim_ws(spec);
        if (sv.empty()) return false;
        std::string_view host;
        if (sv.front() == '[') {
            auto close = sv.find(']');
            if (close == std::string_view::npos || close <= 1 ||
                close + 1 >= sv.size() || sv[close + 1] != ':') return false;
            if (!is_valid_listen_port(sv.substr(close + 2))) return false;
            host = sv.substr(1, close - 1);
            if (host.contains('[') || host.contains(']')) return false;
            return net_detail::is_ipv6_loopback_addr(host);
        }
        auto colon = sv.rfind(':');
        if (colon == std::string_view::npos || colon == 0 || sv.find(':') != colon) return false;
        if (!is_valid_listen_port(sv.substr(colon + 1))) return false;
        host = sv.substr(0, colon);
        if (host.contains('[') || host.contains(']')) return false;
        if (is_ipv4_loopback(host)) return true;
        if (host.size() == 9) {
            constexpr std::string_view lh = "localhost";
            for (std::size_t i = 0; i < 9; ++i) {
                char c = host[i];
                if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
                if (c != lh[i]) return false;
            }
            return true;
        }
        return false;
    }

    auto should_attach_lan_auth(
        std::string_view tag,
        std::string_view listen,
        bool allow_lan,
        std::string_view username,
        std::string_view password) noexcept -> bool {
        if (username.empty() && password.empty()) return false;
        if (allow_lan) return true;
        if (tag == "lan-in") return true;
        return !is_loopback_listen_endpoint(listen);
    }

    auto is_valid_udp_nat_behavior(std::string_view sv) noexcept -> bool {
        return sv.empty() || sv == "endpoint-independent" || sv == "address-dependent" || sv == "address-port-dependent";
    }

    auto inbound_to_json(HostInboundConfig const& in) -> JsonValue {
        JsonObject obj;
        if (!in.tag.empty()) obj.emplace_back("tag", in.tag);
        obj.emplace_back("type", in.type);
        obj.emplace_back("enabled", in.enabled);
        auto tp = lower_ascii_str(in.type);
        if (tp == "tun") {
            if (!in.interface_name.empty()) obj.emplace_back("interface_name", in.interface_name);
            if (!in.device_mode.empty()) obj.emplace_back("device_mode", in.device_mode);
            obj.emplace_back("mtu", in.mtu);
            if (!in.inet4_address.empty()) obj.emplace_back("inet4_address", in.inet4_address);
            if (!in.inet6_address.empty()) obj.emplace_back("inet6_address", in.inet6_address);
            obj.emplace_back("auto_route", in.auto_route);
            obj.emplace_back("strict_route", in.strict_route);
            obj.emplace_back("route_exclude_private", in.route_exclude_private);
            obj.emplace_back("route_exclude", json_from_string_vec(in.route_exclude));
            if (!in.udp_mapping.empty()) obj.emplace_back("udp_mapping", in.udp_mapping);
            if (!in.udp_filtering.empty()) obj.emplace_back("udp_filtering", in.udp_filtering);
        } else {
            if (!in.listen.empty()) obj.emplace_back("listen", in.listen);
            obj.emplace_back("allow_lan", in.allow_lan);
            if (!in.username.empty()) obj.emplace_back("username", in.username);
            if (!in.password.empty()) obj.emplace_back("password", in.password);
        }
        return JsonValue(std::move(obj));
    }

    auto inbound_from_json(JsonValue const& v) -> std::expected<HostInboundConfig, std::string> {
        if (!v.is_object()) return std::unexpected("host.json inbound entry must be a JSON object");
        auto const& obj = std::get<JsonObject>(v.data);
        HostInboundConfig in{};
        in.tag = json_get_string(obj, "tag", "");
        in.type = json_get_string(obj, "type", "");
        if (in.type.empty()) return std::unexpected("host.json inbound missing required type");
        in.enabled = json_get_bool(obj, "enabled", true);
        in.listen = json_get_string(obj, "listen", "");
        in.allow_lan = json_get_bool(obj, "allow_lan", false);
        in.username = json_get_string(obj, "username", "");
        in.password = json_get_string(obj, "password", "");
        in.interface_name = json_get_string(obj, "interface_name", "");
        in.device_mode = json_get_string(obj, "device_mode", "");
        if (auto const* mtu_v = json_find(obj, "mtu")) {
            if (!mtu_v->is_i64()) return std::unexpected("host.json inbound mtu must be an integer");
            auto m = std::get<std::int64_t>(mtu_v->data);
            if (m < 0 || m > 65535) return std::unexpected("host.json inbound mtu out of range (0..65535)");
            in.mtu = m;
        }
        in.inet4_address = json_get_string(obj, "inet4_address", "");
        in.inet6_address = json_get_string(obj, "inet6_address", "");
        in.auto_route = json_get_bool(obj, "auto_route", false);
        in.strict_route = json_get_bool(obj, "strict_route", false);
        in.route_exclude_private = json_get_bool(obj, "route_exclude_private", true);
        in.route_exclude = json_get_string_vec(obj, "route_exclude");
        if (auto const* um_v = json_find(obj, "udp_mapping")) {
            if (auto const* s = std::get_if<std::string>(&um_v->data)) {
                auto norm = lower_ascii_str(trim_ws(*s));
                if (!is_valid_udp_nat_behavior(norm)) {
                    return std::unexpected("host.json inbound udp_mapping invalid: " + *s);
                }
                in.udp_mapping = std::move(norm);
            } else if (!std::holds_alternative<std::monostate>(um_v->data)) {
                return std::unexpected("host.json inbound udp_mapping must be string or null");
            }
        }
        if (auto const* uf_v = json_find(obj, "udp_filtering")) {
            if (auto const* s = std::get_if<std::string>(&uf_v->data)) {
                auto norm = lower_ascii_str(trim_ws(*s));
                if (!is_valid_udp_nat_behavior(norm)) {
                    return std::unexpected("host.json inbound udp_filtering invalid: " + *s);
                }
                in.udp_filtering = std::move(norm);
            } else if (!std::holds_alternative<std::monostate>(uf_v->data)) {
                return std::unexpected("host.json inbound udp_filtering must be string or null");
            }
        }
        return in;
    }

    auto make_tun_inbound_from_host(DesktopHostConfig const& cfg, std::string tag = "tun-in") -> HostInboundConfig {
        HostInboundConfig tun{};
        tun.tag = std::move(tag);
        tun.type = "tun";
        tun.enabled = true;
        tun.interface_name = cfg.tun_interface_name;
        tun.mtu = cfg.tun_mtu;
        tun.inet4_address = cfg.tun_inet4;
        tun.inet6_address = cfg.tun_inet6;
        tun.auto_route = cfg.tun_auto_route;
        tun.strict_route = cfg.tun_strict_route;
        tun.route_exclude_private = cfg.tun_route_exclude_private;
        tun.route_exclude = cfg.tun_route_exclude;
        tun.udp_mapping = cfg.tun_udp_mapping;
        tun.udp_filtering = cfg.tun_udp_filtering;
        return tun;
    }

    auto build_canonical_inbounds_vec(DesktopHostConfig const& cfg) -> std::vector<HostInboundConfig> {
        if (!cfg.inbounds.empty()) return cfg.inbounds;
        std::vector<HostInboundConfig> out;
        auto push_proxy = [&](std::string tag, std::string type, std::string listen, bool allow_lan) {
            if (listen.empty()) return;
            HostInboundConfig in{};
            in.tag = std::move(tag);
            in.type = std::move(type);
            in.enabled = true;
            in.listen = std::move(listen);
            in.allow_lan = allow_lan;
            if (should_attach_lan_auth(in.tag, in.listen, in.allow_lan, cfg.lan_username, cfg.lan_password)) {
                in.username = cfg.lan_username;
                in.password = cfg.lan_password;
            }
            out.push_back(std::move(in));
        };
        if (cfg.enable_mixed && !cfg.mixed_listen.empty()) {
            push_proxy("mixed-in", "mixed", cfg.mixed_listen, cfg.allow_lan);
        }
        if (cfg.enable_http && !cfg.http_listen.empty()) {
            push_proxy("http-in", "http", cfg.http_listen, cfg.allow_lan);
        }
        if (cfg.enable_socks && !cfg.socks_listen.empty()) {
            push_proxy("socks-in", "socks5", cfg.socks_listen, cfg.allow_lan);
        }
        if (!cfg.enable_socks && !cfg.second_local_listen.empty()) {
            push_proxy("local-in-2", "mixed", cfg.second_local_listen, false);
        }
        if (!cfg.lan_listen.empty()) {
            push_proxy("lan-in", "mixed", cfg.lan_listen, false);
        }
        if (cfg.enable_tun) {
            out.push_back(make_tun_inbound_from_host(cfg));
        }
        return out;
    }

    auto inbounds_vec_to_json(std::vector<HostInboundConfig> const& inbounds) -> JsonArray {
        JsonArray arr;
        arr.reserve(inbounds.size());
        for (auto const& in : inbounds) arr.push_back(inbound_to_json(in));
        return arr;
    }

    auto canonical_active_inbound_tags(DesktopHostConfig const& cfg) -> std::vector<std::string> {
        auto inbounds = build_canonical_inbounds_vec(cfg);
        bool const is_linux = (cfg.platform == "desktop-linux");
        bool const linux_strict = is_linux && std::ranges::any_of(inbounds, [](auto const& in) {
            return in.enabled && lower_ascii_str(in.type) == "tun" && in.strict_route;
        });
        std::vector<std::string> tags;
        for (std::size_t i = 0; i < inbounds.size(); ++i) {
            auto const& in = inbounds[i];
            if (!in.enabled) continue;
            auto tp = lower_ascii_str(in.type);
            if (tp == "socks") tp = "socks5";
            if ((tp == "mixed" || tp == "http" || tp == "socks5") && linux_strict) {
                if (in.allow_lan || !is_loopback_listen_endpoint(in.listen)) continue;
            }
            tags.push_back(in.tag.empty() ? (tp + "-in-" + std::to_string(i)) : in.tag);
        }
        return tags;
    }

    auto reconcile_tun_inbound_in_place(DesktopHostConfig& cfg, bool on) -> void {
        cfg.enable_tun = on;
        if (cfg.inbounds.empty()) {
            if (!on && canonical_active_inbound_tags(cfg).empty()) {
                cfg.allow_lan = false;
                cfg.enable_mixed = true;
                if (!is_loopback_listen_endpoint(cfg.mixed_listen)) cfg.mixed_listen = "127.0.0.1:7890";
            }
            return;
        }
        auto make_unique_tag = [&](std::string base) -> std::string {
            auto exists = [&](std::string_view t) {
                return std::ranges::any_of(cfg.inbounds, [&](auto const& in) { return in.tag == t; });
            };
            std::string tag = base;
            for (int n = 2; exists(tag); ++n) tag = base + "-" + std::to_string(n);
            return tag;
        };
        bool found_tun = false;
        for (auto& in : cfg.inbounds) {
            if (lower_ascii_str(in.type) != "tun") continue;
            if (on) {
                if (!found_tun) {
                    in.enabled = true;
                    found_tun = true;
                }
            } else {
                in.enabled = false;
            }
        }
        if (on && !found_tun) {
            cfg.inbounds.push_back(make_tun_inbound_from_host(cfg, make_unique_tag("tun-in")));
        }
        if (!on && canonical_active_inbound_tags(cfg).empty()) {
            HostInboundConfig fallback{};
            fallback.tag = make_unique_tag("mixed-in");
            fallback.type = "mixed";
            fallback.enabled = true;
            fallback.listen = is_loopback_listen_endpoint(cfg.mixed_listen)
                ? cfg.mixed_listen : std::string("127.0.0.1:7890");
            fallback.allow_lan = false;
            cfg.inbounds.push_back(std::move(fallback));
            cfg.enable_mixed = true;
            if (cfg.mixed_listen.empty()) cfg.mixed_listen = "127.0.0.1:7890";
        }
    }
}
