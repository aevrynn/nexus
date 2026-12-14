module config;
import std;
import containers.swiss_group;
import config.kdl_common;
import platform.platform_defaults;
import platform.socket_options;
import glaze;

namespace config {
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t,4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t,16>>;

    namespace {
        using namespace config::kdl;

        auto valid_interface_name(std::string_view name) -> bool {
            if (name.empty() || name.size() > 15 || name == "." || name == "..") return false;
            return std::ranges::all_of(name, [](unsigned char c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.';
            });
        }

        auto canonical_cidr_key(std::string_view text, bool ipv6, bool allow_zero = false) -> std::optional<std::array<std::uint8_t, 18>> {
            auto slash = text.find('/');
            if (slash == std::string_view::npos || text.find('/', slash + 1) != std::string_view::npos) return std::nullopt;
            auto ip = text.substr(0, slash), pfx = text.substr(slash + 1);
            if (ip.empty() || pfx.empty() || pfx.size() > 3 || (pfx.size() > 1 && pfx.front() == '0')) return std::nullopt;
            unsigned bits = 0;
            auto [end, ec] = std::from_chars(pfx.data(), pfx.data() + pfx.size(), bits);
            if (ec != std::errc{} || end != pfx.data() + pfx.size() || bits < (allow_zero ? 0u : 1u) || bits > (ipv6 ? 128u : 32u)) return std::nullopt;
            std::array<std::uint8_t, 18> key{static_cast<std::uint8_t>(ipv6 ? 6 : 4), static_cast<std::uint8_t>(bits)};
            if (ipv6) { auto a = dns_ipv6(ip); if (!a) return std::nullopt; std::ranges::copy(*a, key.begin() + 2); }
            else { auto a = dns_ipv4(ip); if (!a) return std::nullopt; std::ranges::copy(*a, key.begin() + 2); }
            std::size_t n = ipv6 ? 16 : 4, keep = bits / 8, rem = bits % 8;
            if (keep < n && rem) key[2 + keep] &= static_cast<std::uint8_t>(255u << (8 - rem));
            for (std::size_t i = keep + (rem != 0); i < n; ++i) key[2 + i] = 0;
            return key;
        }
        auto valid_cidr(std::string_view text, bool ipv6) -> bool { return canonical_cidr_key(text, ipv6).has_value(); }
        struct CidrKeyHash {
            auto operator()(std::array<std::uint8_t, 18> const& k) const noexcept -> std::size_t {
                return static_cast<std::size_t>(containers::fast_hash_bytes(std::span<std::uint8_t const>(k)));
            }
        };

        auto parse_uid_range(Value const& value) -> std::optional<TunUidRange> {
            if (auto u = integer(value)) {
                if (*u > 0xffffffffULL) return std::nullopt;
                auto v = static_cast<std::uint32_t>(*u);
                return TunUidRange{v, v};
            }
            auto text = string(value);
            if (!text || text->empty()) return std::nullopt;
            auto sep = text->find(':');
            if (sep == std::string::npos) sep = text->find('-');
            if (sep == std::string::npos || sep == 0 || sep + 1 >= text->size()) return std::nullopt;
            std::uint32_t lo = 0, hi = 0;
            auto a = std::string_view(*text).substr(0, sep), b = std::string_view(*text).substr(sep + 1);
            auto [e1, c1] = std::from_chars(a.data(), a.data() + a.size(), lo);
            auto [e2, c2] = std::from_chars(b.data(), b.data() + b.size(), hi);
            if (c1 != std::errc{} || e1 != a.data() + a.size() || c2 != std::errc{} || e2 != b.data() + b.size() || lo > hi) return std::nullopt;
            return TunUidRange{lo, hi};
        }

        auto parse_mac_address(std::string_view text) -> std::optional<std::array<std::uint8_t, 6>> {
            if (text.size() != 17 || (text[2] != ':' && text[2] != '-')) return std::nullopt;
            std::array<std::uint8_t, 6> out{};
            auto hex = [](char c) -> int {
                return (c >= '0' && c <= '9') ? (c - '0') : (c >= 'a' && c <= 'f') ? (c - 'a' + 10) : (c >= 'A' && c <= 'F') ? (c - 'A' + 10) : -1;
            };
            for (std::size_t i = 0; i < 6; ++i) {
                if (i > 0 && text[i * 3 - 1] != text[2]) return std::nullopt;
                int hi = hex(text[i * 3]), lo = hex(text[i * 3 + 1]);
                if (hi < 0 || lo < 0) return std::nullopt;
                out[i] = static_cast<std::uint8_t>((hi << 4) | lo);
            }
            return out;
        }
    }

    auto parse_tun_inbound(Node const& node) -> std::expected<InboundConfig, std::string> {
        auto tag = argument(node);
        auto type = text_property(node, "type");
        if (!tag || !valid_name(*tag) || node.properties.size() != 1 || !type || *type != "tun")
            return error("invalid TUN inbound");
        InboundConfig result{*tag, 0, Inbound::tun};
        TunInbound cfg;
        bool if_seen=false,v4_seen=false,v6_seen=false,mtu_seen=false,auto_seen=false,strict_seen=false;
        bool flows_seen=false,buf_seen=false,udp_seen=false,mark_seen=false,map_seen=false,filter_seen=false;
        bool reject_seen=false,dns_tcp_seen=false,reply_fragment_seen=false,private_seen=false,redirect_seen=false;
        bool mptcp_seen=false,mq_seen=false,mode_seen=false;
        std::unordered_set<std::array<std::uint8_t,18>,CidrKeyHash> seen_includes, seen_excludes;

        for (auto const& child : node.children) {
            if (child.name == "interface-name") {
                auto v = scalar(child);
                if (if_seen || !v || !valid_interface_name(*v)) return error("invalid TUN interface-name");
                cfg.interface_name = *v; if_seen = true;
            } else if (child.name == "device-mode") {
                auto v = scalar(child);
                if (mode_seen || !v || (*v != "system" && *v != "bridge"))
                    return error("TUN device-mode must be system or bridge");
                cfg.extra.bridge_mode = (*v == "bridge");
                mode_seen = true;
            } else if (child.name == "device-fd") {
                auto value = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                auto ownership = text_property(child, "ownership");
                auto skip_ioctl = property(child, "skip-ioctl");
                std::size_t expected_props = std::size_t{ownership != nullptr} + std::size_t{skip_ioctl != nullptr};
                if (cfg.device_fd || child.tag || !child.children.empty() || !value ||
                    *value < 3 || *value > std::numeric_limits<int>::max() ||
                    child.properties.size() != expected_props ||
                    (ownership && *ownership != "borrow" && *ownership != "adopt") ||
                    (skip_ioctl && (skip_ioctl->tag || !std::holds_alternative<bool>(skip_ioctl->data))))
                    return error("TUN device-fd requires an fd >= 3 and optional borrow or adopt ownership");
                cfg.device_fd = TunInbound::DeviceFd{static_cast<int>(*value), ownership && *ownership == "adopt"};
                cfg.extra.device_fd_skip_ioctl = skip_ioctl && std::get<bool>(skip_ioctl->data);
            } else if (child.name=="include-routing-mark" || child.name=="exclude-routing-mark") {
                auto& filter=child.name=="include-routing-mark" ? cfg.include_routing_mark : cfg.exclude_routing_mark;
                auto mark=child.arguments.size()==1 ? integer(child.arguments.front()) : std::nullopt;
                auto mask_value=property(child,"mask");
                auto mask=child.properties.empty() ? std::optional<std::uint64_t>(0xffffffffU) :
                    child.properties.size()==1 && mask_value ? integer(*mask_value) : std::nullopt;
                if (filter || child.tag || !child.children.empty() || !mark || *mark>0xffffffffU ||
                    !mask || !*mask || *mask>0xffffffffU || (*mark & ~*mask))
                    return error("invalid TUN "+child.name);
                filter=platform::RoutingMarkFilter{static_cast<std::uint32_t>(*mark),static_cast<std::uint32_t>(*mask)};
            } else if (child.name=="route-exclude-private") {
                auto value=boolean(child);
                if (private_seen || !value) return error("invalid TUN route-exclude-private");
                cfg.route_exclude_private=*value;
                private_seen=true;
            } else if (child.name=="route-exclude" || child.name=="route-address") {
                bool is_inc = child.name=="route-address";
                auto& dst = is_inc ? cfg.route_includes : cfg.route_excludes;
                auto& seen = is_inc ? seen_includes : seen_excludes;
                auto value=scalar(child);
                auto key = value ? canonical_cidr_key(*value, value->find(':')!=std::string::npos, is_inc) : std::nullopt;
                if (!key || dst.size()>=65536) return error("invalid TUN "+child.name);
                if (seen.insert(*key).second) dst.push_back(*value);
            } else if (child.name=="route-address-set" || child.name=="route-exclude-address-set") {
                auto& dst = child.name=="route-address-set" ? cfg.route_address_sets : cfg.route_exclude_address_sets;
                auto value=scalar(child);
                if (!value || !valid_name(*value) || dst.size()==16 || std::ranges::contains(dst,*value))
                    return error("invalid or duplicate TUN "+child.name);
                dst.push_back(*value);
            } else if (child.name == "inet4-address") {
                auto v = scalar(child);
                if (v4_seen || !v || !valid_cidr(*v, false)) return error("invalid TUN inet4-address");
                cfg.inet4_address = *v; v4_seen = true;
            } else if (child.name == "inet6-address") {
                auto v = scalar(child);
                if (v6_seen || !v || !valid_cidr(*v, true)) return error("invalid TUN inet6-address");
                cfg.inet6_address = *v; v6_seen = true;
            } else if (child.name == "mtu") {
                auto v = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                if (mtu_seen || child.tag || !child.properties.empty() || !child.children.empty() ||
                    !v || (*v != 0 && (*v < 68 || *v > 65535)))
                    return error("TUN mtu must be 0 (auto) or 68..65535");
                cfg.mtu = static_cast<std::uint16_t>(*v); mtu_seen = true;
            } else if (child.name=="auto-redirect") {
                auto value=boolean(child);
                if (redirect_seen || !value) return error("invalid TUN auto-redirect");
                cfg.auto_redirect=*value;
                redirect_seen=true;
            } else if (child.name == "auto-route") {
                auto v = boolean(child);
                if (auto_seen || !v) return error("invalid TUN auto-route");
                cfg.auto_route = *v; auto_seen = true;
            } else if (child.name=="host-dns") {
                auto value=scalar(child);
                if (cfg.host_dns_resolved || !value || *value!="resolved")
                    return error("TUN host-dns requires one resolved value");
                cfg.host_dns_resolved=true;
            } else if (child.name == "strict-route") {
                auto v = boolean(child);
                if (strict_seen || !v) return error("invalid TUN strict-route");
                cfg.strict_route = *v; strict_seen = true;
            } else if (child.name == "tcp-flows") {
                auto v = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                if (flows_seen || child.tag || !child.properties.empty() || !child.children.empty() ||
                    !v || *v < 1 || *v > 65535)
                    return error("TUN tcp-flows must be 1..65535");
                cfg.tcp_flows = static_cast<std::size_t>(*v); flows_seen = true;
            } else if (child.name == "tcp-buffer") {
                auto v = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                if (buf_seen || child.tag || !child.properties.empty() || !child.children.empty() ||
                    !v || *v < 4096 || *v > 16 * 1024 * 1024)
                    return error("TUN tcp-buffer must be 4096..16777216");
                cfg.tcp_buffer = static_cast<std::size_t>(*v); buf_seen = true;
            } else if (child.name == "udp-idle-ms") {
                auto v = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                if (udp_seen || child.tag || !child.properties.empty() || !child.children.empty() ||
                    !v || *v < 1000 || *v > 3600000)
                    return error("TUN udp-idle-ms must be 1000..3600000");
                cfg.udp_idle_ms = static_cast<std::uint32_t>(*v); udp_seen = true;
            } else if (child.name == "socket-mark") {
                auto v = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                if (mark_seen || child.tag || !child.properties.empty() || !child.children.empty() ||
                    !v || *v > 0xffffffffULL)
                    return error("invalid TUN socket-mark");
                cfg.socket_mark = static_cast<std::uint32_t>(*v); mark_seen = true;
            } else if (child.name == "udp-mapping") {
                auto value = scalar(child);
                if (map_seen || !value) return error("invalid TUN udp-mapping");
                if (*value == "endpoint-independent") cfg.udp_mapping = UdpNatBehavior::endpoint_independent;
                else if (*value == "address-dependent") cfg.udp_mapping = UdpNatBehavior::address_dependent;
                else if (*value == "address-port-dependent") cfg.udp_mapping = UdpNatBehavior::address_port_dependent;
                else return error("invalid TUN udp-mapping");
                map_seen = true;
            } else if (child.name=="dns-hijack-tcp") {
                auto value=boolean(child);
                if (dns_tcp_seen || !value) return error("invalid TUN dns-hijack-tcp");
                cfg.dns_hijack_tcp=*value;
                dns_tcp_seen=true;
            } else if (child.name=="udp-reply-fragment") {
                auto value=boolean(child);
                if (reply_fragment_seen || !value) return error("invalid TUN udp-reply-fragment");
                cfg.udp_reply_fragment=*value;
                reply_fragment_seen=true;
            } else if (child.name=="udp-filtering") {
                auto value=scalar(child);
                if (filter_seen || !value) return error("invalid TUN udp-filtering");
                if (*value=="address-port-dependent") cfg.udp_filtering=TunUdpFiltering::address_port_dependent;
                else if (*value=="address-dependent") cfg.udp_filtering=TunUdpFiltering::address_dependent;
                else if (*value=="endpoint-independent") cfg.udp_filtering=TunUdpFiltering::endpoint_independent;
                else return error("invalid TUN udp-filtering");
                filter_seen=true;
            } else if (child.name=="udp-reject") {
                auto value=scalar(child);
                if (reject_seen || !value || (*value!="drop" && *value!="icmp")) return error("invalid TUN udp-reject");
                cfg.udp_reject_icmp=*value=="icmp";
                reject_seen=true;
            } else if (child.name=="exclude-mptcp") {
                auto value=boolean(child);
                if (mptcp_seen || !value) return error("invalid TUN exclude-mptcp");
                cfg.exclude_mptcp=*value; mptcp_seen=true;
            } else if (child.name=="multi-queue") {
                auto value=boolean(child);
                if (mq_seen || !value) return error("invalid TUN multi-queue");
                cfg.multi_queue=*value; mq_seen=true;
            } else if (child.name=="exclude-package" || child.name=="include-package") {
                auto& dst = child.name=="include-package" ? cfg.include_packages : cfg.exclude_packages;
                auto value=scalar(child);
                auto valid_pkg=[](std::string_view p) {
                    return !p.empty() && p.size()<=128 && p.contains('.') && std::ranges::all_of(p,[](unsigned char c) {
                        return (c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='.' || c=='_';
                    });
                };
                if (!value || !valid_pkg(*value) || std::ranges::contains(dst,*value))
                    return error("invalid or duplicate TUN "+child.name);
                dst.push_back(*value);
            } else if (child.name == "auto-redirect-input-mark" || child.name == "auto-redirect-output-mark" ||
                       child.name == "auto-redirect-reset-mark" || child.name == "auto-redirect-tproxy-mark") {
                auto& dst = child.name == "auto-redirect-input-mark" ? cfg.extra.auto_redirect_input_mark
                    : child.name == "auto-redirect-output-mark" ? cfg.extra.auto_redirect_output_mark
                    : child.name == "auto-redirect-reset-mark" ? cfg.extra.auto_redirect_reset_mark
                    : cfg.extra.auto_redirect_tproxy_mark;
                auto v = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                if (dst || child.tag || !child.properties.empty() || !child.children.empty() || !v || *v > 0xffffffffULL ||
                    (child.name == "auto-redirect-tproxy-mark" && *v == 0))
                    return error("invalid TUN " + child.name);
                dst = static_cast<std::uint32_t>(*v);
            } else if (child.name == "auto-redirect-tproxy-port") {
                auto v = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                if (cfg.extra.auto_redirect_tproxy_port || child.tag || !child.properties.empty() || !child.children.empty() || !v || *v < 1 || *v > 65535)
                    return error("invalid TUN auto-redirect-tproxy-port");
                cfg.extra.auto_redirect_tproxy_port = static_cast<std::uint16_t>(*v);
            } else if (child.name == "include-mac-address" || child.name == "exclude-mac-address") {
                auto& dst = child.name == "include-mac-address" ? cfg.extra.include_mac_addresses : cfg.extra.exclude_mac_addresses;
                auto v = scalar(child);
                auto mac = v ? parse_mac_address(*v) : std::nullopt;
                if (!mac || dst.size() >= 16 || std::ranges::contains(dst, *mac))
                    return error("invalid or duplicate TUN " + child.name);
                dst.push_back(*mac);
            } else if (child.name == "include-uid" || child.name == "exclude-uid") {
                auto& dst = child.name == "include-uid" ? cfg.extra.include_uids : cfg.extra.exclude_uids;
                if (child.tag || !child.properties.empty() || !child.children.empty() || child.arguments.size() != 1 || dst.size() >= 16)
                    return error("invalid TUN " + child.name);
                auto parsed = parse_uid_range(child.arguments.front());
                if (!parsed || std::ranges::contains(dst, *parsed)) return error("invalid or duplicate TUN " + child.name);
                dst.push_back(*parsed);
            } else if (child.name == "include-android-user") {
                auto v = child.arguments.size() == 1 ? integer(child.arguments.front()) : std::nullopt;
                if (child.tag || !child.properties.empty() || !child.children.empty() || !v || *v > 999 ||
                    cfg.extra.include_android_users.size() >= 8 ||
                    std::ranges::contains(cfg.extra.include_android_users, static_cast<std::uint32_t>(*v)))
                    return error("invalid or duplicate TUN include-android-user");
                cfg.extra.include_android_users.push_back(static_cast<std::uint32_t>(*v));
            } else if (child.name == "include-interface" || child.name == "exclude-interface") {
                auto& dst = child.name == "include-interface" ? cfg.extra.include_interfaces : cfg.extra.exclude_interfaces;
                auto v = scalar(child);
                if (!v || !valid_interface_name(*v) || dst.size() >= 8 || std::ranges::contains(dst, *v))
                    return error("invalid or duplicate TUN " + child.name);
                dst.push_back(*v);
            } else {
                return error("unsupported TUN inbound field: " + child.name);
            }
        }
        if (cfg.extra.bridge_mode && (cfg.strict_route || cfg.auto_route || cfg.device_fd || cfg.auto_redirect))
            return error("TUN device-mode bridge cannot be combined with system routing or device-fd");
        if ((cfg.extra.auto_redirect_input_mark || cfg.extra.auto_redirect_output_mark ||
             cfg.extra.auto_redirect_reset_mark || cfg.extra.auto_redirect_tproxy_mark ||
             cfg.extra.auto_redirect_tproxy_port) && !cfg.auto_redirect)
            return error("TUN auto-redirect marks require auto-redirect");
        if ((!cfg.extra.include_mac_addresses.empty() || !cfg.extra.exclude_mac_addresses.empty()) && !cfg.auto_redirect)
            return error("TUN MAC filters require auto-redirect");
        if ((!cfg.extra.include_uids.empty() || !cfg.extra.exclude_uids.empty() ||
             !cfg.extra.include_android_users.empty() || !cfg.extra.include_interfaces.empty() ||
             !cfg.extra.exclude_interfaces.empty()) && !cfg.auto_redirect && !cfg.strict_route)
            return error("TUN UID and interface filters require auto-redirect or strict-route");
        if (cfg.extra.include_uids.size() + cfg.extra.include_android_users.size() > 16)
            return error("TUN include-uid + include-android-user exceeds 16 entries");
        if (cfg.exclude_mptcp && !cfg.auto_redirect)
            return error("TUN exclude-mptcp requires auto-redirect");
        if (!cfg.include_packages.empty() && !cfg.exclude_packages.empty())
            return error("TUN include-package and exclude-package are mutually exclusive");
        if ((!cfg.exclude_packages.empty() || !cfg.include_packages.empty()) && cfg.strict_route)
            return error("TUN strict-route is not supported on mobile package-filter configurations");
        if (cfg.auto_redirect) {
            if (!cfg.auto_route || cfg.device_fd || (strict_seen && !cfg.strict_route))
                return error("TUN auto-redirect requires auto-route and managed routed TUN strict-route");
            cfg.strict_route=true;
        }
        if (cfg.device_fd) {
            if (cfg.strict_route) return error("TUN strict-route is not permitted with external mobile/platform device-fd");
            if (v4_seen || v6_seen || cfg.auto_route)
                return error("TUN device-fd requires host-managed addresses and routes on a routed TUN inbound");
            if (!if_seen) cfg.interface_name.clear();
        }
        auto const host_os = platform::host_os_name();
        bool const is_linux_host = (host_os == "linux" || host_os == "android");
        if (!is_linux_host && cfg.strict_route)
            return error("TUN strict-route is only supported on Linux hosts");
        if (cfg.strict_route && !cfg.auto_route) return error("TUN strict-route requires auto-route");
        if (cfg.host_dns_resolved && !cfg.strict_route) return error("TUN host-dns requires strict-route");
        bool const route_ok = is_linux_host ? cfg.strict_route : cfg.auto_route;
        if (!cfg.route_excludes.empty() && !route_ok) return error("TUN route-exclude requires routed TUN strict-route");
        if (!cfg.route_exclude_address_sets.empty() && !route_ok) return error("TUN route-exclude-address-set requires routed TUN strict-route");
        if ((!cfg.route_address_sets.empty() || !cfg.route_includes.empty()) && !cfg.auto_route)
            return error("TUN route-address requires routed TUN auto-route");
        if ((private_seen || cfg.include_routing_mark || cfg.exclude_routing_mark) && !route_ok)
            return error("TUN mark filters and route-exclude-private require routed TUN strict-route");
        for (auto const& p : cfg.route_excludes) if (!(p.contains(':') ? cfg.inet6_address : cfg.inet4_address))
            return error("TUN route-exclude requires an address in the same family");
        for (auto const& p : cfg.route_includes) if (!(p.contains(':') ? cfg.inet6_address : cfg.inet4_address))
            return error("TUN route-address requires an address in the same family");
        if (!mtu_seen || cfg.mtu == 0) cfg.mtu = platform::host_default_tun_mtu();
        if (cfg.auto_route && !cfg.inet4_address && !cfg.inet6_address) return error("TUN auto-route requires inet4-address or inet6-address");
        if (cfg.inet6_address && cfg.mtu < 88) return error("TUN IPv6 mtu must be 88..65535");
        result.tun = std::move(cfg);
        return result;
    }

    auto tun_endpoints_overlap(std::optional<TunInbound> const& existing,
        std::optional<TunInbound> const& requested) noexcept -> bool {
        if (!existing || !requested) return false;
        return (!existing->interface_name.empty() && existing->interface_name==requested->interface_name) ||
            (existing->device_fd && requested->device_fd &&
                existing->device_fd->number==requested->device_fd->number);
    }

    auto configure_tun_host_dns(Config const& config,TunInbound& tun)
        -> std::expected<void,std::string> {
        if (!tun.host_dns_resolved) return {};
        if (!config.dns || !config.dns->listen || config.dns->listen->port!=53)
            return std::unexpected("TUN host-dns requires a DNS listener on port 53 bound to a TUN address");
        auto const& listener=*config.dns->listen;
        auto const& configured=listener.ipv6 ? tun.inet6_address : tun.inet4_address;
        if (configured) {
            auto host=configured->substr(0,configured->find('/'));
            if (listener.ipv6) {
                if (auto ip=dns_ipv6(host);ip && *ip==listener.address) {
                    tun.host_dns_server=std::move(host);
                    return {};
                }
            } else if (auto ip=dns_ipv4(host);ip && std::ranges::equal(*ip,std::span(listener.address).first(4))) {
                tun.host_dns_server=std::move(host);
                return {};
            }
        }
        return std::unexpected("TUN host-dns requires a DNS listener on port 53 bound to a TUN address");
    }

    auto configure_tun_strict_route(Config& config) -> std::expected<void, std::string> {
        auto found = std::ranges::find_if(config.inbounds, [](auto const& entry) {
            return entry.tun && entry.tun->strict_route;
        });
        if (found == config.inbounds.end()) return {};
        auto is_loopback_proxy = [](InboundConfig const& entry) noexcept -> bool {
            if (entry.type != Inbound::mixed && entry.type != Inbound::socks5 && entry.type != Inbound::http)
                return false;
            if (entry.transparent_udp || !entry.unix_path.empty()) return false;
            if (!entry.listen_address) return true;
            auto const& addr = *entry.listen_address;
            if (entry.listen_ipv6)
                return std::ranges::all_of(std::span(addr).first(15), [](auto b) { return b == 0; }) && addr[15] == 1;
            return addr[0] == 127;
        };
        for (auto it = config.inbounds.begin(); it != config.inbounds.end(); ++it) {
            if (it == found) continue;
            if (!is_loopback_proxy(*it))
                return std::unexpected("TUN strict-route permits only loopback mixed, socks5 or http coexisting inbounds");
        }
        auto& tun = *found->tun;
        constexpr std::uint32_t default_mark = 0x6e780001;
        auto mark = tun.socket_mark.value_or(default_mark);
        if (!mark) return std::unexpected("TUN strict-route requires a nonzero socket-mark");
        auto apply_mark = [&](platform::SocketBinding& binding) {
            auto& binding_mark = binding.routing_mark;
            if (binding_mark && *binding_mark != mark) return false;
            binding_mark = mark;
            return true;
        };
        if (!apply_mark(config.direct_tcp_options.binding))
            return std::unexpected("TUN strict-route and direct outbound require the same routing mark");
        if (config.dns)
            for (auto& server : config.dns->servers)
                if (server.upstream && !apply_mark(server.upstream->binding))
                    return std::unexpected("TUN strict-route and DNS server require the same routing mark: " + server.name);

        auto mark_outbounds = [&](auto& outbounds) -> std::expected<void, std::string> {
            for (auto& entry : outbounds) {
                auto& outbound = [&]() -> auto& {
                    if constexpr (requires { entry.config.connection; }) return entry.config.connection;
                    else return entry.config;
                }();
                if (outbound.detour_index && *outbound.detour_index >= 2) continue;
                auto& binding = [&]() -> platform::SocketBinding& {
                    if constexpr (requires { outbound.mutable_tcp_options(); }) return outbound.mutable_tcp_options().binding;
                    else return outbound.tcp_options.binding;
                }();
                if ((!dns_ipv4(outbound.host) && !dns_ipv6(outbound.host)) ||
                    (!outbound.detour_index && !apply_mark(binding)))
                    return std::unexpected("TUN strict-route requires a numeric server and matching routing mark for " + entry.name);
            }
            return {};
        };
        std::expected<void, std::string> result;
        auto apply = [&](auto&... outbounds) { return ((result = mark_outbounds(outbounds)).has_value() && ...); };
        if (!apply(config.vless_outbounds, config.shadowsocks_outbounds, config.trojan_outbounds,
                config.anytls_outbounds, config.hysteria2_outbounds, config.snell_outbounds,
                config.shadowtls_outbounds, config.tuic_outbounds, config.masque_outbounds,
                config.ssh_outbounds, config.naive_outbounds, config.tcp_proxy_outbounds))
            return result;
        for (auto& ep : config.endpoints) {
            auto ok = std::visit([&](auto& cfg) -> std::expected<void, std::string> {
                if constexpr (requires { cfg.host; cfg.detour_index; cfg.tcp_options; }) {
                    if (cfg.detour_index && *cfg.detour_index >= 2) return {};
                    if ((!dns_ipv4(cfg.host) && !dns_ipv6(cfg.host)) ||
                        (!cfg.detour_index && !apply_mark(cfg.tcp_options.binding)))
                        return std::unexpected("TUN strict-route requires a numeric server and matching routing mark for " + ep.name);
                }
                return {};
            }, ep.config);
            if (!ok) return ok;
        }
        if (auto host_dns=configure_tun_host_dns(config,tun); !host_dns) return host_dns;
        tun.socket_mark = mark;
        return {};
    }

    auto validate_tun_rule_set_refs(Config const& config, std::span<std::string const> available,
        bool check_unused, std::span<std::string const> used_by_rules) -> std::expected<void, std::string> {
        for (auto const& entry : config.inbounds) {
            if (!entry.tun) continue;
            for (auto const* sets : {&entry.tun->route_address_sets, &entry.tun->route_exclude_address_sets}) {
                for (auto const& tag : *sets) {
                    if (!std::ranges::contains(available, tag))
                        return std::unexpected("TUN rule-set reference not found: " + tag);
                }
            }
        }
        if (check_unused) for (auto const& name : available) {
            bool used = std::ranges::contains(used_by_rules, name) ||
                std::ranges::any_of(config.inbounds, [&](auto const& in) {
                    return in.tun && (std::ranges::contains(in.tun->route_address_sets, name) ||
                        std::ranges::contains(in.tun->route_exclude_address_sets, name));
                });
            if (!used) return std::unexpected("unreferenced rule-set");
        }
        return {};
    }
}
