// Reject removed input formats before converting an imported document.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        auto check_tls_deprecated(JsonVal const* tls, std::string_view ctx) -> std::expected<void, std::string> {
            if (!tls || tls->kind != JsonVal::Kind::obj_v) return {};
            if (tls->get("record_fragment"))
                return provider_error(ctx, ": deprecated 'tls.record_fragment'; use 'tls.fragment' = 'record'");
            if (auto* f = tls->get("fragment"); f && (f->kind != JsonVal::Kind::str_v ||
                (!f->sval.empty() && f->sval != "segment" && f->sval != "record")))
                return provider_error(ctx, ": unsupported 'tls.fragment'; expected an empty string, 'segment' or 'record'");
            if (tls->get("fragment_fallback_delay"))
                return provider_error(ctx, ": unsupported 'tls.fragment_fallback_delay'");
            if (tls->get("acme"))
                return std::unexpected(std::string(ctx) + ": deprecated inline 'tls.acme' is removed; use top-level 'certificate_providers'");
            if (auto* ech = tls->get("ech"); ech && ech->kind == JsonVal::Kind::obj_v) {
                if (ech->get("pq_signature_schemes_enabled"))
                    return std::unexpected(std::string(ctx) + ": deprecated 'tls.ech.pq_signature_schemes_enabled' was removed in sing-box v1.13");
                if (ech->get("dynamic_record_sizing_disabled"))
                    return std::unexpected(std::string(ctx) + ": deprecated 'tls.ech.dynamic_record_sizing_disabled' was removed in sing-box v1.13");
            }
            return {};
        }

        auto check_numeric_fallback_delay(JsonVal const& obj, std::string_view ctx) -> std::expected<void, std::string> {
            if (auto* fd = obj.get("fallback_delay");
                fd && (fd->kind == JsonVal::Kind::int_v || fd->kind == JsonVal::Kind::dbl_v)) {
                return std::unexpected(std::string(ctx) +
                    ": deprecated numeric 'fallback_delay' is removed in sing-box v1.17; use a duration string (e.g. \"300ms\")");
            }
            return {};
        }

        auto check_route_rule_deprecated(JsonVal const& r, unsigned depth = 0) -> std::expected<void, std::string> {
            if (depth > 16 || r.kind != JsonVal::Kind::obj_v) return {};
            if (r.get("tls_record_fragment"))
                return provider_error("route.rules[]: deprecated 'tls_record_fragment'; use 'tls_fragment' = 'record'");
            if (auto* f = r.get("tls_fragment"); f && (f->kind != JsonVal::Kind::str_v ||
                (!f->sval.empty() && f->sval != "record")))
                return provider_error("route.rules[]: unsupported 'tls_fragment'; expected an empty string or 'record'");
            if (r.get("geoip"))
                return provider_error("route.rules[]: deprecated 'geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("geosite"))
                return provider_error("route.rules[]: deprecated 'geosite' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("source_geoip"))
                return provider_error("route.rules[]: deprecated 'source_geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("rule_set_ipcidr_match_source"))
                return provider_error("route.rules[]: deprecated 'rule_set_ipcidr_match_source' was removed in sing-box v1.10; use 'rule_set_ip_cidr_match_source'");
            if (r.get("rule_set_ip_cidr_accept_empty"))
                return provider_error("route.rules[]: deprecated 'rule_set_ip_cidr_accept_empty' is scheduled for removal in sing-box v1.16");
            if (auto ok = check_numeric_fallback_delay(r, "route.rules[]"); !ok) return ok;
            if (auto* subs = r.get("rules"); subs && subs->kind == JsonVal::Kind::arr_v) {
                for (auto const& sub : subs->arr)
                    if (auto ok = check_route_rule_deprecated(sub, depth + 1); !ok) return ok;
            }
            return {};
        }

        auto check_dns_rule_deprecated(JsonVal const& r, unsigned depth = 0) -> std::expected<void, std::string> {
            if (depth > 16 || r.kind != JsonVal::Kind::obj_v) return {};
            if (r.get("outbound"))
                return provider_error("dns.rules[]: deprecated 'outbound' was removed in sing-box v1.14; use 'route.default_domain_resolver' or outbound 'domain_resolver'");
            if (r.get("geoip") || r.get("geosite") || r.get("source_geoip"))
                return provider_error("dns.rules[]: deprecated 'geoip'/'geosite'/'source_geoip' was removed in sing-box v1.12; migrate to 'rule_set'");
            if (r.get("rule_set_ipcidr_match_source"))
                return provider_error("dns.rules[]: deprecated 'rule_set_ipcidr_match_source' was removed in sing-box v1.10; use 'rule_set_ip_cidr_match_source'");
            if (r.get("rule_set_ip_cidr_accept_empty"))
                return provider_error("dns.rules[]: deprecated 'rule_set_ip_cidr_accept_empty' is scheduled for removal in sing-box v1.16");
            if (r.get("strategy"))
                return provider_error("dns.rules[]: deprecated DNS rule 'strategy' is scheduled for removal in sing-box v1.16");
            auto* response = r.get("match_response");
            if (response && response->kind != JsonVal::Kind::bool_v &&
                (response->kind != JsonVal::Kind::str_v || response->sval.empty()))
                return provider_error("dns.rules[]: match_response must be a boolean or a non-empty evaluation tag");
            bool matching_response = response && (response->kind == JsonVal::Kind::str_v || response->bval);
            auto* ptr = r.get("ip_match_ptr");
            if (ptr && ptr->kind != JsonVal::Kind::bool_v) return provider_error("dns.rules[]: ip_match_ptr must be a boolean");
            if (ptr && ptr->bval && (matching_response || get_bool(r, "rule_set_ip_cidr_match_source")))
                return provider_error("dns.rules[]: ip_match_ptr conflicts with response or source matching");
            if ((r.get("ip_cidr") || r.get("ip_is_private") || r.get("ip_accept_any")) &&
                !matching_response && !(ptr && ptr->bval))
                return provider_error("dns.rules[]: address filters require match_response or ip_match_ptr");
            if (auto ok = check_numeric_fallback_delay(r, "dns.rules[]"); !ok) return ok;
            if (auto* subs = r.get("rules"); subs && subs->kind == JsonVal::Kind::arr_v) {
                for (auto const& sub : subs->arr)
                    if (auto ok = check_dns_rule_deprecated(sub, depth + 1); !ok) return ok;
            }
            return {};
        }

        auto check_inbounds_deprecated(JsonVal const& ins) -> std::expected<void, std::string> {
            for (auto const& in : ins.arr) {
                if (in.kind != JsonVal::Kind::obj_v) continue;
                auto type = lower_ascii(get_str(in, "type"));
                std::string ctx = "inbounds[" + (type.empty() ? std::string("unknown") : type) + "]";
                for (std::string_view k : {"sniff", "sniff_override_destination", "sniff_timeout",
                                           "domain_strategy", "udp_disable_domain_unmapping"}) {
                    if (in.get(k))
                        return std::unexpected(ctx + ": deprecated inbound field '" + std::string(k) +
                            "' was removed in sing-box v1.13; use route.rules[].action (sniff/resolve/route-options)");
                }
                if (in.get("proxy_protocol") || in.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol'/'proxy_protocol_accept_no_header' was removed in sing-box v1.6");
                if (auto ok = check_tls_deprecated(in.get("tls"), ctx); !ok) return ok;
                if (type == "tun") {
                    if (in.get("stack"))
                        return provider_error("inbounds[tun]: deprecated 'stack' is scheduled for removal in sing-box v1.17; Nexus uses its built-in TCP/IP stack");
                    if (in.get("gso"))
                        return provider_error("inbounds[tun]: deprecated 'gso' was removed in sing-box v1.13");
                    if (in.get("endpoint_independent_nat"))
                        return provider_error("inbounds[tun]: deprecated 'endpoint_independent_nat' was removed in sing-box v1.13; use 'udp-mapping' and 'udp-filtering'");
                    for (auto const& [k, _] : in.obj) {
                        if (k.starts_with("inet4_") || k.starts_with("inet6_"))
                            return std::unexpected("inbounds[tun]: deprecated split-stack field '" + k +
                                "' was removed in sing-box v1.10; use unified 'address'/'route_address'/'route_exclude_address'");
                    }
                }
            }
            return {};
        }

        // sing-box MemoryBytes uses powers of 1024 for K/KB and M/MB.
        auto receive_window(JsonVal const* field) -> std::optional<std::uint32_t> {
            if (!field) return 0;
            std::uint32_t value = 0, scale = 1;
            if (field->kind == JsonVal::Kind::int_v) {
                if (field->ival < 0 || field->ival > 64 * 1024 * 1024) return {};
                value = static_cast<std::uint32_t>(field->ival);
            } else if (field->kind == JsonVal::Kind::str_v) {
                auto const text = std::string_view(field->sval);
                auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
                if (ec != std::errc{}) return {};
                auto unit = lower_ascii(trim(text.substr(end - text.data())));
                if (unit == "k" || unit == "kb") scale = 1024;
                else if (unit == "m" || unit == "mb") scale = 1024 * 1024;
                else if (unit != "b") return {};
            } else return {};
            if (value > (64 * 1024 * 1024u) / scale || value * scale < 65536) return {};
            return value * scale;
        }

        auto check_outbounds_deprecated(JsonVal const& obs) -> std::expected<void, std::string> {
            for (auto const& ob : obs.arr) {
                if (ob.kind != JsonVal::Kind::obj_v) continue;
                auto type = lower_ascii(get_str(ob, "type"));
                std::string ctx = "outbounds[" + (type.empty() ? std::string("unknown") : type) + "]";
                if (type == "wireguard")
                    return provider_error("outbounds[wireguard]: deprecated WireGuard outbound was removed in sing-box v1.13; move to top-level endpoints[]");
                if (type == "dns")
                    return provider_error("outbounds[dns]: deprecated 'dns' outbound was removed in sing-box v1.13; use route.rules[].action=\"hijack-dns\"");
                if (type == "shadowsocksr" || type == "ssr")
                    return provider_error("outbounds[shadowsocksr]: excluded legacy protocol 'shadowsocksr' was removed in sing-box v1.6");
                if (type == "vmess")
                    return provider_error("outbounds[vmess]: excluded legacy protocol 'vmess' is not supported by Nexus");
                if (type == "hysteria")
                    return provider_error("outbounds[hysteria]: excluded legacy Hysteria v1 is not supported; use 'hysteria2'");
                if (type == "direct") {
                    if (ob.get("override_address") || ob.get("override_port"))
                        return provider_error("outbounds[direct]: deprecated 'override_address'/'override_port' was removed in sing-box v1.13; use route.rules[].action=\"route-options\"");
                    if (ob.get("proxy_protocol"))
                        return provider_error("outbounds[direct]: deprecated 'proxy_protocol' was removed in sing-box v1.6");
                }
                if (ob.get("proxy_protocol") || ob.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (ob.get("domain_strategy"))
                    return std::unexpected(ctx + ": deprecated dial field 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (auto ok = check_numeric_fallback_delay(ob, ctx); !ok) return ok;
                for (std::string_view hk : {"recv_window_conn", "recv_window", "max_conn_client", "disable_mtu_discovery"}) {
                    if (ob.get(hk))
                        return std::unexpected(ctx + ": deprecated legacy Hysteria field '" + std::string(hk) + "' was removed in sing-box v1.14");
                }
                if (auto* dt = ob.get("detour"); dt && dt->kind != JsonVal::Kind::null_v && dt->kind != JsonVal::Kind::str_v)
                    return std::unexpected(ctx + ": 'detour' must be a string");
                if (auto ok = check_tls_deprecated(ob.get("tls"), ctx); !ok) return ok;
            }
            return {};
        }

        auto check_dns_deprecated(JsonVal const& dns) -> std::expected<void, std::string> {
            if (dns.kind != JsonVal::Kind::obj_v) return {};
            if (dns.get("independent_cache"))
                return provider_error("dns.independent_cache: deprecated field is scheduled for removal in sing-box v1.16");
            if (dns.get("fakeip"))
                return provider_error("dns.fakeip: deprecated top-level fakeip block was removed in sing-box v1.14; use dns.servers[] with type=\"fakeip\"");
            if (auto* srvs = dns.get("servers"); srvs && srvs->kind == JsonVal::Kind::arr_v) {
                for (auto const& s : srvs->arr) {
                    if (s.kind != JsonVal::Kind::obj_v) continue;
                    for (std::string_view lk : {"address", "address_resolver", "address_strategy", "address_fallback_delay"}) {
                        if (s.get(lk))
                            return std::unexpected("dns.servers[]: deprecated legacy field '" + std::string(lk) +
                                "' was removed in sing-box v1.14; use explicit 'type' and 'server'");
                    }
                    if (!s.get("type") || s.get("type")->as_str().empty())
                        return provider_error("dns.servers[]: missing required modern 'type' field (legacy implicit server format removed in sing-box v1.14)");
                    if (s.get("domain_strategy"))
                        return provider_error("dns.servers[]: deprecated 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                    if (s.get("proxy_protocol") || s.get("proxy_protocol_accept_no_header"))
                        return provider_error("dns.servers[]: deprecated 'proxy_protocol'/'proxy_protocol_accept_no_header' was removed in sing-box v1.6");
                    if (auto ok = check_numeric_fallback_delay(s, "dns.servers[]"); !ok) return ok;
                    if (auto* dt = s.get("detour"); dt && dt->kind != JsonVal::Kind::null_v && dt->kind != JsonVal::Kind::str_v)
                        return provider_error("dns.servers[]: 'detour' must be a string");
                    if (auto ok = check_tls_deprecated(s.get("tls"), "dns.servers[]"); !ok) return ok;
                }
            }
            if (auto* rules = dns.get("rules"); rules && rules->kind == JsonVal::Kind::arr_v) {
                for (auto const& r : rules->arr)
                    if (auto ok = check_dns_rule_deprecated(r); !ok) return ok;
            }
            return {};
        }

        auto check_http_clients_deprecated(JsonVal const& hcs) -> std::expected<void, std::string> {
            for (auto const& hc : hcs.arr) {
                if (hc.kind != JsonVal::Kind::obj_v) continue;
                auto tag = get_str(hc, "tag");
                std::string ctx = tag.empty() ? std::string("http_clients[]") : ("http_clients[" + tag + "]");
                if (hc.get("domain_strategy"))
                    return std::unexpected(ctx + ": deprecated dial field 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (hc.get("proxy_protocol") || hc.get("proxy_protocol_accept_no_header"))
                    return std::unexpected(ctx + ": deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (auto ok = check_numeric_fallback_delay(hc, ctx); !ok) return ok;
                if (auto ok = check_tls_deprecated(hc.get("tls"), ctx); !ok) return ok;
            }
            return {};
        }

        auto check_experimental_deprecated(JsonVal const& exp) -> std::expected<void, std::string> {
            if (exp.kind != JsonVal::Kind::obj_v) return {};
            if (auto* cf = exp.get("cache_file"); cf && cf->kind == JsonVal::Kind::obj_v) {
                if (cf->get("store_rdrc") || cf->get("rdrc_timeout"))
                    return provider_error("experimental.cache_file: deprecated 'store_rdrc'/'rdrc_timeout' is scheduled for removal in sing-box v1.16; use 'store_dns'");
            }
            if (auto* ca = exp.get("clash_api"); ca && ca->kind == JsonVal::Kind::obj_v) {
                for (std::string_view ck : {"cache_file", "cache_id", "store_mode", "store_selected", "store_fakeip"}) {
                    if (ca->get(ck))
                        return std::unexpected("experimental.clash_api: deprecated '" + std::string(ck) +
                            "' was removed in sing-box v1.10; use 'experimental.cache_file'");
                }
            }
            return {};
        }
    }

    // The inbound version 5 and the outbound version 4 are different
    // configuration roles. Only the outbound schema belongs here.
    auto parse_snell_options(JsonVal const& ob, ParsedProxy& proxy) -> std::expected<void, std::string> {
        using enum JsonVal::Kind;
        for (auto key : {"password", "user", "user_key", "obfs", "obfs_opts", "obfs_uri"})
            if (ob.get(key)) return provider_error("outbounds[snell]: unsupported field ", key);
        auto* version = ob.get("version");
        if (!version || version->kind != int_v || (version->ival != 4 && version->ival != 6))
            return provider_error("outbounds[snell]: version must be 4 or 6");
        proxy.snell_version = static_cast<int>(version->ival);
        for (auto key : {"psk", "userkey", "mode", "obfs_mode", "obfs_host"})
            if (auto* v = ob.get(key); v && v->kind != str_v)
                return provider_error("outbounds[snell]: expected a string for ", key);
        proxy.secret = get_str(ob, "psk");
        if (proxy.secret.empty()) return provider_error("outbounds[snell]: missing psk");
        proxy.snell_userkey = get_str(ob, "userkey");
        if (auto* reuse = ob.get("reuse")) {
            if (reuse->kind != bool_v) return provider_error("outbounds[snell]: reuse must be a boolean");
            proxy.snell_reuse = reuse->bval;
        }
        if (auto* network = ob.get("network")) {
            bool tcp = false, udp = false;
            auto record = [&](JsonVal const& item) {
                if (item.kind != str_v) return false;
                if (item.sval == "tcp") tcp = true;
                else if (item.sval == "udp") udp = true;
                else return false;
                return true;
            };
            if (network->kind == arr_v && network->arr.empty()) tcp = udp = true;
            else if (!(network->kind == arr_v ? std::ranges::all_of(network->arr, record) : record(*network)))
                return provider_error("outbounds[snell]: invalid network");
            if (!tcp) return provider_error("outbounds[snell]: UDP-only network cannot be represented");
            proxy.udp = udp;
        }
        if (proxy.snell_version == 6) {
            if (ob.get("obfs_mode") || ob.get("obfs_host"))
                return provider_error("outbounds[snell]: obfs_mode and obfs_host require version 4");
            proxy.snell_mode = get_str(ob, "mode");
            auto const& mode = proxy.snell_mode;
            if (!mode.empty() && mode != "default" && mode != "unshaped" && mode != "unsafe-raw")
                return provider_error("outbounds[snell]: unsupported mode");
        } else {
            if (ob.get("mode")) return provider_error("outbounds[snell]: mode requires version 6");
            proxy.obfs = get_str(ob, "obfs_mode");
            proxy.host_header = get_str(ob, "obfs_host");
            if (proxy.obfs != "http" && proxy.obfs != "tls") {
                if (!proxy.obfs.empty() && proxy.obfs != "none")
                    return provider_error("outbounds[snell]: unsupported obfs_mode");
                if (!proxy.host_header.empty())
                    return provider_error("outbounds[snell]: obfs_host requires http or tls");
            }
        }
        return {};
    }

    auto parse_naive_options(JsonVal const& ob, ParsedProxy& proxy) -> std::expected<void, std::string> {
        if (ob.get("quic_session_receive_window"))
            return provider_error("outbounds[naive]: remove quic_session_receive_window; use connection_receive_window");
        if (ob.get("network"))
            return provider_error("outbounds[naive]: use the quic boolean to select HTTP/3");
        if (auto* quic = ob.get("quic")) {
            if (quic->kind != JsonVal::Kind::bool_v) return provider_error("outbounds[naive]: quic must be a boolean");
            if (quic->bval) proxy.naive_protocol = "h3";
        }
        auto stream = receive_window(ob.get("stream_receive_window"));
        auto connection = receive_window(ob.get("connection_receive_window"));
        if (!stream || !connection || (*connection && !*stream) || *stream > *connection)
            return provider_error("outbounds[naive]: require 64 KiB <= stream_receive_window <= connection_receive_window <= 64 MiB");
        proxy.naive_stream_window = *stream;
        proxy.naive_connection_window = *connection;
        return {};
    }

    auto validate_singbox_deprecated(JsonVal const& root) -> std::expected<void, std::string> {
        if (auto* ins = root.get("inbounds"); ins && ins->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_inbounds_deprecated(*ins); !ok) return ok;
        if (auto* obs = root.get("outbounds"); obs && obs->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_outbounds_deprecated(*obs); !ok) return ok;
        if (auto* eps = root.get("endpoints"); eps && eps->kind == JsonVal::Kind::arr_v) {
            for (auto const& ep : eps->arr) {
                if (ep.kind != JsonVal::Kind::obj_v) continue;
                if (ep.get("domain_strategy"))
                    return provider_error("endpoints[]: deprecated 'domain_strategy' was removed in sing-box v1.14; use 'domain_resolver'");
                if (ep.get("proxy_protocol") || ep.get("proxy_protocol_accept_no_header"))
                    return provider_error("endpoints[]: deprecated 'proxy_protocol' was removed in sing-box v1.6");
                if (auto ok = check_numeric_fallback_delay(ep, "endpoints[]"); !ok) return ok;
                if (auto* dt = ep.get("detour"); dt && dt->kind != JsonVal::Kind::null_v && dt->kind != JsonVal::Kind::str_v)
                    return provider_error("endpoints[]: 'detour' must be a string");
                if (auto ok = check_tls_deprecated(ep.get("tls"), "endpoints[]"); !ok) return ok;
            }
        }
        if (auto* hcs = root.get("http_clients"); hcs && hcs->kind == JsonVal::Kind::arr_v)
            if (auto ok = check_http_clients_deprecated(*hcs); !ok) return ok;
        if (auto* route = root.get("route"); route && route->kind == JsonVal::Kind::obj_v) {
            if (route->get("geoip") || route->get("geosite"))
                return provider_error("route: deprecated 'route.geoip'/'route.geosite' was removed in sing-box v1.12; use 'route.rule_set'");
            if (auto* rsets = route->get("rule_set"); rsets && rsets->kind == JsonVal::Kind::arr_v) {
                for (auto const& rs : rsets->arr) {
                    if (rs.kind == JsonVal::Kind::obj_v && rs.get("download_detour"))
                        return provider_error("route.rule_set[]: deprecated 'download_detour' is scheduled for removal in sing-box v1.16; use 'http_client' with top-level 'http_clients'");
                }
            }
            if (auto* rules = route->get("rules"); rules && rules->kind == JsonVal::Kind::arr_v) {
                for (auto const& r : rules->arr)
                    if (auto ok = check_route_rule_deprecated(r); !ok) return ok;
            }
        }
        if (auto* dns = root.get("dns"))
            if (auto ok = check_dns_deprecated(*dns); !ok) return ok;
        if (auto* exp = root.get("experimental"))
            if (auto ok = check_experimental_deprecated(*exp); !ok) return ok;
        return {};
    }
}
