module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    auto parse_httpupgrade_transport(glaze::KdlNode const&) -> std::expected<HttpUpgradeTransport,std::string>;
    auto parse_tcp_dial_option(kdl::Node const&,TcpSocketOptions&) -> std::expected<bool,std::string>;
    auto parse_quic_ech_field(kdl::Node const&,QuicEchOptions&) -> bool;
    auto parse_outbound_tls_fragment(kdl::Node const&,OutboundTlsFragment&) -> std::expected<void,std::string>;

    namespace {
        auto parse_cc(kdl::Node const& node, std::string& target) -> bool {
            auto value = kdl::scalar(node);
            if (!target.empty() || !value || !kdl::valid_quic_cc(*value)) return false;
            target = *value;
            return true;
        }
        auto parse_tcp_proxy_tls(kdl::Node const& node, std::string* quic_cc = nullptr) -> std::optional<TcpProxyTls> {
            using namespace kdl;
            if (node.tag || !node.arguments.empty() || !node.properties.empty() || node.children.empty())
                return std::nullopt;
            TcpProxyTls result;
            bool verified=false,kx_seen=false,fp_seen=false,frag_seen=false;
            for (auto const& field:node.children) {
                auto value=scalar(field);
                if (field.name=="server-name" && result.server_name.empty() && value && endpoint_name(*value))
                    result.server_name=*value;
                else if (field.name=="ca-file" && result.ca_file.empty() && value && absolute_path(*value))
                    result.ca_file=*value;
                else if (field.name=="certificate-sha256") {
                    if (!parse_certificate_sha256(field,result.certificate_sha256)) return std::nullopt;
                }
                else if (field.name=="key-exchange" && !kx_seen && value) {
                    if (*value=="x25519") result.key_exchange=TlsKeyExchange::x25519;
                    else if (*value=="x25519-mlkem768") result.key_exchange=TlsKeyExchange::x25519_mlkem768;
                    else if (*value=="x25519-mlkem768-only") result.key_exchange=TlsKeyExchange::x25519_mlkem768_only;
                    else return std::nullopt;
                    kx_seen=true;
                }
                else if (field.name=="fingerprint" && !fp_seen && value) {
                    auto fp=parse_tls_fingerprint(*value);
                    if (!fp) return std::nullopt;
                    result.fingerprint=*fp;
                    fp_seen=true;
                }
                else if (field.name=="tls-fragment") {
                    if (std::exchange(frag_seen,true) || !parse_outbound_tls_fragment(field,result.tls_fragment)) return std::nullopt;
                }
                else if (field.name=="alpn") {
                    if (!parse_alpn_list(field,result.alpn)) return std::nullopt;
                }
                else if (quic_cc && field.name == "congestion-control") {
                    if (!parse_cc(field, *quic_cc)) return std::nullopt;
                }
                else if (field.name=="verify" && !verified && boolean(field).value_or(false))
                    verified=true;
                else if (!parse_quic_ech_field(field,result.ech)) return std::nullopt;
            }
            if (!kx_seen && fingerprint_defaults_pq(result.fingerprint))
                result.key_exchange=TlsKeyExchange::x25519_mlkem768;
            if (!verified || result.server_name.empty() ||
                (result.fingerprint==TlsFingerprint::tls12 && result.key_exchange!=TlsKeyExchange::x25519))
                return std::nullopt;
            return result;
        }
    }

    auto parse_plugin_spec(kdl::Node const& node, std::optional<PluginSpec>& result) -> std::expected<void, std::string> {
        auto fail = [&](std::string_view field, std::string_view reason) {
            auto tag = kdl::argument(node);
            return kdl::error(std::format("plugin '{}' {}: {}", tag ? std::string_view(*tag) : std::string_view{}, field, reason));
        };
        auto& spec = result.emplace();
        bool options_seen = false;
        for (auto const& child : node.children) {
            if (child.name == "library") {
                auto path = kdl::scalar(child);
                if (!spec.library.empty() || !path ||
                    !(path->starts_with("builtin:") ? PluginSpec::valid_builtin(std::string_view(*path).substr(8))
                                                     : plugins_supported && kdl::absolute_path(*path)))
                    return fail("library", "expected a declared library");
                spec.library = *path;
            } else if (child.name == "protocol") {
                auto name = kdl::scalar(child);
                if (!spec.protocol.empty()) return fail("protocol", "duplicate name");
                if (!name || !kdl::valid_name(*name) || std::ranges::any_of(*name, [](unsigned char c) {
                    return c <= 0x20 || c == 0x7f || c == '/' || c == '\\';
                })) return fail("protocol", "invalid protocol name");
                spec.protocol = *name;
            } else if (child.name == "host-quic-server") {
                if (!spec.host) spec.host.emplace();
                if (spec.host->server || child.tag || !child.arguments.empty() || !child.properties.empty())
                    return fail(child.name, "expected one server block");
                auto& server = spec.host->server.emplace();
                std::vector<std::string> protocols;
                for (auto const& field : child.children) {
                    if (field.name == "congestion-control") {
                        if (!parse_cc(field, server.congestion)) return fail(child.name, "invalid congestion-control");
                        continue;
                    }
                    if (field.name == "alpn") {
                        if (!kdl::parse_alpn_list(field, protocols)) return fail(child.name, "invalid ALPN");
                        continue;
                    }
                    auto path = kdl::scalar(field);
                    if (!path || !kdl::absolute_path(*path)) return fail(child.name, "expected absolute path");
                    if (field.name == "certificate-file" && server.certificate.empty()) server.certificate = *path;
                    else if (field.name == "private-key-file" && server.key.empty()) server.key = *path;
                    else return fail(child.name, "unknown or duplicate field");
                }
                if (server.certificate.empty() || server.key.empty() || protocols.size() != 1)
                    return fail(child.name, "requires certificate-file, private-key-file and one ALPN");
                server.alpn = std::move(protocols.front());
            } else if (child.name == "host-tls" || child.name == "host-quic") {
                if (!spec.host) spec.host.emplace();
                bool quic = child.name == "host-quic";
                auto& target = quic ? spec.host->quic : spec.host->tls;
                if (target) return fail(child.name, "duplicate setting");
                auto settings = parse_tcp_proxy_tls(child, quic ? &spec.host->congestion : nullptr);
                if (!settings) return fail(child.name, "expected authenticated TLS settings");
                if (settings->ech != QuicEchOptions{}) return fail(child.name, "ECH is unavailable for host streams");
                if (quic && (settings->alpn.size() != 1 || settings->fingerprint == TlsFingerprint::tls12 ||
                             settings->tls_fragment != OutboundTlsFragment{}))
                    return fail(child.name, "requires one ALPN and TLS 1.3 without TCP fragmentation");
                target.emplace(std::move(*settings));
            } else if (child.name == "host-stream" || child.name == "host-password-file") {
                auto value = kdl::scalar(child);
                bool stream = child.name == "host-stream";
                if (!value || !(stream ? kdl::valid_name(*value) : kdl::absolute_path(*value)))
                    return fail(child.name, stream ? "expected outbound name" : "expected absolute path");
                if (!spec.host) spec.host.emplace();
                auto& field = stream ? spec.host->outbound : spec.host->password_file;
                if (!field.empty()) return fail(child.name, "duplicate setting");
                field = *value;
            } else if (child.name == "options") {
                if (std::exchange(options_seen, true)) return fail("options", "duplicate settings");
                if (auto text = kdl::scalar(child)) {
                    if (text->contains('\0')) return fail("options", "string contains NUL");
                    spec.options = *text;
                } else {
                    if (child.tag || !child.arguments.empty() || !child.properties.empty() || child.children.empty())
                        return fail("options", "expected a string or a nonempty KDL block");
                    auto encoded = glaze::write_kdl_document(child.children);
                    if (!encoded) return fail("options", "cannot serialize KDL block");
                    spec.options = std::move(*encoded);
                    spec.structured_options = true;
                }
            }
        }
        if (spec.library.empty()) return fail("library", "missing library");
        return {};
    }

    [[gnu::cold]] auto parse_tcp_proxy_outbound(kdl::Node const& node,TcpProxyProtocol protocol, TcpProxyOutbound& result) -> std::expected<void, std::string> {
        using namespace kdl;
        result.protocol=protocol;
        if (protocol == TcpProxyProtocol::plugin) {
            if (auto ok = parse_plugin_spec(node, result.plugin); !ok) return ok;
        }
        bool timeout_seen=false,authentication_seen=false,udp_seen=false,ver_seen=false,max_seen=false,hs_seen=false,idle_seen=false,mem_seen=false;
        for (auto const& child:node.children) {
            if (result.plugin && PluginSpec::is_field(child.name)) continue;
            if (child.name=="server") {
                auto host=text_property(child,"host");
                auto port=property(child,"port");
                auto number=port ? integer(*port) : std::nullopt;
                if (result.port || child.tag || !child.arguments.empty() || !child.children.empty() ||
                    child.properties.size()!=2 || !host || !endpoint_name(*host) || !number || !*number || *number>65535)
                    return error("invalid TCP proxy outbound server");
                result.host=*host;
                result.port=static_cast<std::uint16_t>(*number);
            } else if (child.name=="http-version" && protocol==TcpProxyProtocol::http_connect) {
                auto v=scalar(child);
                if (std::exchange(ver_seen,true) || !v) return error("invalid HTTP proxy http-version");
                if (*v=="h1") result.http_version=HttpProxyVersion::h1;
                else if (*v=="auto") result.http_version=HttpProxyVersion::auto_h2;
                else if (*v=="h2") result.http_version=HttpProxyVersion::h2;
                else if (*v=="h3") result.http_version=HttpProxyVersion::h3;
                else return error("HTTP proxy http-version must be h1, auto, h2 or h3");
            } else if (child.name=="connection-rotation-interval" && protocol==TcpProxyProtocol::http_connect) {
                auto value=scalar(child);
                auto ms=value ? parse_duration_ms(*value) : std::nullopt;
                if (result.connection_rotation_ms || !ms || !*ms) return error("invalid HTTP proxy connection-rotation-interval");
                result.connection_rotation_ms=*ms;
            } else if (child.name=="max-sessions" && protocol==TcpProxyProtocol::http_connect) {
                auto v=integer(child);
                if (std::exchange(max_seen,true) || !v) return error("invalid HTTP proxy max-sessions");
                result.max_sessions=static_cast<std::size_t>(*v);
            } else if (child.name=="handshake-timeout-ms" && protocol==TcpProxyProtocol::http_connect) {
                auto v=integer(child);
                if (std::exchange(hs_seen,true) || !v || !*v || *v>3600000) return error("invalid HTTP proxy handshake-timeout-ms");
                result.handshake_timeout_ms=static_cast<std::uint32_t>(*v);
            } else if (child.name=="idle-timeout-ms" && protocol==TcpProxyProtocol::http_connect) {
                auto v=integer(child);
                if (std::exchange(idle_seen,true) || !v || !*v || *v>86400000) return error("invalid HTTP proxy idle-timeout-ms");
                result.idle_timeout_ms=static_cast<std::uint32_t>(*v);
            } else if (child.name=="native-bytes" && protocol==TcpProxyProtocol::http_connect) {
                auto v=integer(child);
                if (std::exchange(mem_seen,true) || !v || *v<65536 || *v>1024ull*1024*1024) return error("invalid HTTP proxy native-bytes");
                result.native_bytes=static_cast<std::size_t>(*v);
            } else if (!result.plugin && child.name=="authentication") {
                auto username=text_property(child,"username");
                auto password=text_property(child,"password-file");
                if (authentication_seen || child.tag || !child.arguments.empty() || !child.children.empty() ||
                    child.properties.size()!=2 || !username || username->empty() || username->size()>255 ||
                    std::ranges::any_of(*username,[](unsigned char c) {return c<32 || c==127;}) ||
                    (protocol==TcpProxyProtocol::http_connect && username->contains(':')) ||
                    !password || !absolute_path(*password))
                    return error("TCP proxy authentication requires a valid username and absolute password-file");
                result.username=*username;
                result.password_file=*password;
                authentication_seen=true;
            } else if (child.name=="connect-timeout-ms") {
                auto timeout=connect_timeout(child);
                if (timeout_seen || !timeout) return error("invalid TCP proxy outbound connect timeout");
                result.connect_timeout_ms=*timeout;
                timeout_seen=true;
            } else if (child.name=="detour" || child.name=="domain-resolver") {
                auto& dependency=child.name=="detour" ? result.detour : result.bootstrap_resolver;
                auto name=scalar(child);
                if (dependency || !name || !valid_name(*name)) return error("invalid TCP proxy outbound dependency");
                dependency=*name;
            } else if (result.plugin && child.name=="transport") {
                if (result.transport) return error("duplicate plugin transport");
                auto transport=parse_httpupgrade_transport(child);
                if (!transport) return std::unexpected(transport.error());
                result.transport=std::move(*transport);
            } else if (child.name=="tls") {
                if (protocol==TcpProxyProtocol::socks5 || result.tls)
                    return error("tls is supported once on HTTP CONNECT and plugin outbounds");
                result.tls=parse_tcp_proxy_tls(child);
                if (!result.tls) return error("TCP proxy requires authenticated TLS");
            } else if (child.name=="udp") {
                auto enabled=boolean(child);
                if (udp_seen || !enabled) return error("TCP proxy outbound udp requires one boolean");
                result.udp=*enabled;
                udp_seen=true;
            } else if (child.name=="tcp-fast-open") {
                auto enabled=boolean(child);
                if (result.tcp_options.tcp_fast_open || !enabled) return error("invalid TCP proxy outbound tcp-fast-open");
                result.tcp_options.tcp_fast_open=*enabled;
            } else {
                auto option=parse_tcp_dial_option(child,result.tcp_options);
                if (!option) return std::unexpected(option.error());
                if (!*option) return error("unsupported TCP proxy outbound field: "+child.name);
            }
        }
        if (result.transport) {
            if (!result.tls) return error("plugin transport requires authenticated TLS");
            auto const& protocols=result.tls->alpn;
            if (!protocols.empty() && (protocols.size()!=1 || protocols.front()!="http/1.1"))
                return error("plugin transport requires HTTP/1.1 ALPN");
        }
        if (result.connection_rotation_ms && result.http_version==HttpProxyVersion::h1)
            return error("connection rotation requires HTTP/2 or HTTP/3");
        if (!result.port) return error("TCP proxy outbound requires a server");
        if (result.tls && (result.tls->ech.dns || !result.tls->ech.config_file.empty()) &&
            result.tls->fingerprint==TlsFingerprint::tls12)
            return error("TCP proxy ECH requires TLS 1.3");
        if (result.http_version!=HttpProxyVersion::h1 && !result.tls)
            return error("HTTP/2 and HTTP/3 proxy outbounds require TLS");
        if (protocol==TcpProxyProtocol::http_connect && result.udp && result.http_version!=HttpProxyVersion::h3)
            return error("HTTP CONNECT UDP requires http-version \"h3\"");
        if (result.http_version==HttpProxyVersion::h3) {
            if (result.tls && result.tls->fingerprint==TlsFingerprint::tls12)
                return error("HTTP/3 proxy cannot use tls12 fingerprint");
            if (result.tls && (result.tls->tls_fragment.enabled || result.tls->tls_fragment.record_fragment))
                return error("HTTP/3 proxy cannot use TCP TLS fragmentation");
            if (result.tcp_options.tcp_fast_open.value_or(false) || result.tcp_options.tcp_configured())
                return error("TCP-only dial options are not valid for HTTP/3");
        }
        return {};
    }
}
