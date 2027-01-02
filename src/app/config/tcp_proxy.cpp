module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    auto parse_tls_auth_client(kdl::Node const&) -> std::expected<TlsAuthOptions, std::string>;
    auto parse_finalmask(kdl::Node const&) -> std::expected<config::CarrierTransforms, std::string>;
    auto parse_stream_transport(glaze::KdlNode const&, bool)
        -> std::expected<std::variant<HttpUpgradeTransport, HttpTunnelTransport, HttpChannelProfile>, std::string>;
    auto parse_outbound_multiplex(kdl::Node const&) -> std::expected<MultiplexConfig, std::string>;
    auto parse_tcp_dial_option(kdl::Node const&,TcpSocketOptions&) -> std::expected<bool,std::string>;
    auto parse_quic_ech_field(kdl::Node const&,QuicEchOptions&) -> bool;
    auto parse_outbound_tls_fragment(kdl::Node const&,OutboundTlsFragment&) -> std::expected<void,std::string>;

    auto library_reference(kdl::Node const& field) -> std::string const* {
        auto* path = kdl::scalar(field);
        if (!path) return nullptr;
        constexpr std::string_view prefix = "module:";
        bool const valid = path->starts_with(prefix)
            ? PluginSpec::valid_protocol_id(std::string_view(*path).substr(prefix.size()))
            : plugins_supported && kdl::absolute_path(*path);
        return valid ? path : nullptr;
    }

    namespace {
        auto parse_cc(kdl::Node const& node, std::string& target) -> bool {
            auto value = kdl::scalar(node);
            if (!target.empty() || !value || !kdl::valid_quic_cc(*value)) return false;
            target = *value;
            return true;
        }
        [[nodiscard]] auto parse_tcp_proxy_tls(kdl::Node const& node, std::string* quic_cc = nullptr,
                                               bool stream = false) -> std::expected<TcpProxyTls, std::string> {
            using namespace kdl;
            if (node.tag || !node.arguments.empty() || !node.properties.empty() || node.children.empty())
                return error("TLS requires a block of settings");
            TcpProxyTls result;
            bool verified = false, exchange = false, fingerprint = false, fragment = false;
            for (auto const& field : node.children) {
                auto value = scalar(field);
                if (field.name == "server-name" && result.server_name.empty() && value && endpoint_name(*value)) {
                    result.server_name = *value;
                } else if (field.name == "ca-file" && result.ca_file.empty() && value && absolute_path(*value)) {
                    result.ca_file = *value;
                } else if (field.name == "certificate-sha256") {
                    if (auto parsed = parse_certificate_sha256(field, result.certificate_sha256); !parsed)
                        return std::unexpected(std::move(parsed.error()));
                } else if (stream && (field.name == "reality" || field.name == "authentication") && !result.authentication) {
                    auto parsed = parse_tls_auth_client(field);
                    if (!parsed) return std::unexpected(std::move(parsed.error()));
                    result.authentication = std::make_shared<TlsAuthOptions>(std::move(*parsed));
                } else if (stream && field.name == "record-size-limit" && !result.record_size_limit) {
                    auto limit = integer(field);
                    if (!limit || *limit < 64 || *limit > 16385)
                        return error("TLS record-size-limit must be 64..16385");
                    result.record_size_limit = static_cast<std::uint16_t>(*limit);
                } else if (field.name == "key-exchange" && !std::exchange(exchange, true) && value) {
                    if (*value == "x25519") result.key_exchange = TlsKeyExchange::x25519;
                    else if (*value == "x25519-mlkem768") result.key_exchange = TlsKeyExchange::x25519_mlkem768;
                    else if (*value == "x25519-mlkem768-only") result.key_exchange = TlsKeyExchange::x25519_mlkem768_only;
                    else return error("invalid TLS key exchange");
                } else if (field.name == "fingerprint" && !std::exchange(fingerprint, true) && value) {
                    auto fp = parse_tls_fingerprint(*value);
                    if (!fp) return error("invalid TLS fingerprint");
                    result.fingerprint = *fp;
                } else if (field.name == "tls-fragment" && !std::exchange(fragment, true)) {
                    if (auto parsed = parse_outbound_tls_fragment(field, result.tls_fragment); !parsed)
                        return std::unexpected(std::move(parsed.error()));
                } else if (field.name == "alpn") {
                    if (auto parsed = parse_alpn_list(field, result.alpn); !parsed)
                        return std::unexpected(std::move(parsed.error()));
                } else if (quic_cc && field.name == "congestion-control") {
                    if (!parse_cc(field, *quic_cc)) return error("invalid or duplicate QUIC congestion-control");
                } else if (field.name == "verify" && !verified && boolean(field).value_or(false)) {
                    verified = true;
                } else if (!parse_quic_ech_field(field, result.ech)) {
                    return error("unsupported, invalid or duplicate TLS field: ", field.name);
                }
            }
            if (!exchange && (result.authentication || fingerprint_defaults_pq(result.fingerprint)))
                result.key_exchange = TlsKeyExchange::x25519_mlkem768;
            if (result.authentication && (verified || !result.ca_file.empty() || !result.certificate_sha256.empty() ||
                result.fingerprint == TlsFingerprint::tls12 || result.ech.dns || !result.ech.config_file.empty()))
                return error("A TLS authentication role cannot be combined with certificate verification, TLS 1.2 or ECH");
            if ((!verified && !result.authentication) || result.server_name.empty())
                return error("TCP proxy requires authenticated TLS and a server-name");
            if (result.fingerprint == TlsFingerprint::tls12 &&
                (result.key_exchange != TlsKeyExchange::x25519 || result.record_size_limit))
                return error("TLS 1.2 fingerprint requires X25519 and cannot use record-size-limit");
            return result;
        }
    }

    [[gnu::cold]] static auto parse_plugin_fields(kdl::Node& node, PluginSpec& spec,
        kdl::Node*& block) -> std::expected<void, std::string> {
        auto fail = [&](std::string_view field, std::string_view reason) {
            auto tag = kdl::argument(node);
            return kdl::error({"plugin '", tag ? std::string_view(*tag) : std::string_view{}, "' ", field, ": ", reason});
        };
        bool options_seen = false;
        for (auto& child : node.children) {
            if (child.name == "library") {
                auto path = library_reference(child);
                if (!spec.library.empty() || !path) return fail("library", "expected a declared library");
                spec.library = *path;
            } else if (child.name == "protocol") {
                auto name = kdl::scalar(child);
                if (!spec.protocol.empty()) return fail("protocol", "duplicate name");
                if (!name || !PluginSpec::valid_protocol_id(*name)) return fail("protocol", "invalid protocol name");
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
                if (!settings) return fail(child.name, settings.error());
                if (settings->ech != QuicEchOptions{}) return fail(child.name, "ECH is unavailable for host streams");
                if (quic && (settings->alpn.size() != 1 || settings->fingerprint == TlsFingerprint::tls12 ||
                             settings->tls_fragment != OutboundTlsFragment{}))
                    return fail(child.name, "requires one ALPN and TLS 1.3 without TCP fragmentation");
                target.emplace(std::move(*settings));
            } else if (child.name == "host-key-file") {
                auto path = kdl::scalar(child);
                if (!path || !kdl::absolute_path(*path)) return fail(child.name, "expected absolute path");
                if (!spec.host) spec.host.emplace();
                spec.host->key_files.push_back(*path);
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
                    block = &child;
                }
            }
        }
        if (spec.library.empty()) return fail("library", "missing library");
        return {};
    }

    auto parse_plugin_spec(kdl::Node& node, std::optional<PluginSpec>& result)
        -> std::expected<void, std::string> {
        kdl::Node* block = nullptr;
        auto& spec = result.emplace();
        if (auto ok = parse_plugin_fields(node, spec, block); !ok) return ok;
        if (block) spec.structured_options = std::move(block->children);
        return {};
    }

    // The transport filters host-only fields and supplies the final option
    // block. Validate the envelope without copying the original tree first.
    auto parse_transport_plugin(kdl::Node& node, PluginSpec& result)
        -> std::expected<void, std::string> {
        kdl::Node* block = nullptr;
        PluginSpec spec;
        if (auto ok = parse_plugin_fields(node, spec, block); !ok) return ok;
        if (spec.host || !block)
            return kdl::error("transport plugin requires structured options and no host-* fields");
        result = std::move(spec);
        return {};
    }

    [[gnu::cold]] static auto parse_tcp_carrier(kdl::Node& node, TcpProxyProtocol protocol,
        TcpProxyOutbound& result, std::string_view module) -> std::expected<void, std::string> {
        using namespace kdl;
        glaze::KdlDocument options;
        auto has = [&](std::string_view field) { return std::ranges::contains(node.children, field, &Node::name); };
        if (!module.empty()) {
            result.udp = true;
            result.plugin.emplace().library = std::format("module:{}", module);
        } else if (protocol == TcpProxyProtocol::plugin) {
            if (auto ok = parse_plugin_spec(node, result.plugin); !ok) return ok;
            if (has("http-version")) {
                if (result.plugin->host || (has("options") && !result.plugin->structured_options))
                    return error("HTTP stream plugins require structured options and HTTP transport fields");
                protocol = TcpProxyProtocol::http_connect;
            }
        }
        result.protocol = protocol;
        bool timeout_seen=false,authentication_seen=false,udp_seen=false,ver_seen=false,max_seen=false,hs_seen=false,idle_seen=false,mem_seen=false;
        for (auto& child:node.children) {
            if (result.plugin && PluginSpec::is_field(child.name)) {
                if (!module.empty()) return error("unexpected stream declaration field: ", child.name);
                continue;
            }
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
            } else if (child.name == "datagram-library" && protocol == TcpProxyProtocol::http_connect) {
                auto path = library_reference(child);
                if (!path || !result.datagram_library.empty()) return error("invalid or duplicate HTTP proxy datagram-library");
                result.datagram_library = *path;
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
            } else if (protocol != TcpProxyProtocol::plugin && child.name=="authentication") {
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
            } else if (protocol == TcpProxyProtocol::plugin && child.name=="transport") {
                if (result.transport || result.http_tunnel || result.http_channel) return error("duplicate plugin transport");
                auto transport = parse_stream_transport(child, true);
                if (!transport) return std::unexpected(std::move(transport.error()));
                if (auto* tunnel = std::get_if<HttpTunnelTransport>(&*transport)) result.http_tunnel = std::move(*tunnel);
                else if (auto* http = std::get_if<HttpUpgradeTransport>(&*transport)) result.transport = std::move(*http);
                else result.http_channel.emplace(std::move(std::get<HttpChannelProfile>(*transport)));
            } else if (protocol == TcpProxyProtocol::plugin && child.name == "finalmask") {
                if (result.finalmask) return error("duplicate plugin finalmask");
                auto mask = parse_finalmask(child);
                if (!mask) return std::unexpected(std::move(mask.error()));
                result.finalmask.emplace(std::move(*mask));
            } else if (child.name=="tls") {
                if (protocol==TcpProxyProtocol::socks5 || result.tls)
                    return error("tls is supported once on HTTP CONNECT and plugin outbounds");
                auto tls = parse_tcp_proxy_tls(child, nullptr, protocol == TcpProxyProtocol::plugin);
                if (!tls) return std::unexpected(std::move(tls.error()));
                result.tls.emplace(std::move(*tls));
            } else if (child.name == "multiplex" && protocol == TcpProxyProtocol::plugin) {
                if (result.multiplex) return error("duplicate plugin multiplex");
                auto mux = parse_outbound_multiplex(child);
                if (!mux) return std::unexpected(std::move(mux.error()));
                result.multiplex = std::move(*mux);
            } else if (child.name == "udp-mode" && protocol == TcpProxyProtocol::plugin && module.empty()) {
                auto mode = scalar(child);
                if (udp_seen || !mode || *mode != "native") return error("invalid plugin udp-mode");
                result.plugin->native_datagrams = result.udp = udp_seen = true;
            } else if (child.name=="udp" && module.empty() && protocol != TcpProxyProtocol::http_connect) {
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
                if (!option) return std::unexpected(std::move(option.error()));
                if (!*option) {
                    if (module.empty()) return error("unsupported TCP proxy outbound field: ", child.name);
                    options.push_back(std::move(child));
                }
            }
        }
        if (!module.empty()) {
            if (options.empty()) return error("missing stream plugin options");
            result.plugin->structured_options = std::move(options);
        }
        if (result.http_channel) {
            if (result.detour || result.tcp_options.tcp_fast_open.value_or(false) ||
                (result.multiplex && result.multiplex->enabled) ||
                (result.tls && result.tls->fingerprint == TlsFingerprint::tls12))
                return error("invalid HTTP channel transport layering");
            if (result.http_channel->endpoint.version == http::channel::HttpVersion::http3 &&
                (!result.tls || result.tls->authentication || result.tls->tls_fragment.enabled ||
                 result.tls->tls_fragment.record_fragment)) return error("HTTP/3 channel requires ordinary TLS");
        }
        if (!result.tls && result.http_tunnel) return error("HTTP tunnels require TLS");
        if (result.tls && (result.transport || result.http_tunnel)) {
            auto const& protocols = result.tls->alpn;
            if (!protocols.empty() && !std::ranges::contains(protocols, result.http_tunnel ? "h2" : "http/1.1"))
                return error(result.http_tunnel ? "HTTP tunnel requires HTTP/2 ALPN" : "plugin transport requires HTTP/1.1 ALPN");
        }
        if (!result.datagram_library.empty()) {
            if (result.http_version != HttpProxyVersion::h3 || result.plugin)
                return error("HTTP proxy datagram-library requires HTTP/3 CONNECT");
            result.udp = true;
        }
        if (protocol == TcpProxyProtocol::http_connect && result.plugin &&
            (result.udp || (result.http_version != HttpProxyVersion::h2 && result.http_version != HttpProxyVersion::h3)))
            return error("HTTP stream plugins require http-version h2 or h3 with UDP disabled");
        if (result.connection_rotation_ms && result.http_version==HttpProxyVersion::h1)
            return error("connection rotation requires HTTP/2 or HTTP/3");
        if (!result.port) return error("TCP proxy outbound requires a server");
        if (result.tls && (result.tls->ech.dns || !result.tls->ech.config_file.empty()) &&
            result.tls->fingerprint==TlsFingerprint::tls12)
            return error("TCP proxy ECH requires TLS 1.3");
        if (result.http_version!=HttpProxyVersion::h1 && !result.tls)
            return error("HTTP/2 and HTTP/3 proxy outbounds require TLS");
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

    auto parse_tcp_proxy_outbound(kdl::Node& node, TcpProxyProtocol protocol, TcpProxyOutbound& result)
        -> std::expected<void, std::string> {
        auto parsed = parse_tcp_carrier(node, protocol, result, {});
        if (!parsed || protocol != TcpProxyProtocol::socks5) return parsed;
        auto& plugin = result.plugin.emplace();
        plugin.library = "module:socks5";
        if (!result.username.empty()) {
            glaze::KdlDocument options;
            options.push_back({.name = "username", .arguments = {{std::exchange(result.username, {}), {}}}});
            options.push_back({.name = "password-file", .arguments = {{std::exchange(result.password_file, {}), {}}}});
            plugin.structured_options = std::move(options);
        }
        return {};
    }
    auto parse_stream_outbound(kdl::Node& node, std::string_view module, TcpProxyOutbound& result)
        -> std::expected<void, std::string> {
        return parse_tcp_carrier(node, TcpProxyProtocol::plugin, result, module);
    }
}
