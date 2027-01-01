module config;
import std;
import config.kdl_common;
import encoding.base64;
import glaze;
import platform.ip_address;

namespace config {
    using namespace config::kdl;
    auto parse_plugin_spec(Node&, std::optional<PluginSpec>&) -> std::expected<void, std::string>;
    auto parse_stream_transport(Node const&, bool)
        -> std::expected<std::variant<HttpUpgradeTransport, GrpcTransport, HttpChannelProfile>, std::string>;
    auto parse_inbound_multiplex(Node const&) -> std::expected<InboundMultiplexConfig,std::string>;
    auto parse_finalmask(Node const&) -> std::expected<net::finalmask::Config,std::string>;

    [[gnu::cold, clang::minsize]] auto parse_reality_client(Node const& field) -> std::expected<RealityClient, std::string> {
        if (field.tag || !field.arguments.empty() || !field.properties.empty()) return error("invalid TLS REALITY");
        RealityClient reality;
        bool public_seen=false, short_seen=false, mldsa_seen=false;
        auto decode = [](std::string_view text, auto& bytes, bool exact) {
            if (text.empty()) return !exact;
            auto count = parse_hex_bytes(text, bytes);
            return count && (!exact || *count == bytes.size());
        };
        for (auto const& item : field.children) {
            auto value=scalar(item);
            if (item.name=="public-key" && !public_seen && value) {
                if (decode(*value,reality.public_key,true)) public_seen=true;
                else if (auto b64=encoding::decode_base64url(*value,true,32); b64 && b64->size()==32) {
                    std::ranges::copy(*b64, reality.public_key.begin());
                    public_seen=true;
                } else return error("invalid TLS REALITY public-key");
            }
            else if (item.name=="short-id" && !short_seen && value && decode(*value,reality.short_id,false)) short_seen=true;
            else if (item.name=="mldsa65-verify" && !mldsa_seen && value) {
                auto decoded=encoding::decode_base64url(*value,true,1952);
                if (!decoded || decoded->size()!=1952) return error("invalid TLS REALITY mldsa65-verify");
                reality.mldsa65_verify=std::move(*decoded);
                mldsa_seen=true;
            } else return error("invalid TLS REALITY field");
        }
        if (!public_seen) return error("TLS REALITY requires public-key");
        return reality;
    }

    [[gnu::cold, clang::minsize]] auto parse_stream_tls(Node const& child, StreamInbound& profile) -> std::expected<void, std::string> {
        if (child.tag || !child.arguments.empty() || !child.properties.empty()) return error("invalid stream TLS");
        bool reload_seen = false;
        for (auto const& field : child.children) {
            if (field.name == "reality") {
                if (profile.reality || field.tag || !field.arguments.empty() || !field.properties.empty())
                    return error("invalid inbound Reality");
                auto& reality = profile.reality.emplace();
                bool skew_seen = false;
                for (auto const& item : field.children) {
                    if (item.name == "max-time-difference") {
                        auto value = item.arguments.size() == 1 ? integer(item.arguments.front()) : std::nullopt;
                        if (skew_seen || item.tag || !item.properties.empty() || !item.children.empty() || !value || *value > 0xffffffffULL)
                            return error("invalid Reality time difference");
                        reality.max_time_difference_seconds = *value;
                        skew_seen = true;
                        continue;
                    }
                    if (item.name == "fallback") {
                        auto host = text_property(item, "host");
                        auto value = property(item, "port");
                        auto fport = value ? integer(*value) : std::nullopt;
                        if (!reality.fallback_host.empty() || item.tag || !item.arguments.empty() || !item.children.empty() || item.properties.size() != 2 ||
                            !host || !endpoint_name(*host) || !fport || !*fport || *fport > 65535)
                            return error("invalid Reality fallback");
                        reality.fallback_host = *host;
                        reality.fallback_port = static_cast<std::uint16_t>(*fport);
                        continue;
                    }
                    auto value = scalar(item);
                    if (!value) return error("invalid inbound Reality field");
                    if (item.name == "fallback-resolver" && !reality.fallback_resolver && valid_name(*value))
                        reality.fallback_resolver = *value;
                    else if (item.name == "private-key-file" && reality.private_key_file.empty() && absolute_path(*value))
                        reality.private_key_file = *value;
                    else if (item.name == "certificate-file" && reality.certificate_file.empty() && absolute_path(*value))
                        reality.certificate_file = *value;
                    else if (item.name == "signing-key-file" && reality.signing_key_file.empty() && absolute_path(*value))
                        reality.signing_key_file = *value;
                    else if (item.name == "mldsa65-seed-file" && reality.mldsa65_seed_file.empty() && absolute_path(*value))
                        reality.mldsa65_seed_file = *value;
                    else if (item.name == "server-name" && endpoint_name(*value) &&
                             !std::ranges::contains(reality.server_names, *value))
                        reality.server_names.push_back(*value);
                    else if (item.name == "short-id" && value->size() <= 16 && value->size() % 2 == 0) {
                        std::array<std::uint8_t, 8> id{};
                        if (!value->empty() && !parse_hex_bytes(*value, id))
                            return error("invalid Reality short ID");
                        if (std::ranges::contains(reality.short_ids, id)) return error("duplicate Reality short ID");
                        reality.short_ids.push_back(id);
                    } else return error("unsupported or duplicate inbound Reality field");
                }
                if (reality.short_ids.empty()) reality.short_ids.push_back(std::array<std::uint8_t, 8>{});
                if (reality.private_key_file.empty() || (reality.certificate_file.empty() != reality.signing_key_file.empty()) ||
                    reality.fallback_host.empty() || reality.server_names.empty())
                    return error("inbound Reality missing required fields");
                continue;
            }
            auto matched = kdl::parse_shared_inbound_tls_field(field, profile.certificate_provider, profile.ech_key_file, &profile.alpn, profile.cert_hot_reload, reload_seen);
            if (!matched) return std::unexpected(std::move(matched.error()));
            if (*matched) continue;
            auto path = scalar(field);
            if (!path || !absolute_path(*path)) return error("stream TLS requires absolute file paths");
            if (field.name == "certificate-file" && profile.certificate_file.empty()) profile.certificate_file = *path;
            else if (field.name == "private-key-file" && profile.private_key_file.empty()) profile.private_key_file = *path;
            else return error("unsupported or duplicate stream TLS field");
        }
        if (profile.reality) {
            if (!profile.certificate_file.empty() || !profile.private_key_file.empty() || !profile.certificate_provider.empty() || profile.cert_hot_reload)
                return error("stream TLS cannot combine Reality with certificate files or certificate-provider");
        } else if (!profile.certificate_provider.empty()) {
            if (!profile.certificate_file.empty() || !profile.private_key_file.empty() || profile.cert_hot_reload)
                return error("stream TLS certificate-provider cannot be combined with static cert/key or cert-hot-reload");
        } else if (profile.certificate_file.empty() || profile.private_key_file.empty())
            return error("stream TLS requires certificate and key, certificate-provider, or Reality");
        return {};
    }

    [[gnu::cold, clang::minsize]] auto parse_stream_inbound(Node& node, std::string_view module, InboundConfig& result)
        -> std::expected<std::uint16_t, std::string> {
        glaze::KdlDocument options;
        if (!module.empty()) result.plugin.emplace().library = std::format("builtin:{}", module);
        else if (!result.plugin) {
            auto parsed = parse_plugin_spec(node, result.plugin);
            if (!parsed) return std::unexpected(std::move(parsed.error()));
        }
        result.type = Inbound::admission;
        auto& profile = result.admission.emplace();
        bool tls = false;
        std::uint16_t port = 0;
        for (auto& child : node.children) {
            if (PluginSpec::is_field(child.name)) {
                if (!module.empty()) return error("unexpected stream declaration field: ", child.name);
                continue;
            }
            if (child.name == "listen") {
                if (port || child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size() != 2)
                    return error("stream requires one listen with host and port");
                auto host = text_property(child, "host");
                auto raw = property(child, "port");
                auto n = raw ? integer(*raw) : std::nullopt;
                auto ip = host ? platform::parse_ip_address(*host) : std::nullopt;
                if (!host || !ip || !n || !*n || *n > 65535) return error("invalid stream listen address");
                result.listen_ipv6 = ip->size == 16;
                result.listen_host = *host;
                result.listen_address = ip->bytes;
                port = static_cast<std::uint16_t>(*n);
            } else if (child.name == "transport") {
                if (profile.transport || profile.grpc || profile.http_channel) return error("duplicate stream listener transport");
                auto transport = parse_stream_transport(child, false);
                if (!transport) return std::unexpected(std::move(transport.error()));
                if (auto* grpc = std::get_if<GrpcTransport>(&*transport)) profile.grpc = std::move(*grpc);
                else if (auto* channel = std::get_if<HttpChannelProfile>(&*transport)) profile.http_channel = std::move(*channel);
                else profile.transport = std::move(std::get<HttpUpgradeTransport>(*transport));
            } else if (child.name == "multiplex") {
                if (profile.multiplex) return error("duplicate stream listener multiplex");
                auto parsed = parse_inbound_multiplex(child);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                profile.multiplex = std::move(*parsed);
            } else if (child.name == "finalmask") {
                if (profile.finalmask) return error("duplicate stream listener finalmask");
                auto parsed = parse_finalmask(child);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                profile.finalmask = std::move(*parsed);
            } else if (child.name == "tls") {
                if (std::exchange(tls, true)) return error("duplicate stream listener tls");
                if (auto ok = parse_stream_tls(child, profile); !ok) return std::unexpected(std::move(ok.error()));
            } else if (!module.empty()) {
                // User names bind quota and accounting before trusted module
                // loading. Only the module interprets credentials and flow.
                if (child.name == "authentication") {
                    for (auto const& user : child.children) {
                        auto name = argument(user);
                        if (user.name != "user" || !name || !valid_name(*name)) return error("invalid stream user");
                        result.user_limits.push_back({*name});
                    }
                }
                options.push_back(std::move(child));
            } else return error("unknown or duplicate stream listener field: ", child.name);
        }
        if (!module.empty()) {
            if (options.empty()) return error("missing stream listener options");
            result.plugin->structured_options = std::move(options);
        }
        if (!port) return error("stream requires a listener");
        if (!tls && (profile.grpc || (profile.transport && profile.transport->websocket)))
            return error("gRPC and WebSocket listeners require authenticated TLS");
        if (profile.http_channel && profile.multiplex && profile.multiplex->enabled)
            return error("HTTP channel listener cannot use nested multiplexing");
        if (profile.http_channel && profile.http_channel->endpoint.version == xhttp::HttpVersion::http3 &&
            (!tls || profile.reality)) return error("HTTP/3 requires ordinary TLS");
        return port;
    }
}
