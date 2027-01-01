module config;
import std;
import glaze;
import config.kdl_common;
import platform.ip_address;

namespace config {
    auto parse_tcp_proxy_outbound(kdl::Node&, TcpProxyProtocol, TcpProxyOutbound&)
        -> std::expected<void, std::string>;
    auto parse_stream_transport(glaze::KdlNode const&,bool)
        -> std::expected<std::variant<HttpUpgradeTransport,GrpcTransport,HttpChannelProfile>,std::string>;
    auto parse_inbound_multiplex(glaze::KdlNode const&) -> std::expected<InboundMultiplexConfig,std::string>;
    namespace {
        using kdl::Node;
        using kdl::argument;
        using kdl::error;
        using kdl::integer;
        using kdl::property;
        using kdl::scalar;
        auto parse_fallback_node(Node const& node,std::size_t arg_idx,std::string_view label) -> std::expected<FallbackTarget,std::string> {
            if (node.tag || !node.children.empty()) return error("invalid ", label);
            if (node.properties.empty() && node.arguments.size()==arg_idx+1) {
                auto raw=kdl::string(node.arguments[arg_idx]);
                auto parsed=raw ? kdl::parse_host_port_endpoint(*raw) : std::nullopt;
                if (!parsed) return error("invalid ", label, " endpoint");
                return FallbackTarget{std::move(parsed->first),parsed->second};
            }
            if (node.arguments.size()==arg_idx && node.properties.size()==2) {
                auto host=kdl::text_property(node,"host"); auto pv=property(node,"port");
                auto port=pv ? integer(*pv) : std::nullopt;
                if (!host || !kdl::endpoint_name(*host) || !port || !*port || *port>65535)
                    return error("invalid ", label, " endpoint");
                return FallbackTarget{*host,static_cast<std::uint16_t>(*port)};
            }
            return error("invalid ", label, " syntax");
        }
        auto parse_alpn_fallback_entry(Node const& node,std::string_view alpn_raw,std::size_t target_idx,
            std::vector<std::pair<std::string,FallbackTarget>>& out) -> std::expected<void,std::string> {
            if (alpn_raw.empty() || alpn_raw.size()>255 ||
                !std::ranges::all_of(alpn_raw,[](unsigned char c) { return c>=33 && c<=126; }) ||
                std::ranges::any_of(out,[&](auto const& kv) { return kv.first==alpn_raw; }))
                return error("invalid or duplicate Trojan fallback-for-alpn");
            auto target=parse_fallback_node(node,target_idx,"Trojan fallback-for-alpn");
            if (!target) return std::unexpected(std::move(target.error()));
            out.emplace_back(std::string(alpn_raw),std::move(*target));
            return {};
        }
    }
    [[gnu::cold, clang::minsize]] auto parse_password_tls_inbound(Node const& node, std::string_view kind, InboundConfig& result)
        -> std::expected<std::uint16_t, std::string> {
        bool const external = kind == "plugin";
        bool const admission = external || kind == "trojan";
        std::string_view label = external ? "TLS plugin" : kind;
        auto tag=argument(node),type=kdl::text_property(node,"type");
        if (!tag || !kdl::valid_name(*tag) || node.properties.size()!=1 || !type || *type!=kind) return error("invalid ", label, " inbound");
        result.type = Inbound::admission;
        auto& config = result.admission.emplace();
        if (!external) result.plugin.emplace().library = std::format("builtin:{}", kind);
        bool listen=false,auth=false,tls=false;
        for (auto const& child:node.children) {
            if (external && PluginSpec::is_field(child.name)) continue;
            if (child.name=="listen") {
                auto host=kdl::text_property(child,"host"); auto value=property(child,"port");
                auto port=value ? integer(*value) : std::nullopt;
                if (listen || child.tag || !child.arguments.empty() || !child.children.empty() || child.properties.size()!=2 ||
                    !host || !port || !*port || *port>65535) return error("invalid ", label, " listen endpoint");
                auto address = platform::parse_ip_address(*host);
                if (!address) return error(label, " listen host must be a numeric IP without a zone");
                result.listen_ipv6 = address->size == 16;
                result.listen_host = *host;
                result.listen_address = address->bytes;
                result.port=static_cast<std::uint16_t>(*port);listen=true;
            } else if (child.name=="authentication") {
                if (auth || child.tag || !child.arguments.empty() || !child.properties.empty()) return error("invalid ", label, " authentication");
                std::unordered_set<std::string_view> seen_tags;
                seen_tags.reserve(child.children.size());
                config.users.reserve(child.children.size());
                for (auto const& user:child.children) {
                    auto tag=argument(user),file=kdl::text_property(user,"password-file");
                    if (user.name!="user" || !tag || !kdl::valid_name(*tag) || !file || !kdl::absolute_path(*file) || user.properties.size()!=1 ||
                        !user.children.empty() || !seen_tags.insert(*tag).second)
                        return error("invalid or duplicate ", label, " user");
                    config.users.push_back({*tag,*file});
                }
                if (config.users.empty()) return error(label, " requires at least one user");
                auth=true;
            } else if (child.name=="tls") {
                if (tls) return error("duplicate ", label, " TLS");
                auto* alpn = &config.alpn;
                if (auto ok=kdl::parse_inbound_tls(child,config,alpn); !ok)
                    return std::unexpected(std::move(ok.error()));
                tls=true;
            } else if (child.name=="fallback" && admission) {
                if (config.fallback) return error("duplicate Trojan fallback");
                auto parsed=parse_fallback_node(child,0,"Trojan fallback");
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                config.fallback=std::move(*parsed);
            } else if (child.name=="fallback-for-alpn" && admission) {
                if (!child.children.empty()) {
                    if (child.tag || !child.arguments.empty() || !child.properties.empty())
                        return error("invalid Trojan fallback-for-alpn block");
                    for (auto const& entry:child.children) {
                        if (auto ok=parse_alpn_fallback_entry(entry,entry.name,0,config.fallback_for_alpn); !ok) return std::unexpected(std::move(ok.error()));
                    }
                } else {
                    auto alpn=child.arguments.empty() ? nullptr : kdl::string(child.arguments.front());
                    if (!alpn) return error("invalid Trojan fallback-for-alpn");
                    if (auto ok=parse_alpn_fallback_entry(child,*alpn,1,config.fallback_for_alpn); !ok) return std::unexpected(std::move(ok.error()));
                }
            } else if (child.name=="transport") {
                if (config.transport || config.grpc) return error("duplicate ", label, " transport");
                auto parsed=parse_stream_transport(child,false);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                if (auto* gr=std::get_if<GrpcTransport>(&*parsed)) config.grpc=std::move(*gr);
                else if (auto* hu=std::get_if<HttpUpgradeTransport>(&*parsed)) config.transport=std::move(*hu);
                else return error(label, " transport supports websocket, httpupgrade or grpc");
            } else if (child.name=="multiplex" && admission) {
                if (config.multiplex) return error("duplicate ", label, " multiplex");
                auto parsed=parse_inbound_multiplex(child);
                if (!parsed) return std::unexpected(std::move(parsed.error()));
                config.multiplex=std::move(*parsed);
            } else return error({"unsupported ", label, " inbound field: ", child.name});
        }
        if (!listen || !auth || !tls) return error(label, " inbound requires listen, authentication and TLS");
        return result.port;
    }

    // Only translate the native spelling. Both library sources enter the
    // same TCP parser, including the TLS policy, detour and socket options.
    [[gnu::cold, clang::minsize]] auto parse_password_tls_outbound(
        Node& node, std::string_view kind, TcpProxyOutbound& result) -> std::expected<void, std::string> {
        Node carrier{.name = node.name, .arguments = node.arguments};
        carrier.children.reserve(node.children.size() + 1);
        carrier.children.push_back(Node{.name = "library", .arguments = {{std::format("builtin:{}", kind), {}}}});
        Node options{.name = "options"};
        bool authentication = false;
        for (auto& child : node.children) {
            if (child.name == "authentication") {
                if (std::exchange(authentication, true) || child.tag || !child.arguments.empty() ||
                    !child.properties.empty() || child.children.size() != 1 ||
                    child.children.front().name != "password-file")
                    return error(kind, " requires one password-file");
                auto file = scalar(child.children.front());
                if (!file || !kdl::absolute_path(*file)) return error(kind, " password-file must be absolute");
                carrier.children.push_back(Node{.name = "host-password-file", .arguments = {{*file, {}}}});
            } else if (kind == "anytls" && child.name == "pool") {
                options.children.push_back(std::move(child));
            } else {
                if (PluginSpec::is_field(child.name) || child.name == "http-version" ||
                    child.name == "udp-mode" || child.name == "udp" || (child.name == "multiplex" && kind != "trojan"))
                    return error({"unsupported ", kind, " outbound field: ", child.name});
                carrier.children.push_back(std::move(child));
            }
        }
        if (!authentication) return error(kind, " requires server, authentication and TLS");
        if (!options.children.empty()) carrier.children.push_back(std::move(options));
        result.udp = true;
        auto parsed = parse_tcp_proxy_outbound(carrier, TcpProxyProtocol::plugin, result);
        if (!parsed) return error(kind, " outbound: ", parsed.error());
        if (!result.tls || result.tls->reality) return error(kind, " requires authenticated TLS");
        if (result.http_channel) return error(kind, " transport supports websocket, httpupgrade or grpc");
        if (result.detour && result.tcp_options.tcp_fast_open)
            return error("tcp-fast-open belongs to the physical outbound");
        return {};
    }
}
