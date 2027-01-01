module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.netbird.config;
import std;
import plugin.netbird.auth;
import plugin.netbird.network_map;
import plugin.netbird.protocol;
import plugin.sdk.bytes;

export namespace netbird {
    inline constexpr std::string_view default_management="https://api.netbird.io";
    inline constexpr std::string_view protocol_version="0.85.0";
    struct DnsRouteRequest {
        std::string name;
        std::vector<nx_mesh_dns_route_answer> answers;
        int status=0;
    };
    struct Config {
        nx_key_services_v1 const& keys;
        nx_wireguard_port_v1 const& wireguard;
        nx_wireguard_batch_v1 const* batch;
        nx_signing_v1 const& signing;
        Address management;
        std::string hostname,platform,setup_key,exit_node;
        std::vector<std::string> exit_names;
        Key node_secret{},node_public{};
        std::optional<AuthKey> auth;
        std::uint16_t mtu=1280;
        bool accept_routes=true,ephemeral=false,identified=false;
        std::atomic_flag in_use{};

        std::mutex status_lock;
        std::string login_url;
        std::vector<std::string> route_domains;
        std::map<std::uint64_t,DnsRouteRequest> route_requests;
        std::atomic<bool> route_pending=false;
        std::uint64_t route_policy=1, next_route_ticket=1;
        Dns dns;
        std::vector<Key> known;
        nx_mesh_path_counts paths{};
        bool registered=false,needs_login=false;
        auto routes_name(std::string_view name) const noexcept -> bool {
            return registered && std::ranges::any_of(route_domains,[&](std::string_view pattern) {
                return pattern.starts_with("*.") ? match_domain(name,pattern.substr(2)) : name==pattern;
            });
        }
        ~Config() {
            nexus::bytes::cleanse(node_secret);
            nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(setup_key.data()),setup_key.size()});
        }
        auto read(nx_options_v1 const& options) -> bool {
            std::set<std::string_view> used;
            std::string_view url=default_management;
            for (auto const& node:std::span(options.nodes,options.count)) {
                auto name=view(node.name);
                auto invalid=[&] { nx_options_error_at(&options,name.empty() ? text("options") : node.name); return false; };
                if (name.empty() || node.tag.data || node.child_count || node.property_count ||
                    node.argument_count!=1 || !node.arguments || node.arguments[0].tag.data ||
                    (name!="exit-view" && !used.emplace(name).second)) return invalid();
                auto const& argument=node.arguments[0];
                if (name=="mtu") {
                    auto value=argument.kind==NX_OPTION_UINT ? argument.u64 : argument.kind==NX_OPTION_INT &&
                        argument.i64>=0 ? static_cast<std::uint64_t>(argument.i64) : 0;
                    if (value<1280 || value>1500) return invalid();
                    mtu=static_cast<std::uint16_t>(value);
                    continue;
                }
                if (name=="accept-routes" || name=="ephemeral") {
                    if (argument.kind!=NX_OPTION_BOOL) return invalid();
                    (name=="ephemeral" ? ephemeral : accept_routes)=argument.boolean!=0;
                    continue;
                }
                if (argument.kind!=NX_OPTION_STRING) return invalid();
                auto value=view(argument.text);
                if (value.empty() || value.size()>1024 || value.contains('\0')) return invalid();
                if (name=="control-url") url=value;
                else if (name=="hostname") {
                    if (!domain(value) || value.size()>63) return invalid();
                    hostname=value;
                } else if (name=="exit-node" || name=="exit-view") {
                    if (!parse_key(value) && !domain(value)) return invalid();
                    if (name=="exit-node") exit_node=value;
                    else {
                        if (exit_names.size()>=32 || std::ranges::contains(exit_names,value)) return invalid();
                        exit_names.emplace_back(value);
                    }
                } else if (name!="bootstrap-server") return invalid();
            }
            auto endpoint=service_address(keys,url,"https://");
            if (!endpoint) { nx_options_error(&options,"control-url"); return false; }
            management=std::move(*endpoint);
            return true;
        }
        auto identify(nx_mesh_identity const& identity) -> bool {
            if (identified || identity.node.size!=32 || !identity.node.data || identity.device.size!=32 ||
                !identity.device.data || identity.enrollment.size>4096 || (identity.enrollment.size && !identity.enrollment.data))
                return false;
            std::copy_n(identity.node.data,node_secret.size(),node_secret.begin());
            if (keys.x25519_public(node_secret.data(),node_public.data())) return false;
            auth.emplace(signing,Bytes(identity.device.data,identity.device.size));
            if (!auth->valid()) return false;
            auto setup=Bytes(identity.enrollment.data,identity.enrollment.size);
            auto content=protobuf::text(setup);
            while (content.ends_with('\n') || content.ends_with('\r')) content.remove_suffix(1);
            if (content.find_first_of(std::string_view("\r\n\0",3))!=content.npos) return false;
            setup_key=content;
            platform=view(identity.platform);
            return identified=true;
        }
    };
}
