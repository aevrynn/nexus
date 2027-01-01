module;
#include <nexus/protocol_mesh.h>
module plugin.tailscale.config;
import std;
import plugin.tailscale.cert_client;
import plugin.tailscale.control;
import plugin.tailscale.control_key_fetch;
import plugin.tailscale.control_messages;
import plugin.tailscale.derp;
import plugin.tailscale.device;
import plugin.tailscale.dns_transport;
import plugin.tailscale.map_session;
import plugin.tailscale.services;
import plugin.tailscale.snapshot;

namespace tailscale {
    namespace {
        struct Field {
            nx_option_node const& node;
            auto value(this Field const& self) noexcept -> nx_option_value const* {
                if (self.node.tag.data || self.node.property_count || self.node.child_count ||
                    self.node.argument_count!=1 || !self.node.arguments || self.node.arguments->tag.data) return nullptr;
                return self.node.arguments;
            }
            static auto string_value(nx_option_value const* p,std::string& out,std::size_t limit) -> bool {
                if (!p || p->tag.data || p->kind!=NX_OPTION_STRING || !p->text.data || !p->text.size || p->text.size>limit)
                    return false;
                auto s=view(p->text);
                if (std::ranges::any_of(s,[](unsigned char c){return c<=32 || c==127;})) return false;
                out=s;
                return true;
            }
            auto string(this Field const& self,std::string& out,std::size_t limit=512) -> bool {
                return Field::string_value(self.value(),out,limit);
            }
            auto boolean(this Field const& self,bool& out) -> bool {
                auto p=self.value();
                if (!p || p->kind!=NX_OPTION_BOOL || p->boolean>1) return false;
                out=p->boolean;
                return true;
            }
            static auto number_value(nx_option_value const* p,std::uint16_t& out) noexcept -> bool {
                if (!p || p->tag.data || (p->kind!=NX_OPTION_UINT && p->kind!=NX_OPTION_INT)) return false;
                auto n=p->kind==NX_OPTION_INT ? static_cast<std::uint64_t>(p->i64) : p->u64;
                if (!n || n>65535) return false;
                out=static_cast<std::uint16_t>(n);
                return true;
            }
            auto number(this Field const& self,std::uint16_t& out) noexcept -> bool {
                return Field::number_value(self.value(),out);
            }
            auto server(this Field const& self,std::string& host,std::uint16_t& port) -> bool {
                auto const& n=self.node;
                if (n.tag.data || n.argument_count || n.child_count || n.property_count!=2 || !n.properties) return false;
                bool h=false,p=false;
                for (auto const& entry:std::span(n.properties,2)) {
                    auto key=view(entry.name);
                    if (key=="host") h=Field::string_value(&entry.value,host,253);
                    else if (key=="port") p=Field::number_value(&entry.value,port);
                    else return false;
                }
                return h && p;
            }
            auto stun(this Field const& self,std::string& host,std::uint16_t& port) -> bool {
                if (self.node.property_count) return self.server(host,port);
                std::string raw;
                if (!self.string(raw,259)) return false;
                auto value=std::string_view(raw);
                auto split=value.rfind(':');
                if (split==value.npos || !split) return false;
                auto* last=raw.data()+raw.size();
                auto [end,ec]=std::from_chars(raw.data()+split+1,last,port);
                if (ec!=std::errc{} || last!=end || !port) return false;
                auto target=value.substr(0,split);
                if (target.starts_with('[') && target.ends_with(']')) {
                    target=target.substr(1,target.size()-2);
                    auto ip=address(target,port);
                    if (!ip || ip->family!=6) return false;
                } else if (target.contains(':') || target.contains('[') || target.contains(']')) return false;
                host=target;
                return host.size()<=253;
            }
            auto key(this Field const& self) -> std::optional<Key> {
                std::string k;
                return self.string(k,69) ? parse_key(k) : std::nullopt;
            }
        };
        auto relay_config(nx_option_node const& node,RelayConfig& out) -> bool {
            if (node.tag.data || node.property_count || node.argument_count || !node.child_count || !node.children)
                return false;
            std::set<std::string_view> names;
            std::optional<control_key_fetch::ParsedControlUrl> url;
            for (auto const& child:std::span(node.children,node.child_count)) {
                if (!child.name.data) return false;
                auto name=view(child.name);
                if (!names.insert(name).second) return false;
                Field f{child};
                if (name=="region") { if (!f.number(out.region)) return false; }
                else if (name=="server") {
                    if (!out.host.empty() || !f.server(out.host,out.port)) return false;
                } else if (name=="server-address") {
                    if (!out.host.empty() || !f.string(out.host,64) || !ParseScope::parse_ip(out.host)) return false;
                } else if (name=="server-url") {
                    std::string value;
                    if (!f.string(value)) return false;
                    auto parsed=control_key_fetch::parse_control_url(value);
                    if (!parsed || !parsed->base_path.empty()) return false;
                    url=std::move(*parsed);
                }
                else if (name=="server-name") { if (!f.string(out.server_name,253)) return false; }
                else if (name=="authority") { if (!f.string(out.authority,259)) return false; }
                else if (name=="public-key") { out.pin=f.key(); if (!out.pin) return false; }
                else return false;
            }
            if (!out.region || out.host.empty()) return false;
            if (url) {
                if (out.authority.empty()) out.authority=std::move(url->authority);
                if (out.server_name.empty()) out.server_name=std::move(url->host);
                if (!names.contains("server")) out.port=url->port;
            }
            out.server=address(out.host,out.port);
            if (out.server_name.empty()) out.server_name=out.host;
            if (out.authority.empty()) out.authority=http_authority(out.host,out.port,443);
            return true;
        }
        auto route(std::string_view s) -> std::optional<control_messages::Prefix> {
            auto slash=s.find('/');
            if (slash==s.npos || slash+1>=s.size()) return {};
            auto ip=ParseScope::parse_ip(s.substr(0,slash));
            if (!ip) return {};
            std::uint8_t bits{};
            auto [end,error]=std::from_chars(s.data()+slash+1,s.data()+s.size(),bits);
            if (error!=std::errc{} || end!=s.data()+s.size()) return {};
            control_messages::Prefix prefix{ip->bytes,static_cast<std::uint8_t>(ip->size==4 ? 4 : 6),bits};
            auto value=std::bit_cast<RoutePrefix>(prefix);
            if (!wire::canonical_prefix(&value)) return {};
            return prefix;
        }
    }

    auto Config::read(nx_options_v1 const& options) -> bool {
        std::set<std::string_view> seen;
        std::string control_url,stun;
        auto parse=[&](nx_option_node const& node) {
            if (!node.name.data) return false;
            auto name=view(node.name);
            if (name!="derp-candidate" && name!="exit-view" && name!="advertise-routes" &&
                !seen.insert(name).second) return false;
            Field field{node};
            if (name=="hostname") return field.string(this->name,253);
            if (name=="control-url") return field.string(control_url);
            if (name=="control-address") return node.property_count ?
                field.server(host,port) : field.string(host,253);
            if (name=="control-server-name") return field.string(server_name,253);
            if (name=="control-key") {
                auto key=field.key();
                if (!key) return false;
                auto parsed=control::ControlPublic::from_bytes(*key);
                if (!parsed) return false;
                pin=*parsed;
                return true;
            }
            if (name=="mtu") return field.number(device.mtu) && device.mtu>=1280 && device.mtu<=1500;
            if (name=="ephemeral") return field.boolean(ephemeral);
            if (name=="accept-routes") return field.boolean(device.accept_routes);
            if (name=="discover-paths") return field.boolean(device.discover_paths);
            if (name=="exit-node") return field.string(device.exit_node,253);
            if (name=="exit-node-allow-lan-access") return field.boolean(device.allow_lan);
            if (name=="exit-view") return !(flags&NX_IP_SYSTEM) && field.string(device.exit_nodes.emplace_back(),253);
            if (name=="advertise-routes") {
                if (node.tag.data || node.property_count || node.child_count || !node.arguments || !node.argument_count ||
                    node.argument_count>control_messages::max_prefixes-device.advertised.size()) return false;
                for (auto const& value:std::span(node.arguments,node.argument_count)) {
                    if (value.tag.data || value.kind!=NX_OPTION_STRING || !value.text.data || value.text.size>80) return false;
                    auto prefix=route(view(value.text));
                    if (!prefix) return false;
                    device.advertised.push_back(*prefix);
                }
                return true;
            }
            if (name=="stun-server") return field.stun(stun,stun_port);
            if (name=="bootstrap-server") {
                std::string s;
                if (!field.string(s,64)) return false;
                auto ip=address(s,0);
                if (!ip) return false;
                device.protected_endpoints.push_back(*ip);
                return true;
            }
            if (name=="derp" || name=="derp-candidate") {
                if (fixed || (name=="derp" && !relays.empty())) return false;
                fixed=name=="derp";
                return relay_config(node,relays.emplace_back());
            }
            return false;
        };
        for (auto const& node:std::span(options.nodes,options.count)) if (!parse(node)) {
            nx_options_error_at(&options,node.name);
            return false;
        }
        if (name.empty()) { nx_options_error(&options,"hostname"); return false; }
        auto parsed=control_key_fetch::parse_control_url(control_url,control_url.starts_with("http://"));
        if (!parsed) { nx_options_error(&options,"control-url"); return false; }
        url=std::move(*parsed);
        if (host.empty()) host=url.host;
        if (server_name.empty()) server_name=url.host;
        if (!port) port=url.port;
        std::set<std::string_view> exits(device.exit_nodes.begin(),device.exit_nodes.end());
        if (exits.size()!=device.exit_nodes.size()) {
            nx_options_error(&options,"exit-view");
            return false;
        }
        dns.set_options({.via_exit_node=!device.exit_node.empty()});
        if (flags&NX_IP_DETOUR) {
            device.force_relay=true;
            device.discover_paths=false;
        } else {
            if (auto ep=address(host,port)) device.protected_endpoints.push_back(*ep);
            if (!stun.empty()) {
                device.stun_server=address(stun,stun_port);
                if (device.stun_server) device.protected_endpoints.push_back(*device.stun_server);
                else stun_host=std::move(stun);
            }
            for (auto const& r:relays) if (r.server) device.protected_endpoints.push_back(*r.server);
        }
        return true;
    }

    auto Config::identify(nx_mesh_identity const& id) -> bool {
        if (identity || !id.device.data || !id.node.data || (id.enrollment.size && !id.enrollment.data) ||
            id.enrollment.size>4096 || !id.platform.data || !id.platform.size || id.platform.size>64) return false;
        auto machine=control::MachinePrivate::from_bytes(services.keys,{id.device.data,id.device.size});
        auto node=crypto::X25519Private::from_bytes(services.keys,{id.node.data,id.node.size});
        if (!machine || !node || (pin && !machine->agree(*pin))) return false;
        for (auto const& relay:relays) if (relay.pin && !node->agree(*relay.pin)) return false;
        auto key=node->public_key();
        if (!key) return false;
        auto pub=control::NodePublic::from_bytes(*key);
        if (!pub) return false;
        identity.emplace(std::move(*machine),std::move(*node),*pub,id);
        return true;
    }

    auto Config::publish(map_session::State const& state) -> bool {
        auto before=dns.metadata_generation();
        (void)dns.sync_from_state(state);
        (void)cert.sync_from_state(state);
        std::vector<Key> nodes;
        nodes.reserve(state.peers().size()+1);
        auto add=[&](auto const& peer) { std::ranges::copy(peer.key.view(),nodes.emplace_back().begin()); };
        if (auto self=state.self()) add(*self);
        for (auto const& peer:state.peers()) add(peer);
        std::ranges::sort(nodes);
        {
            std::lock_guard lock(mutex);
            known=std::move(nodes);
        }
        return before!=dns.metadata_generation();
    }
    auto Config::withdraw() -> bool {
        connected=false;
        requests.drain();
        auto before=dns.metadata_generation();
        dns.clear();
        cert.clear();
        region=0;
        {
            std::lock_guard lock(mutex);
            known.clear();
        }
        return before!=dns.metadata_generation();
    }
}
