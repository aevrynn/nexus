module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.mesh_prepare;
import std;
import cli.mesh_endpoint;
import cli.mesh_identity;
import cli.mesh_registry;
import cli.mesh_state;
import crypto;
import functional;
import net.udp_socket;
import platform.ip_address;
import platform.network_selection;
import platform.socket_options;
import platform.platform_defaults;
import relay.module_loader;
import relay.plugin_keys;
import relay.plugin_options;
import rulefile;
import tls.profiles;

namespace cli::mesh_endpoint::prepare_detail {
    struct Fields {
        std::vector<nx_option_value> values;
        std::vector<nx_option_node> nodes;
        std::string bootstrap;
        auto add(this Fields& self,std::string_view key,nx_option_value value) -> void {
            auto& field=self.values.emplace_back(value);
            field.file=NX_OPTION_NO_FILE;
            self.nodes.push_back({.name=text(key),.arguments=&field,.argument_count=1});
        }
        auto string(this Fields& self,std::string_view key,std::string_view value) -> void {
            if (!value.empty()) self.add(key,{.kind=NX_OPTION_STRING,.text=text(value)});
        }
        auto number(this Fields& self,std::string_view key,std::uint64_t number) -> void {
            if (number) self.add(key,{.kind=NX_OPTION_UINT,.u64=number});
        }
        auto flag(this Fields& self,std::string_view key,bool flag) -> void {
            self.add(key,{.kind=NX_OPTION_BOOL,.boolean=flag});
        }
        auto address(this Fields& self,std::string_view key,net::UdpEndpoint const& ep) -> bool {
            auto width=ep.family==6 ? 16u : 4u;
            auto ip=platform::format_ip_address(std::span(ep.address).first(width));
            if (!ip) return false;
            self.bootstrap=std::move(*ip);
            self.string(key,self.bootstrap);
            return true;
        }
    };

    auto create_binding(Config const& cfg) -> std::expected<std::shared_ptr<Binding>,std::string> {
        auto descriptor=relay::plugin_descriptor(cfg.spec.library,cfg.spec.protocol,NX_ENDPOINT);
        if (!descriptor) return std::unexpected(descriptor.error());
        auto* api=*descriptor;
        auto* ip=nx_protocol_ip(api);
        auto* mesh=nx_protocol_mesh(api);
        if (!api->release || !nx_ip_port_valid(ip) || !nx_mesh_valid(mesh))
            return std::unexpected("endpoint requires IP and mesh services");
        if (cfg.supplies_certificates && !nx_mesh_has_certificates(mesh))
            return std::unexpected("Mesh endpoint does not provide certificate services");
        if (!cfg.channel_detours.empty()) {
            auto* roles=static_cast<nx_mesh_dial_roles_v1 const*>(
                nx_protocol_extension(api,NX_MESH_DIAL_ROLES_EXTENSION,NX_MESH_DIAL_ROLES_ABI));
            if (!roles || roles->size<sizeof(*roles) || !roles->roles || !roles->count || roles->count>16)
                return std::unexpected("Mesh endpoint does not declare channel detour roles");
            auto advertised=std::span(roles->roles,roles->count);
            for (auto const& channel:cfg.channel_detours)
                if (!std::ranges::contains(advertised,std::string_view(channel.role),
                        [](auto role){return role.data && role.size<=32 ? view(role) : std::string_view{};}))
                    return std::unexpected("unknown Mesh channel detour role " + channel.role);
        }

        relay::plugin::Options source;
        Fields options;
        auto assigned=source.assign(cfg.spec);
        if (!assigned) return std::unexpected(assigned.error());
        auto* base=source.get();
        bool has_name=false;
        // The projected arguments borrow addresses in values.
        auto host_fields=4+cfg.exit_nodes.size();
        options.values.reserve(host_fields);
        options.nodes.reserve(base->count+host_fields);
        for (auto const& node:std::span(base->nodes,base->count)) {
            auto name=view(node.name);
            if (name=="hostname") has_name=true;
            if (name=="mtu" || name=="ephemeral" || name=="exit-view" || name=="bootstrap-server")
                return std::unexpected("mesh transport field inside options: "+std::string(name));
            options.nodes.push_back(node);
        }
        if (has_name && !cfg.name.empty()) return std::unexpected("duplicate mesh hostname");
        if (!has_name) options.string("hostname",cfg.name.empty() ? cfg.tag : cfg.name);
        options.number("mtu",cfg.mtu);
        options.flag("ephemeral",cfg.ephemeral);
        for (auto const& name:cfg.exit_nodes) options.string("exit-view",name);
        if (cfg.bootstrap_server) {
            auto const& server=*cfg.bootstrap_server;
            if (!options.address("bootstrap-server",{static_cast<std::uint8_t>(server.ipv6 ? 6 : 4),server.address,server.port}))
                return std::unexpected("invalid bootstrap server");
        }
        // Keep the trusted file assignments and error reporting callbacks
        // from the original options projection for the entire factory call.
        auto input=*source.get();
        input.nodes=options.nodes.data();
        input.count=options.nodes.size();
        auto flags=(cfg.system ? NX_IP_SYSTEM : 0u) | (cfg.detour_index && *cfg.detour_index>=2 ? NX_IP_DETOUR : 0u);
        auto binding=std::make_shared<Binding>(api,ip,mesh,nullptr,flags);
        binding->configuration=ip->prepare(relay::plugin::key_services(),&input,flags);
        if (!binding->configuration) {
            auto bad_field=source.error();
            return std::unexpected(bad_field.empty() ? "cannot prepare IP endpoint or required dependency" :
                                                       "invalid endpoint option "+bad_field);
        }
        return binding;
    }
}

export namespace cli::mesh_endpoint::prepare_detail {
    struct PreparedEndpoint {
        std::unique_ptr<Config> config;
        std::shared_ptr<Binding> binding;
        std::vector<tls::ClientProfile> profiles;
        std::optional<mesh_identity::Keys> identity_lock;
        std::unique_ptr<mesh_state::Record> state;
        bool keep_active = false;
        net::UdpSocket socket;
        net::UdpEndpoint bound{};
        [[nodiscard]] auto bind_socket(this PreparedEndpoint& self) -> std::expected<void,std::string> {
            self.socket.discard();
            auto binding=self.config->tcp_options.binding;
            auto listen=self.config->listen;
            if (binding.udp_bind_port) {
                if (listen.port && listen.port!=*binding.udp_bind_port)
                    return std::unexpected("conflicting mesh listen and udp-bind-port settings");
                listen.port=*binding.udp_bind_port;
            }
            auto source=[&]<std::size_t N>() -> bool {
                auto selected=platform::network::bind_source<N>(&binding);
                if (!selected) return false;
                auto bytes=std::span(listen.address).first(N);
                if (std::ranges::any_of(bytes,[](auto b){return b!=0;}) && !std::ranges::equal(bytes,*selected))
                    return false;
                std::ranges::copy(*selected,bytes.begin());
                return true;
            };
            if (listen.family==4 && binding.inet4_bind_address && !source.template operator()<4>())
                return std::unexpected("cannot select mesh IPv4 source");
            if (listen.family==6 && binding.inet6_bind_address && !source.template operator()<16>())
                return std::unexpected("cannot select mesh IPv6 source");
            if (binding.network) {
                auto selected=(*binding.network)(listen.family==6).first();
                if (!selected) return std::unexpected("no eligible mesh network interface");
                binding.interface_index=selected;
                binding.network.reset();
            }
            // SCM_RIGHTS protection completes asynchronously on the
            // endpoint executor, before its first channel or packet.
            binding.protect_path.clear();
            auto opened=self.socket.open(false,binding.network_namespace);
            if (!opened) return std::unexpected("cannot open mesh socket: "+opened.error().message());
            if (auto ec=platform::apply_socket_binding(self.socket.socket_handle(),binding,true))
                return std::unexpected("cannot protect mesh socket: "+ec.message());
            if (!self.socket.bind(listen))
                return std::unexpected(std::format("cannot bind mesh UDP listener on port {}",listen.port));
            auto local=self.socket.local_endpoint();
            if (!local) return std::unexpected("cannot inspect UDP listener");
            self.bound=*local;
            return {};
        }
    };
    [[gnu::cold]] auto prepare_endpoint(Config&& input,bool check=false) -> std::expected<PreparedEndpoint,std::string> {
#ifndef MCPP_FEATURE_MESH_SYSTEM_TUN
        if (input.system) return std::unexpected("Mesh system TUN is unavailable in this build");
#endif
        auto binding=create_binding(input);
        if (!binding) return std::unexpected(binding.error());
        PreparedEndpoint out;
        out.binding=std::move(*binding);
        out.config=std::make_unique<Config>(std::move(input));
        auto const& cfg=*out.config;
        if (cfg.idle_timeout.count()) {
            auto* activity=nx_mesh_activity(out.binding->api);
            if (!activity) return std::unexpected("Mesh plugin does not support on-demand operation");
            auto required=activity->keep_active(out.binding->configuration);
            if (required<0) return std::unexpected("invalid Mesh on-demand configuration");
            out.keep_active=required || cfg.supplies_names || cfg.supplies_certificates || cfg.listen.port ||
                cfg.tcp_options.binding.udp_bind_port.value_or(0);
        }
        auto count=out.binding->mesh->profile_count(out.binding->configuration);
        if (!count || (!cfg.profile_ca_files.empty() && count!=1+cfg.profile_ca_files.size()))
            return std::unexpected("invalid endpoint TLS profile count");
        out.profiles.reserve(count);
        for (std::size_t i=0;i<count;++i) {
            auto sni=view(out.binding->mesh->server_name(out.binding->configuration,i));
            if (sni.empty()) return std::unexpected("missing TLS server name");
            auto const& ca=i && i<=cfg.profile_ca_files.size() && !cfg.profile_ca_files[i-1].empty()
                ? cfg.profile_ca_files[i-1] : cfg.ca_file;
            constexpr std::array<std::string_view,1> alpn{"http/1.1"};
            auto profile=tls::ClientProfile::load(sni,ca,0x001d,false,alpn);
            if (!profile) return std::unexpected(profile.error());
            profile->wall_clock = cfg.wall_clock;
            out.profiles.emplace_back(std::move(*profile));
        }
        auto keys=mesh_identity::load(cfg.state_dir,cfg.ephemeral || cfg.state_dir.empty(),check);
        if (!keys) return std::unexpected(keys.error());
        struct Secret {
            std::string value;
            ~Secret() { crypto::cleanse({reinterpret_cast<std::uint8_t*>(value.data()),value.size()}); }
        } enrollment;
        if (!cfg.auth_key_file.empty()) {
            auto loaded=rulefile::read_password_file(cfg.auth_key_file);
            if (!loaded) return std::unexpected(loaded.error());
            enrollment.value=std::move(*loaded);
            if (enrollment.value.empty() || enrollment.value.size()>4096) return std::unexpected("invalid auth-key length");
        }
        // Offline configuration checks must never persist a new identity.
        // Use temporary material when there is no previous key record.
        if (check && std::ranges::all_of(keys->machine.view(),[](auto b){return !b;})) {
            if (!crypto::random_bytes(keys->machine.writable()) || !crypto::random_bytes(keys->node.writable()))
                return std::unexpected("cannot create temporary identity");
        }
        auto os=platform::host_os_name();
        nx_mesh_identity identity{
            .device={keys->machine.view().data(),keys->machine.view().size()},
            .node={keys->node.view().data(),keys->node.view().size()},
            .enrollment={reinterpret_cast<std::uint8_t const*>(enrollment.value.data()),enrollment.value.size()},
            .platform=text(os),
        };
        if (out.binding->mesh->identify(out.binding->configuration,&identity))
            return std::unexpected("invalid endpoint identity or public key");
        keys->machine.clear();
        keys->node.clear();
        if (auto* api=static_cast<nx_mesh_state_v1 const*>(nx_protocol_extension(
                out.binding->api,NX_MESH_STATE_EXTENSION,NX_MESH_STATE_ABI))) {
            if (api->size<sizeof(*api) || !api->restore)
                return std::unexpected("invalid Mesh registration state ABI");
            if (!cfg.ephemeral && !cfg.state_dir.empty()) {
                auto name=std::string_view(out.binding->api->name);
                if (name.empty() || !std::ranges::all_of(name,[](char c) {
                    return (c>='a' && c<='z') || (c>='A' && c<='Z') ||
                        (c>='0' && c<='9') || c=='-' || c=='_' || c=='.';
                })) return std::unexpected("invalid Mesh registration state module name");
                out.state=std::make_unique<mesh_state::Record>(cfg.state_dir,name);
                if (!out.state->restore(*api,out.binding->configuration))
                    return std::unexpected("cannot restore Mesh registration state");
            } else if (api->restore(out.binding->configuration,{})) {
                return std::unexpected("Mesh registration state requires a persistent identity");
            }
        }
        if (check) return out;
        out.identity_lock.emplace(std::move(*keys));
        if (!cfg.idle_timeout.count() || out.keep_active)
            if (auto result=out.bind_socket(); !result) return std::unexpected(result.error());
        return out;
    }
}
