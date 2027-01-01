#pragma once

namespace mesh_fixture {
    struct Host {
        std::optional<std::uint64_t> revision;
        std::size_t signals{};
        bool failed{};
        nx_ip_host_v1 ip{
            .version=NX_IP_HOST_ABI,.size=sizeof(nx_ip_host_v1),.context=this,
            .publish=[](void* p,std::uint64_t gen,nx_ip_network const* network) {
                if (gen!=1) return -1;
                auto& current=static_cast<Host*>(p)->revision;
                if (network->flags&NX_IP_WITHDRAWN) current.reset();
                else current=network->revision;
                return 0;
            },
            .emit_ip=[](void*,std::uint64_t,std::uint64_t,nx_ip_packet const*,std::size_t n) {return static_cast<int>(n);},
            .wake=[](void* p,std::uint64_t){++static_cast<Host*>(p)->signals;},
            .fail=[](void* p,std::uint64_t){static_cast<Host*>(p)->failed=true;},
            .mtu=1280,
        };
        nx_mesh_host_v1 mesh{
            .version=NX_MESH_HOST_ABI,.size=sizeof(nx_mesh_host_v1),.local={{4,{127,0,0,1}},41641},
            .send_udp=[](void*,nx_ip_datagram const*){return 1;},
            .receive_udp=[](void*,nx_socket_address*,std::uint8_t*,std::size_t,std::size_t*){return 0;},
            .reachable=[](void*,nx_ip_address const*){return 1;},
            .underlay_revision=[](void*){return std::uint64_t{1};},
            .extra_routes=[](void*,nx_ip_prefix const*,std::size_t,nx_ip_prefix const*,std::size_t){return 0;},
            .signal=[](void* p,std::size_t){++static_cast<Host*>(p)->signals;},
            .metadata_changed=[](void*){},
            .pause_udp=[](void*,int){},
            .login=[](void*,nx_option_text){},
        };
        Host()=default;
        Host(Host const&)=delete;
        auto operator=(Host const&) -> Host& = delete;
    };
}
