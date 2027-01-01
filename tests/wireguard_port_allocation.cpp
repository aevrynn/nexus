import std;
import relay.plugin_keys;
import net.udp_socket;
import plugin.wireguard.registry;
import plugin.wireguard.packet;
import plugin.wireguard.crypto;
import plugin.wireguard.session;
import plugin.wireguard.endpoint;
import plugin.wireguard.port_types;
import plugin.wireguard.port;

#include "support/wireguard.hpp"
#include "support/wireguard_port.hpp"

namespace {
    std::ptrdiff_t allowance=-1;
    std::size_t fail_size = 0;
    bool tracking=false;
    std::size_t calls=0,allocated_bytes=0,live=0;
    auto allocate(std::size_t size,std::size_t alignment=0) -> void* {
        if (!allowance || (fail_size && size == fail_size)) throw std::bad_alloc{};
        if (allowance>0) --allowance;
        auto bytes=std::max<std::size_t>(size,1);
        if (alignment && bytes>std::numeric_limits<std::size_t>::max()-(alignment-1)) throw std::bad_alloc{};
        auto value=alignment ? std::aligned_alloc(alignment,((bytes+alignment-1)/alignment)*alignment) : std::malloc(bytes);
        if (!value) throw std::bad_alloc{};
        ++live; if (tracking) { ++calls; allocated_bytes+=size; } return value;
    }
    auto release(void* value) noexcept -> void { if (value) { --live; std::free(value); } }
}
auto operator new(std::size_t size) -> void* { return allocate(size); }
auto operator new[](std::size_t size) -> void* { return allocate(size); }
auto operator new(std::size_t size,std::align_val_t align) -> void* { return allocate(size,static_cast<std::size_t>(align)); }
auto operator new[](std::size_t size,std::align_val_t align) -> void* { return allocate(size,static_cast<std::size_t>(align)); }
auto operator delete(void* value) noexcept -> void { release(value); }
auto operator delete[](void* value) noexcept -> void { release(value); }
auto operator delete(void* value,std::size_t) noexcept -> void { release(value); }
auto operator delete[](void* value,std::size_t) noexcept -> void { release(value); }
auto operator delete(void* value,std::align_val_t) noexcept -> void { release(value); }
auto operator delete[](void* value,std::align_val_t) noexcept -> void { release(value); }
auto operator delete(void* value,std::size_t,std::align_val_t) noexcept -> void { release(value); }
auto operator delete[](void* value,std::size_t,std::align_val_t) noexcept -> void { release(value); }

namespace {
    using namespace wireguard;
    using namespace std::chrono_literals;
    using Port = UdpPort<wg_test::Socket<>, 2, 2, 256, 4>;
    auto config(unsigned first) -> EndpointConfig {
        return {.peer_public = wg_test::public_key(first),
                .allowed_ips = {{4, {}, 0}},
                .peer = EndpointAddress{4, {127, 0, 0, 1}, 10002},
                .mtu = 128};
    }
    auto loopback() -> net::UdpEndpoint { return {4, {127, 0, 0, 1}, 0}; }
    auto configure_and_idle() -> bool {
        net::UdpSocket transport;
        if (!transport.bind(loopback())) return false;
        auto now = Clock::time_point(10s);
        auto wall = std::chrono::system_clock::now();
        calls = allocated_bytes = 0;
        tracking = true;
        auto port = wg_test::create_port<Port>({}, wg_test::Socket<>{transport});
        tracking = false;
        if (!port || calls != 1 || allocated_bytes != sizeof(Port)) return false;
        calls = allocated_bytes = 0;
        tracking = true;
        if (!port->open(now)) { tracking = false; return false; }
        tracking=false;
        if (calls || allocated_bytes) return false;
        auto first=config(32),second=config(64);
        calls=allocated_bytes=0; tracking=true;
        auto a=port->add_peer(std::move(first)),b=port->add_peer(std::move(second)); tracking=false;
        if (!a || !b || (calls==0)!=(allocated_bytes==0) || calls>8 || allocated_bytes>16384) return false;
        auto configuration_calls=calls,configuration_bytes=allocated_bytes;
        calls=allocated_bytes=0; tracking=true;
        for (unsigned step=0;step<1000;++step) {
            auto current=port->poll(now+std::chrono::milliseconds(step),wall+std::chrono::milliseconds(step));
            if (!current || current->received || current->sent || current->write_blocked || port->status().pending_sends) { tracking=false; return false; }
        }
        tracking=false;
        if (calls || allocated_bytes) return false;
        port->stop(); if (!port->drained()) return false;
        std::println("WireGuard port owns one allocation. Open and 1000 idle steps allocated nothing. Two peers used {} allocations and {} bytes.",configuration_calls,configuration_bytes);
        return true;
    }
    auto failed_peer_construction_rolls_back() -> bool {
        net::UdpSocket transport;
        auto port = wg_test::create_port<Port>({}, wg_test::Socket<>{transport});
        auto now = Clock::time_point(10s);
        if (!port || !transport.bind(loopback()) || !port->open(now)) return false;
        auto before=live; auto peer_config=config(32); auto with_config=live;
        allowance=0; auto failed=port->add_peer(std::move(peer_config)); allowance=-1;
        if (!failed) {
            if (failed.error().code!=PortError::allocation || port->status().registry.peers || port->status().keys || port->status().routes || port->status().pending_sends || live!=before) return false;
            auto peer=port->add_peer(config(32));
            if (!peer || peer->generation<2 || port->status().registry.peers!=1) return false;
        } else {
            if (live!=with_config || port->status().registry.peers!=1 || port->status().keys!=1 || port->status().routes || port->status().pending_sends) return false;
            if (!port->assign_route(*failed,{4,{},0})) return false;
            std::array<std::uint8_t,24> packet{0x45,0,0,24,0,0,0,0,64,253,0,0,10,42,0,1,10,42,0,2,1,2,3,4};
            allowance=0; auto enqueued=port->enqueue_ip(packet,now); allowance=-1;
            if (enqueued || enqueued.error().code!=PortError::allocation || port->status().business_packets || port->status().business_bytes || live!=with_config) return false;
            auto invalid=config(64); invalid.mtu=0;
            auto rejected=port->add_peer(std::move(invalid));
            if (rejected || rejected.error().code!=PortError::endpoint || port->status().registry.peers!=1 || port->status().keys!=1 || live!=with_config) return false;
        }
        port->stop(); return port->drained();
    }
    auto handshake_allocation_failure_stops_all(bool fail_backend) -> bool {
        net::UdpSocket transport;
        auto port = wg_test::create_port<Port>({}, wg_test::Socket<>{transport});
        auto now = Clock::time_point(10s);
        if (!port || !transport.bind(loopback()) || !port->open(now)) return false;
        auto peer=port->add_peer(config(32));
        if (!peer || !port->assign_route(*peer,{4,{},0})) return false;
        std::array<std::uint8_t,24> packet{0x45,0,0,24,0,0,0,0,64,253,0,0,10,42,0,1,10,42,0,2,1,2,3,4};
        if (!port->enqueue_ip(packet,now)) return false;
        if (fail_backend) allowance = 0;
        else fail_size = initiation_size;
        auto failed = port->poll(now, std::chrono::system_clock::now());
        allowance = -1;
        fail_size = 0;
        if (failed || !port->drained() || !wg_test::release_socket(transport) || port->status().registry.reservations)
            return false;
        auto const& error = failed.error();
        if (fail_backend)
            return error.code == PortError::endpoint && error.endpoint && error.endpoint->protocol == Error::backend;
        return error.code == PortError::allocation;
    }
}

auto main() -> int {
    auto baseline=live;
    if (!configure_and_idle() || live!=baseline) { std::println("WireGuard port create/config/idle allocation accounting failed"); return 1; }
    if (!failed_peer_construction_rolls_back() || live!=baseline) { std::println("WireGuard port peer construction allocation rollback failed"); return 2; }
    for (bool fail_backend : {false, true}) {
        if (!handshake_allocation_failure_stops_all(fail_backend) || live != baseline) {
            std::println("WireGuard handshake allocation failure drain failed (backend={})", fail_backend);
            return 3;
        }
    }
    std::println("WireGuard port drained all failed operations. Default size {}, test size {}",sizeof(UdpPort<wg_test::Socket<>>),sizeof(Port));
}
