module net.udp_dial;
import std;
import platform.socket_options;
import platform.network_selection;

namespace net {
    auto UdpDialSockets::split() const noexcept -> bool { return binding_ && binding_->separate_families(); }
    auto UdpDialSockets::prepare(std::size_t index,std::uint8_t family,platform::SocketBinding const* binding,
        platform::SocketDeadline deadline) -> std::expected<void,std::error_code> {
        auto& socket=sockets_[index];
        auto separate=split();
        // A wildcard bind must only reserve this family's port when another
        // socket in the same association will bind that port for the other family.
        auto ipv6_only=separate && family==6;
        auto port=binding ? binding->udp_bind_port.value_or(0) : std::uint16_t{};
        UdpEndpoint local{.family=separate ? family : std::uint8_t{6},.port=port};
        bool bind_local=avoid_local_port_ || (binding && binding->udp_bind_port);
        if (binding && family==4 && binding->inet4_bind_address) {
            auto source = platform::network::bind_source<4>(binding);
            if (!source) return std::unexpected(source.error());
            std::ranges::copy(*source,local.address.begin());
            bind_local=true;
        } else if (binding && family==6 && binding->inet6_bind_address) {
            auto source = platform::network::bind_source<16>(binding);
            if (!source) return std::unexpected(source.error());
            local.address=*source;
            bind_local=true;
        }
        auto prepare_once=[&]() -> std::expected<void,std::error_code> {
            auto opened=binding ? socket.open(ipv6_only,binding->network_namespace) : socket.open(ipv6_only);
            if (!opened) return opened;
            if (binding) {
                if (auto error=platform::apply_socket_binding(socket.socket_handle(),*binding,true,deadline))
                    return std::unexpected(error);
            }
            if (bind_local) return socket.bind(local);
            return {};
        };
        auto result=prepare_once();
        if (result && avoid_local_port_ && !port && std::ranges::all_of(local.address,[](auto b){return b==0;})) {
            auto chosen=socket.local_endpoint();
            if (!chosen) result=std::unexpected(chosen.error());
            else if (chosen->port==avoid_local_port_) {
                // Keep the colliding port reserved until the replacement is bound.
                UdpSocket held(std::move(socket));
                result=prepare_once();
            }
        }
        if (!result) socket.discard();
        return result;
    }
    auto UdpDialSockets::send_first(std::size_t index,UdpEndpoint target,std::span<std::uint8_t const> bytes,
        platform::SocketDeadline deadline) -> std::expected<void,std::error_code> {
        if (binding_ && !binding_->valid()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto& socket=sockets_[index];
        auto send_ready=[&] {
            if (deadline!=platform::SocketDeadline::max() && std::chrono::steady_clock::now()>=deadline)
                return std::expected<void,std::error_code>(std::unexpected(std::make_error_code(std::errc::timed_out)));
            return socket.send(target,bytes);
        };
        if (binding_ && binding_->network) {
            bool const v6=target.family==6;
            auto interfaces=(*binding_->network)(v6);
            auto selected=*binding_;
            selected.network.reset();
            auto error=std::make_error_code(std::errc::network_unreachable);
            bool saw_bound=false, all_eperm=true;
            for (std::size_t i=0;i<interfaces.indices.size();++i) {
                selected.interface_index=interfaces.indices[i];
                saw_bound=true;
                auto ready=prepare(index,target.family,&selected,deadline);
                auto sent=ready ? send_ready() : ready;
                if (sent) {
                    if (interfaces.fallback_memory) interfaces.fallback_memory->mark_healthy(selected.interface_index,v6);
                    return sent;
                }
                socket.discard();
                error=sent.error();
                if (error!=std::errc::operation_not_permitted) all_eperm=false;
                if (interfaces.parallel_fallback && interfaces.fallback_memory && i==0 && interfaces.indices.size()>1 &&
                    error!=std::errc::operation_not_permitted) {
                    auto now_ms=std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now().time_since_epoch()).count();
                    interfaces.fallback_memory->mark_failed(interfaces.indices[0],now_ms,v6);
                }
                if (!platform::network::retry_interface_error(error)) break;
            }
            if (interfaces.parallel_fallback && saw_bound && all_eperm) {
                selected.interface_index=0;
                auto ready=prepare(index,target.family,&selected,deadline);
                auto sent=ready ? send_ready() : ready;
                if (sent) return sent;
                socket.discard();
                error=sent.error();
            }
            return std::unexpected(error);
        }
        auto ready=prepare(index,target.family,binding_,deadline);
        if (!ready) {
            if (ready.error()!=std::errc::timed_out) { failure_=ready.error(); close(); }
            return ready;
        }
        return send_ready();
    }
    auto UdpDialSockets::send(UdpEndpoint target,std::span<std::uint8_t const> bytes,
        platform::SocketDeadline deadline) -> std::expected<void,std::error_code> {
        if (failure_) return std::unexpected(failure_);
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if ((target.family!=4 && target.family!=6) || !target.port ||
            (target.family==4 && std::ranges::any_of(std::span(target.address).subspan(4),[](auto byte) { return byte!=0; })))
            return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (deadline!=platform::SocketDeadline::max() && std::chrono::steady_clock::now()>=deadline)
            return std::unexpected(std::make_error_code(std::errc::timed_out));
        auto index=split() && target.family==6 ? std::size_t{1} : 0;
        if (sockets_[index].socket_handle()==platform::kInvalidSocketHandle) return send_first(index,target,bytes,deadline);
        return sockets_[index].send(target,bytes);
    }
    auto UdpDialSockets::peek(std::span<std::uint8_t> bytes) -> std::expected<std::optional<UdpPacket>,std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (peeked_>=0) return sockets_[static_cast<std::size_t>(peeked_)].peek(bytes);
        auto count=split() ? std::size_t{2} : 1;
        for (std::size_t i=0;i<count;++i) {
            auto index=(next_+i)%count;
            auto packet=sockets_[index].peek(bytes);
            if (!packet) return std::unexpected(packet.error());
            if (*packet) { peeked_=static_cast<std::int8_t>(index); return packet; }
        }
        return std::optional<UdpPacket>{};
    }
    auto UdpDialSockets::consume() -> std::expected<std::optional<std::size_t>,std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (peeked_<0) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto index=static_cast<std::size_t>(peeked_);
        auto consumed=sockets_[index].consume();
        if (consumed) { peeked_=-1; next_=static_cast<std::uint8_t>(split() ? 1-index : 0); }
        return consumed;
    }
    auto UdpDialSockets::receive(std::span<std::uint8_t> bytes) -> std::expected<std::optional<UdpPacket>,std::error_code> {
        if (closed_) return std::unexpected(std::make_error_code(std::errc::bad_file_descriptor));
        if (peeked_>=0) {
            auto index=static_cast<std::size_t>(peeked_);
            auto packet=sockets_[index].receive(bytes);
            if (packet && *packet) { peeked_=-1; next_=static_cast<std::uint8_t>(split() ? 1-index : 0); }
            return packet;
        }
        auto count=split() ? std::size_t{2} : 1;
        for (std::size_t i=0;i<count;++i) {
            auto index=(next_+i)%count;
            auto packet=sockets_[index].receive(bytes);
            if (!packet) return std::unexpected(packet.error());
            if (*packet) { next_=static_cast<std::uint8_t>(split() ? 1-index : 0); return packet; }
        }
        return std::optional<UdpPacket>{};
    }
    auto UdpDialSockets::close() noexcept -> void {
        for (auto& socket:sockets_) socket.close();
        peeked_=-1; closed_=true;
    }
}
