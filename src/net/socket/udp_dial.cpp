module net.udp_dial;
import std;
import capy;
import corosio;
import net.operation_token;
import net.socket_protection;
import platform.socket_options;
import platform.network_selection;

namespace net {
    auto UdpDialSockets::split() const noexcept -> bool { return binding_ && binding_->separate_families(); }
    auto UdpDialSockets::prepare(UdpSocket& socket,std::uint8_t family,platform::SocketBinding const* binding,
        platform::SocketDeadline deadline) -> std::expected<void,std::error_code> {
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
    namespace {
        using Clock = std::chrono::steady_clock;
        using Result = std::expected<void, std::error_code>;
        struct ProtectedSocket {
            corosio::io_context& io;
            UdpSocket& socket;
            auto context() noexcept -> corosio::io_context& { return io; }
            auto native_handle() const noexcept -> int { return socket.native_handle(); }
            auto is_open() const noexcept -> bool { return socket.socket_handle() != platform::kInvalidSocketHandle; }
        };

        // Use the same ordered interface policy for synchronous and protected
        // first sends. Only all-EPERM fallback permits a final unbound attempt.
        struct Paths {
            platform::network::InterfaceCandidates choices;
            bool ipv6;
            std::size_t next = 0;
            bool unbound;

            Paths(platform::SocketBinding const& binding, bool v6)
                : choices((*binding.network)(v6)), ipv6(v6),
                  unbound(choices.parallel_fallback && !choices.indices.empty()) {}

            auto select(platform::SocketBinding& binding) noexcept -> bool {
                if (next < choices.indices.size()) binding.interface_index = choices.indices[next++];
                else if (std::exchange(unbound, false)) { binding.interface_index = 0; ++next; }
                else return false;
                return true;
            }
            auto retry(std::error_code error) noexcept -> bool {
                if (next > choices.indices.size()) return false;
                auto index = choices.indices[next - 1];
                if (!error) {
                    if (choices.fallback_memory) choices.fallback_memory->mark_healthy(index, ipv6);
                    return false;
                }
                if (error != std::errc::operation_not_permitted) {
                    unbound = false;
                    if (choices.parallel_fallback && choices.fallback_memory && next == 1 && choices.indices.size() > 1) {
                        auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch());
                        choices.fallback_memory->mark_failed(index, ms.count(), ipv6);
                    }
                }
                return platform::network::retry_interface_error(error);
            }
        };

        auto send_ready(UdpSocket& socket, UdpEndpoint target, std::span<std::uint8_t const> bytes,
                        platform::SocketDeadline deadline) -> Result {
            if (deadline != platform::SocketDeadline::max() && Clock::now() >= deadline)
                return std::unexpected(std::make_error_code(std::errc::timed_out));
            return socket.send(target, bytes);
        }
    }

    auto UdpDialSockets::validate(UdpEndpoint const& target, platform::SocketDeadline deadline) const noexcept -> std::error_code {
        if (failure_) return failure_;
        if (closed_) return std::make_error_code(std::errc::bad_file_descriptor);
        if ((target.family != 4 && target.family != 6) || !target.port ||
            (target.family == 4 && std::ranges::any_of(std::span(target.address).subspan(4), [](auto b) { return b != 0; })))
            return std::make_error_code(std::errc::invalid_argument);
        if (deadline != platform::SocketDeadline::max() && Clock::now() >= deadline)
            return std::make_error_code(std::errc::timed_out);
        return {};
    }

    auto UdpDialSockets::send_first(std::size_t index, UdpEndpoint target, std::span<std::uint8_t const> bytes,
                                    platform::SocketDeadline deadline) -> Result {
        if (protecting_) return std::unexpected(std::make_error_code(std::errc::operation_in_progress));
        if (binding_ && !binding_->protect_path.empty())
            return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
        if (binding_ && !binding_->valid()) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        auto& socket = sockets_[index];
        if (binding_ && binding_->network) {
            Paths paths(*binding_, target.family == 6);
            auto selected = *binding_;
            selected.network.reset();
            Result sent = std::unexpected(std::make_error_code(std::errc::network_unreachable));
            while (paths.select(selected)) {
                sent = prepare(socket, target.family, &selected, deadline);
                if (sent) sent = send_ready(socket, target, bytes, deadline);
                if (!sent) socket.discard();
                if (!paths.retry(sent ? std::error_code{} : sent.error())) break;
            }
            return sent;
        }
        auto ready = prepare(socket, target.family, binding_, deadline);
        if (!ready) {
            if (ready.error() != std::errc::timed_out) { failure_ = ready.error(); close(); }
            return ready;
        }
        return send_ready(socket, target, bytes, deadline);
    }

    auto UdpDialSockets::send(UdpEndpoint target, std::span<std::uint8_t const> bytes,
                              platform::SocketDeadline deadline) -> Result {
        if (auto error = validate(target, deadline)) return std::unexpected(error);
        auto index = index_for(target);
        if (sockets_[index].socket_handle() == platform::kInvalidSocketHandle) return send_first(index, target, bytes, deadline);
        return sockets_[index].send(target, bytes);
    }

    auto UdpDialSockets::send_protected(corosio::io_context& context, UdpEndpoint target,
        std::span<std::uint8_t const> bytes, platform::SocketDeadline deadline, SendGuard current, void* owner)
        -> capy::task<Result> {
        auto stop = co_await capy::this_coro::stop_token;
        auto canceled = std::make_error_code(std::errc::operation_canceled);
        if (stop.stop_requested() || (current && !current(owner))) co_return std::unexpected(canceled);
        if (!needs_protection(target)) co_return send(target, bytes, deadline);
        if (auto error = validate(target, deadline)) co_return std::unexpected(error);
        if (!binding_->valid()) co_return std::unexpected(std::make_error_code(std::errc::invalid_argument));
        if (protecting_) co_return std::unexpected(std::make_error_code(std::errc::operation_in_progress));

        struct Guard {
            std::stop_source*& active;
            std::stop_source stop;
            ~Guard() { active = nullptr; }
        } guard{protecting_, {}};
        protecting_ = &guard.stop;
        auto selected = *binding_;
        auto path = std::exchange(selected.protect_path, {});
        std::optional<Paths> paths;
        if (selected.network) {
            paths.emplace(selected, target.family == 6);
            selected.network.reset();
        }
        Result sent = std::unexpected(std::make_error_code(std::errc::network_unreachable));
        while (!paths || paths->select(selected)) {
            UdpSocket candidate;
            sent = prepare(candidate, target.family, &selected, deadline);
            if (sent) {
                ProtectedSocket socket{context, candidate};
                auto operation = protect_async(socket, path, deadline);
                auto error = co_await OperationToken(std::move(operation), guard.stop);
                if (closed_ || guard.stop.stop_requested() || (current && !current(owner)))
                    co_return std::unexpected(canceled);
                if (error) sent = std::unexpected(error);
                else {
                    sent = send_ready(candidate, target, bytes, deadline);
                    // A fixed path retains an acknowledged socket even if the
                    // first send was transiently blocked, just like send().
                    if (sent || !paths) candidate.swap(sockets_[index_for(target)]);
                }
            }
            if (!paths || !paths->retry(sent ? std::error_code{} : sent.error())) break;
        }
        co_return sent;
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
        closed_ = true;
        peeked_ = -1;
        for (auto& socket : sockets_) socket.close();
        if (protecting_) {
            auto stop = *protecting_;
            stop.request_stop();
        }
    }
}
