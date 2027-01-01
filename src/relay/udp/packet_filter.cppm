// One packet association per connection. The tunnel owner cancels and drains
// both directions before destroying the filter or its configuration.
module;
#include "../../../include/nexus/protocol_keyed.h"
module relay:packet_filter;
import std;
import capy;
import corosio;
import net.datagram_frame;
import net.operation_token;
import net.unified_datagram;
import platform.byte_pool;
import platform.socket_fast_io;
import platform.socket_options;
import relay.plugin;
import utility;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;
import :lower_packet_stream;

namespace relay::packet_filter {
    class Connection {
        using Result = TunnelConnectResult;
        using Byte = std::uint8_t;
        using Packet = platform::ThreadLocalBytePool<65536, 2>;
        using Small = platform::ThreadLocalBytePool<2048>;
        using Input = std::span<Byte const>;
        using Output = std::span<Byte>;

        Session& session_;
        io::io_context& context_;
        std::string_view host_;
        std::uint16_t port_;
        io::endpoint const* fixed_;
        std::optional<std::size_t> bootstrap_;
        plugin::Profile const& profile_;
        platform::SocketBinding const& binding_;
        TunnelFactory const* detour_;
        // The socket borrows lower_ for the whole lifetime of a detour.
        std::unique_ptr<LowerPacketStream> lower_;
        net::UnifiedDatagramSocket socket_;
        DnsSlot dns_;
        std::optional<std::stop_source> protection_;
        io::endpoint peer_;
        platform::SocketPeer fast_peer_{};
        net::DatagramFraming framing_;
        void* state_ = nullptr;
        Packet retained_;
        Input pending_;
        bool started_ = false, reading_ = false, writing_ = false;

        auto stopped(this Connection const& self) noexcept -> bool {
            return self.dns_.canceled || self.session_.closed;
        }

        // Retry unbound only after every permitted interface failed with
        // EPERM. Never send until asynchronous socket protection completes.
        auto prepare_selected(this Connection& self, io::endpoint endpoint, Clock::time_point deadline)
            -> capy::task<std::error_code> {
            auto binding = self.binding_;
            auto selection = std::move(binding.network);
            bool const v6 = endpoint.is_v6();
            platform::network::InterfaceCandidates paths;
            if (selection) paths = (*selection)(v6);
            else paths.indices.push_back(binding.interface_index);
            auto error = std::make_error_code(std::errc::network_unreachable);
            bool unbound = selection && paths.parallel_fallback && !paths.indices.empty();
            for (std::size_t i = 0; i < paths.indices.size() + std::size_t(unbound); ++i) {
                if (self.stopped()) co_return std::make_error_code(std::errc::operation_canceled);
                if (Clock::now() >= deadline) co_return std::make_error_code(std::errc::timed_out);
                binding.interface_index = i < paths.indices.size() ? paths.indices[i] : 0;
                if (selection && !binding.interface_index && i < paths.indices.size()) {
                    unbound = false;
                    continue;
                }
                if (binding.protect_path.empty()) {
                    error = self.socket_.prepare_physical(endpoint, &binding, deadline);
                } else {
                    auto operation = self.socket_.prepare_protected(endpoint, binding, deadline);
                    error = co_await net::OperationToken(std::move(operation), self.protection_.emplace());
                    self.protection_.reset();
                    if (self.stopped()) co_return std::make_error_code(std::errc::operation_canceled);
                }
                if (!error) {
                    if (paths.fallback_memory) paths.fallback_memory->mark_healthy(binding.interface_index, v6);
                    break;
                }
                if (!platform::network::retry_interface_error(error)) break;
                if (error != std::errc::operation_not_permitted) {
                    unbound = false;
                    if (paths.parallel_fallback && paths.fallback_memory && !i && paths.indices.size() > 1) {
                        auto now = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch());
                        paths.fallback_memory->mark_failed(binding.interface_index, now.count(), v6);
                    }
                }
            }
            co_return error;
        }

        auto set_peer(this Connection& self, io::endpoint endpoint) noexcept -> void {
            self.peer_ = endpoint;
            // The fast receive helper excludes scoped IPv6. Keep the native
            // asynchronous endpoint comparison for that case and for IOCP.
            if (self.detour_ || !platform::has_nonblock_udp_recvfrom()) return;
            if (endpoint.is_v4()) {
                self.fast_peer_.family = 4;
                std::ranges::copy(endpoint.address().to_v4().to_bytes(), self.fast_peer_.address.begin());
            } else {
                auto v6 = endpoint.address().to_v6();
                if (v6.scope_id()) return;
                self.fast_peer_.family = 6;
                std::ranges::copy(v6.to_bytes(), self.fast_peer_.address.begin());
            }
            self.fast_peer_.port = endpoint.port();
        }

        [[nodiscard]] auto complete_frame(this Connection const& self, Input input) noexcept -> bool {
            auto frame = net::parse_datagram(self.framing_, {}, input);
            return frame.status == net::DatagramStatus::accepted && frame.consumed == input.size() &&
                   frame.destination.port != 0;
        }

        // The plugin borrows only the supplied window. A replacement store
        // or an enlarged view must never reach a socket or a consumer.
        [[nodiscard]] static auto valid(nx_buffer const& wire, Byte* base, std::size_t capacity) noexcept -> bool {
            return wire.base == base && wire.capacity == capacity &&
                   wire.offset <= capacity && wire.length <= capacity - wire.offset;
        }

    public:
        Connection(Session& session, io::io_context& context, std::string_view host, std::uint16_t port,
                   io::endpoint const* fixed, std::optional<std::size_t> bootstrap, plugin::Profile const& profile,
                   platform::SocketBinding const& binding, TunnelFactory const* detour)
            : session_(session), context_(context), host_(host), port_(port), fixed_(bootstrap ? nullptr : fixed),
              bootstrap_(bootstrap), profile_(profile), binding_(binding), detour_(detour), socket_(context),
              framing_(profile.framing()) {}
        Connection(Connection const&) = delete;
        ~Connection() {
            cancel();
            if (state_) profile_.filter->destroy(state_);
        }

        auto cancel(this Connection& self) noexcept -> void {
            if (self.dns_.canceled) return;
            self.dns_.cancel();
            if (self.protection_) {
                auto stop = *self.protection_;
                stop.request_stop();
            }
            self.socket_.close();
            if (self.lower_) self.lower_->cancel();
        }

        auto start(this Connection& self, Clock::time_point deadline) -> capy::task<Result> {
            if (self.stopped() || !self.profile_.filter || std::exchange(self.started_, true)) co_return Result::failed;
            if (Clock::now() >= deadline) co_return Result::timeout;
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_callback cancel_on_stop(stop, [&self]() noexcept { self.cancel(); });
            if (self.stopped()) co_return Result::failed;
            utility::scope_exit rollback{[&self]() noexcept { self.cancel(); }};
            std::optional<std::vector<io::endpoint>> resolved;
            if (self.fixed_) {
                if (!valid_bootstrap_endpoint(self.session_, *self.fixed_)) co_return Result::retryable;
            } else {
                resolved = self.bootstrap_
                    ? co_await resolve_bootstrap_owned(self.session_, self.context_, self.dns_, *self.bootstrap_,
                                                       std::string(self.host_), self.port_, deadline)
                    : co_await resolve_local_owned(self.session_, self.context_, self.dns_,
                                                   std::string(self.host_), self.port_, deadline);
                if (self.stopped()) co_return Result::failed;
                if (Clock::now() >= deadline) co_return Result::timeout;
                if (!resolved || resolved->empty()) co_return Result::retryable;
            }
            auto endpoints = self.fixed_ ? std::span(self.fixed_, 1) : std::span<io::endpoint const>(*resolved);
            for (auto const& endpoint : endpoints) {
                if (!valid_destination(endpoint)) continue;
                if (self.detour_) {
                    self.lower_ = std::make_unique<LowerPacketStream>(self.session_, self.context_, self.session_.physical_peer);
                    self.lower_->session.physical_peers = self.session_.physical_peers;
                    auto result = co_await self.lower_->connect(*self.detour_, self.context_, self.socket_, endpoint, deadline);
                    if (self.stopped()) co_return Result::failed;
                    if (Clock::now() >= deadline) co_return Result::timeout;
                    if (result != Result::connected) co_return result;
                } else {
                    auto error = self.binding_.network || !self.binding_.protect_path.empty()
                        ? co_await self.prepare_selected(endpoint, deadline)
                        : self.socket_.prepare_physical(endpoint, &self.binding_, deadline);
                    if (self.stopped()) co_return Result::failed;
                    if (Clock::now() >= deadline || error == std::errc::timed_out || capy::is_timeout(error))
                        co_return Result::timeout;
                    if (error) {
                        if (platform::network::retry_interface_error(error)) continue;
                        co_return Result::failed;
                    }
                }
                self.state_ = self.profile_.filter->open(self.profile_.configuration);
                if (!self.state_ || self.stopped()) co_return Result::failed;
                if (Clock::now() >= deadline) co_return Result::timeout;
                self.set_peer(endpoint);
                if (!self.detour_ && (self.session_.physical_peer || self.session_.physical_peers))
                    self.session_.record_physical_peer(endpoint);
                rollback.release();
                co_return Result::connected;
            }
            co_return Result::retryable;
        }

        auto send(this Connection& self, Input input) -> capy::task<bool> {
            if (!self.state_ || self.stopped() || self.writing_ || !self.complete_frame(input)) co_return false;
            self.writing_ = true;
            utility::scope_exit done{[&self]() noexcept { self.writing_ = false; }};

            auto const& filter = *self.profile_.filter;
            auto capacity = std::min<std::size_t>(65535, input.size() + filter.overhead);
            // A lease belongs to this operation through async completion.
            // Cancellation may close the socket, but never recycles its bytes.
            Small small;
            Packet large;
            if (!(capacity <= Small::size ? small.acquire() : large.acquire())) co_return false;
            auto* base = small ? small.get() : large.get();
            nx_buffer wire{base, capacity, 0, 0};
            if (filter.encode(self.state_, input.data(), input.size(), &wire) != NX_READY ||
                !valid(wire, base, capacity) || wire.length > (self.peer_.is_v4() ? 65507u : 65527u)) {
                self.cancel();
                co_return false;
            }
            auto data = capy::const_buffer(base + wire.offset, wire.length);
            auto [error, sent] = co_await self.socket_.send_to(data, self.peer_);
            if (error || sent != wire.length || self.stopped()) {
                self.cancel();
                co_return false;
            }
            self.session_.touched = Clock::now();
            co_return true;
        }

        auto read(this Connection& self, Output output) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!self.state_ || self.stopped() || self.reading_ || output.empty())
                co_return std::unexpected("datagram association unavailable");
            if (!self.pending_.empty()) {
                auto count = std::min(output.size(), self.pending_.size());
                std::memcpy(output.data(), self.pending_.data(), count);
                self.pending_ = self.pending_.subspan(count);
                if (self.pending_.empty()) {
                    self.pending_ = {};
                    self.retained_.reset();
                }
                co_return count;
            }
            self.reading_ = true;
            utility::scope_exit done{[&self]() noexcept { self.reading_ = false; }};
            auto stop = co_await capy::this_coro::stop_token;

            // Never truncate a datagram to fit a short stream read. With a
            // full-sized caller buffer the filter can operate there directly.
            bool const direct = output.size() >= 65535;
            bool fast = self.fast_peer_.family != 0;
            Packet storage;
            unsigned burst = 0;
            while (!self.stopped() && !stop.stop_requested()) {
                if (burst == 32) {
                    // A busy foreign sender or a stream of rejected packets
                    // must not monopolize the worker or starve cancellation.
                    storage.reset();
                    burst = 0;
                    co_await capy::yield_to_executor();
                    continue;
                }
                ++burst;
                if (!direct && !storage.acquire()) break;
                auto* base = direct ? output.data() : storage.get();
                auto buffer = Output{base, 65535};
                std::size_t size;
                if (fast) {
                    auto handle = platform::to_socket_handle(self.socket_.native_handle());
                    auto packet = platform::try_recvfrom_nonblock(handle, std::as_writable_bytes(buffer));
                    if (packet.status == platform::FastIoStatus::would_block) {
                        // No receive owns the buffer while waiting for readiness.
                        storage.reset();
                        burst = 0;
                        auto [error] = co_await self.socket_.wait(io::wait_type::read);
                        if (error) break;
                        continue;
                    }
                    if (packet.status == platform::FastIoStatus::unsupported) {
                        fast = false;
                        continue;
                    }
                    if (packet.status != platform::FastIoStatus::ok) break;
                    auto const& source = packet.source;
                    auto const& peer = self.fast_peer_;
                    if (packet.truncated || source.port != peer.port || source.family != peer.family ||
                        source.address != peer.address || source.scope_id) continue;
                    size = packet.bytes;
                } else {
                    io::endpoint source;
                    auto [error, received] = co_await self.socket_.recv_from(
                        capy::mutable_buffer(buffer.data(), buffer.size()), source);
                    if (self.stopped() || stop.stop_requested()) break;
                    if (error == std::errc::message_size) continue;
                    if (error) break;
                    if (source != self.peer_) continue;
                    size = received;
                }
                if (size > buffer.size()) continue;
                nx_buffer wire{base, size, 0, size};
                auto status = self.profile_.filter->decode(self.state_, &wire);
                if (status == NX_PACKET_DROP) continue;
                if (status != NX_READY || !valid(wire, base, size)) break;
                Input frame{base + wire.offset, wire.length};
                if (!self.complete_frame(frame)) break;
                self.session_.touched = Clock::now();
                if (direct) {
                    if (wire.offset) std::memmove(base, frame.data(), frame.size());
                    co_return frame.size();
                }
                // A partial read pins just this lease until the last byte is
                // consumed. No reassembly or second decode on subsequent reads.
                auto count = std::min(frame.size(), output.size());
                std::memcpy(output.data(), frame.data(), count);
                if (count < frame.size()) {
                    self.retained_ = std::move(storage);
                    self.pending_ = frame.subspan(count);
                }
                co_return count;
            }
            self.cancel();
            co_return std::unexpected("datagram association read failed");
        }
    };
}
