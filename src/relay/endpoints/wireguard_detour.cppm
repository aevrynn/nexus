module relay:wireguard_detour;
import std;
import relay.wireguard_udp;
import containers.ring_queue;
import proxy.v4;
import net.udp_socket;
import net.datagram_frame;
import net.packet_stream_socket;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :session_interface;

namespace relay::wg_detail {
    // WireGuard's nonblocking port polls these bounded queues. Preserving per-datagram
    // endpoints lets WireGuard roam across peer addresses over unconnected packet detours.
    class WireGuardOuterSocket {
        using Endpoint = net::UdpEndpoint;
        using Error = std::error_code;
        using Datagram = std::vector<std::uint8_t>;
        struct QueuedPacket {
            Endpoint peer{};
            Datagram bytes{};
        };
        static constexpr std::size_t capacity = 64;
        net::UdpSocket physical_;
        std::optional<Endpoint> remote_;
        containers::BoundedRing<QueuedPacket, capacity> input_, output_;
        capy::async_event tx_;
        capy::async_event* poll_wake_ = nullptr;
        bool closed_ = false;

    public:
        auto attach(Endpoint peer) noexcept -> void { remote_ = peer; }
        auto set_poll_wake(capy::async_event* ev) noexcept -> void { poll_wake_ = ev; }
        auto native_handle() const noexcept -> int { return physical_.native_handle(); }
        auto open() -> std::expected<void, Error> {
            if (remote_) return {};
            return physical_.open();
        }
        auto bind(Endpoint local) -> std::expected<void, Error> {
            if (!remote_) return physical_.bind(local);
            return {};
        }
        auto local_endpoint() const -> std::expected<Endpoint, Error> {
            return remote_ ? std::expected<Endpoint, Error>(Endpoint{remote_->family}) : physical_.local_endpoint();
        }
        auto send(Endpoint peer, std::span<std::uint8_t const> bytes) -> std::expected<void, Error> {
            if (!remote_) return physical_.send(peer, bytes);
            if (closed_) return std::unexpected(std::make_error_code(std::errc::not_connected));
            if (!peer.port || (peer.family != 4 && peer.family != 6))
                return std::unexpected(std::make_error_code(std::errc::invalid_argument));
            if (output_.size() == capacity) return std::unexpected(std::make_error_code(std::errc::operation_would_block));
            output_.push_back(QueuedPacket{peer, Datagram(bytes.begin(), bytes.end())});
            tx_.set();
            return {};
        }
        auto receive(std::span<std::uint8_t> bytes) -> std::expected<std::optional<net::UdpPacket>, Error> {
            if (!remote_) return physical_.receive(bytes);
            if (input_.empty()) return std::nullopt;
            auto const& packet = input_.front();
            auto valid = packet.bytes.size() <= bytes.size();
            if (valid) std::ranges::copy(packet.bytes, bytes.begin());
            net::UdpPacket info{packet.peer, packet.bytes.size(), valid};
            input_.pop_front();
            return info;
        }
        auto close() noexcept -> void {
            physical_.close();
            closed_ = true;
            input_.clear();
            output_.clear();
            tx_.set();
            if (poll_wake_) poll_wake_->set();
        }

        template<class Socket>
        auto read_from(Socket& lower) -> capy::task<capy::results<>> {
            std::array<std::uint8_t, 2048> bytes;
            while (!closed_) {
                io::endpoint source;
                auto [ec, size] = co_await lower.recv_from(capy::mutable_buffer(bytes.data(), bytes.size()), source);
                if (ec || closed_) break;
                auto src = source.port() ? to_udp_endpoint(source) : (remote_ ? *remote_ : Endpoint{});
                if (input_.size() < capacity) {
                    input_.push_back(QueuedPacket{src, Datagram(bytes.begin(), bytes.begin() + size)});
                    if (poll_wake_) poll_wake_->set();
                }
            }
            if (poll_wake_) poll_wake_->set();
            co_return capy::results<>{};
        }

        template<class Socket>
        auto write_to(Socket& lower, io::endpoint default_peer = {}) -> capy::task<capy::results<>> {
            while (!closed_) {
                tx_.clear();
                if (output_.empty()) {
                    auto [ec] = co_await tx_.wait();
                    if (ec) break;
                    continue;
                }
                bool const was_full = output_.size() == capacity;
                auto packet = std::move(output_.front());
                output_.pop_front();
                if (was_full && poll_wake_) poll_wake_->set();
                auto dest = packet.peer.port ? to_io_endpoint(packet.peer) : default_peer;
                auto [ec, size] = co_await lower.send_to(capy::const_buffer(packet.bytes.data(), packet.bytes.size()), dest);
                if (ec || size != packet.bytes.size()) break;
            }
            if (poll_wake_) poll_wake_->set();
            co_return capy::results<>{};
        }
    };

    struct WireGuardLowerStream {
        pro::proxy<TunnelFacade> tunnel;
        auto send(std::span<std::uint8_t const> bytes) { return tunnel->send(bytes); }
        auto read(std::span<std::uint8_t> bytes) { return tunnel->read(bytes); }
        auto cancel() noexcept -> void { if (tunnel) tunnel->cancel(); }
    };

    struct WireGuardDetour {
        Session session;
        WireGuardLowerStream stream;
        net::PacketStreamSocket<WireGuardLowerStream,true> socket;
        io::endpoint peer;

        WireGuardDetour(Session const& parent, io::io_context& context, io::endpoint endpoint)
            : session(context), socket(context), peer(endpoint) {
            session.dns = parent.dns;
            session.local_dns = parent.local_dns;
            session.tunnel_factories = parent.tunnel_factories;
            session.direct_tcp_options = parent.direct_tcp_options;
        }

        auto connect(TunnelFactory const& factory, io::io_context& context, Clock::time_point deadline) -> capy::task<bool> {
            stream.tunnel = factory(session, context, false);
            if (!stream.tunnel) co_return false;
            auto transport = stream.tunnel->packet_transport();
            if (transport.kind == net::PacketTransportKind::none) co_return false;
            bool fixed_peer = factory.packet_fixed_peer ||
                (transport.kind == net::PacketTransportKind::framed && transport.framing.connected);
            auto result = fixed_peer
                ? co_await stream.tunnel->connect_packets(net::packet_peer_address(peer), deadline)
                : co_await stream.tunnel->connect_packets(deadline);
            if (result != TunnelConnectResult::connected || !socket.attach(stream, transport, peer, fixed_peer)) co_return false;
            co_return co_await socket.prepare(deadline);
        }

        auto close() noexcept -> void {
            socket.close();
            stream.cancel();
            session.close();
        }
    };
}
