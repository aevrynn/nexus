module relay:shadowsocks_native;
import std;
import proxy.v4;
import crypto;
import shadowsocks.udp_client;
import net.packet_stream_socket;
import net.unified_datagram;
import net.datagram_frame;
import platform.socket_fast_io;
import platform.socket_options;
import platform.wall_clock;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :route_interface;
import :session_interface;
import :internal_decls;

namespace relay::ss_detail {
    namespace io = ::corosio;

    inline auto next_native_session_id() noexcept -> std::optional<std::array<std::uint8_t, 8>> {
        static std::atomic<bool> ready{false};
        static std::atomic<std::uint64_t> base{0};
        static std::atomic<std::uint64_t> offset{0};
        if (!ready.load(std::memory_order_acquire)) {
            static std::mutex init_mu;
            std::lock_guard guard(init_mu);
            if (!ready.load(std::memory_order_relaxed)) {
                std::array<std::uint8_t, 8> seed{};
                if (!crypto::random_bytes(seed)) return {};
                std::uint64_t value = 0;
                for (auto byte : seed) value = (value << 8) | byte;
                base.store(value, std::memory_order_relaxed);
                ready.store(true, std::memory_order_release);
            }
        }
        auto const step = offset.fetch_add(1, std::memory_order_relaxed);
        if (step == std::numeric_limits<std::uint64_t>::max()) return {};
        std::uint64_t const current = base.load(std::memory_order_relaxed) + step;
        std::array<std::uint8_t, 8> id{};
        for (std::size_t i = 0; i < id.size(); ++i) id[i] = static_cast<std::uint8_t>(current >> (56 - 8 * i));
        return id;
    }

    template<class Profile>
    class NativeShadowsocksPackets {
        struct Lower {
            Session session;
            pro::proxy<TunnelFacade> tunnel;
            Lower(Session const& parent, io::io_context& context) : session(context) {
                session.dns = parent.dns;
                session.local_dns = parent.local_dns;
                session.tunnel_factories = parent.tunnel_factories;
                session.direct_tcp_options = parent.direct_tcp_options;
                session.started = parent.started;
                session.handshake_deadline = parent.handshake_deadline;
            }
            auto send(std::span<std::uint8_t const> bytes) { return tunnel->send(bytes); }
            auto read(std::span<std::uint8_t> bytes) { return tunnel->read(bytes); }
            auto cancel() noexcept -> void { if (tunnel) tunnel->cancel(); session.close(); }
            auto connect(TunnelFactory const& factory, io::io_context& context, net::UnifiedDatagramSocket& socket,
                         io::endpoint peer, Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
                if (session.closed || tunnel) co_return TunnelConnectResult::failed;
                if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                auto stop = co_await capy::this_coro::stop_token;
                std::stop_callback canceled(stop, [this]() noexcept { cancel(); });
                if (session.closed) co_return TunnelConnectResult::failed;
                tunnel = factory(session, context, false);
                if (!tunnel) co_return TunnelConnectResult::failed;
                auto transport = tunnel->packet_transport();
                if (transport.kind == net::PacketTransportKind::none) co_return TunnelConnectResult::failed;
                auto connected = co_await tunnel->connect_packets(net::packet_peer_address(peer), deadline);
                if (connected != TunnelConnectResult::connected) co_return connected;
                if (session.closed || !socket.attach_detour(*this, transport, peer)) co_return TunnelConnectResult::failed;
                if (co_await socket.prepare_detour(deadline) && !session.closed) co_return TunnelConnectResult::connected;
                socket.close();
                co_return Clock::now() >= deadline ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
        };
        Session& session_;
        io::io_context& context_;
        Profile const& profile_;
        platform::SocketBinding const& binding_;
        std::unique_ptr<Lower> lower_;
        net::UnifiedDatagramSocket socket_;
        TunnelFactory const* detour_;
        io::endpoint peer_;
        DnsSlot dns_;
        // Some peers choose the family's outbound socket on the first
        // request of each SS session. Both sessions use this one physical
        // socket, including when the source port is fixed.
        std::array<std::optional<shadowsocks::UdpClientSession>, 2> codecs_;
        std::vector<std::uint8_t> send_storage_, reply_;
        std::size_t reply_offset_ = 0;
        bool canceled_ = false;

        static auto wall_seconds() noexcept -> std::uint64_t {
            auto seconds = platform::calibrated_wall_seconds();
            return seconds >= 0 ? static_cast<std::uint64_t>(seconds) : 0;
        }

        // A complete reply can go straight to the reader. Only a partial
        // stream read needs storage that lives past this call.
        auto decode_reply(std::span<std::uint8_t const> wire, std::span<std::uint8_t> output)
            -> std::expected<std::size_t, std::string> {
            auto now = Clock::now();
            auto wall = wall_seconds();
            shadowsocks::UdpPacketBuffer scratch;
            for (auto& codec : codecs_) {
                if (!codec) continue;
                auto packet = codec->receive_view(scratch, wire, now, wall);
                if (!packet) {
                    using Error = shadowsocks::UdpClientError;
                    auto reason = packet.error();
                    if (reason == Error::session_conflict || reason == Error::time_reversed ||
                        reason == Error::full || reason == Error::invalid_key)
                        return std::unexpected("native SS UDP session is no longer valid");
                    continue;
                }
                // SS2022 already validated the SOCKS address field. The
                // tunnel inserts a two-byte payload length after that field.
                auto address = packet->address;
                if (!address.back() && !address[address.size() - 2]) break;
                auto length = packet->payload.size();
                auto size = address.size() + 2 + length;
                bool partial = size > output.size();
                if (partial) {
                    reply_.resize(size);
                    output = reply_;
                }
                std::ranges::copy(address, output.begin());
                output[address.size()] = static_cast<std::uint8_t>(length >> 8);
                output[address.size() + 1] = static_cast<std::uint8_t>(length);
                std::ranges::copy(packet->payload, output.begin() + address.size() + 2);
                session_.touched = now;
                return partial ? 0 : size;
            }
            return 0;
        }

    public:
        static constexpr net::DatagramFraming framing{net::AddressWire::socks};

        NativeShadowsocksPackets(Session& session, io::io_context& context, Profile const& profile,
                                 platform::SocketBinding const& binding, TunnelFactory const* detour = nullptr)
            : session_(session), context_(context), profile_(profile), binding_(binding), socket_(context), detour_(detour) {}

        auto cancel() noexcept -> void {
            canceled_ = true;
            dns_.cancel();
            socket_.close();
            if (lower_) lower_->cancel();
        }

        auto start(Clock::time_point deadline) -> capy::task<TunnelConnectResult> {
            if (canceled_ || peer_.port() || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            auto stop = co_await capy::this_coro::stop_token;
            std::stop_callback cancel_on_stop(stop, [this]() noexcept { cancel(); });
            if (canceled_) co_return TunnelConnectResult::failed;
            std::optional<std::vector<io::endpoint>> endpoints;
            if (profile_.static_endpoint && !profile_.bootstrap) {
                endpoints.emplace(1, *profile_.static_endpoint);
            } else {
                endpoints = profile_.bootstrap
                    ? co_await resolve_bootstrap_owned(session_, context_, dns_, *profile_.bootstrap, profile_.host, profile_.port, deadline)
                    : co_await resolve_local_owned(session_, context_, dns_, profile_.host, profile_.port, deadline);
            }
            if (canceled_ || session_.closed) co_return TunnelConnectResult::failed;
            if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
            if (!endpoints || endpoints->size() > 64) co_return TunnelConnectResult::retryable;
            for (auto const& endpoint : *endpoints) {
                if (!valid_destination(endpoint)) continue;
                if (detour_) {
                    lower_ = std::make_unique<Lower>(session_, context_);
                    auto result = co_await lower_->connect(*detour_, context_, socket_, endpoint, deadline);
                    if (result != TunnelConnectResult::connected || canceled_ || session_.closed) {
                        socket_.close();
                        lower_.reset();
                        co_return canceled_ || session_.closed ? TunnelConnectResult::failed : result;
                    }
                } else if (auto error = socket_.prepare_physical(endpoint, &binding_, deadline)) {
                    if (Clock::now() >= deadline) co_return TunnelConnectResult::timeout;
                    if (platform::network::retry_interface_error(error)) continue;
                    co_return TunnelConnectResult::failed;
                }
                peer_ = endpoint;
                if (!detour_) session_.record_physical_peer(endpoint);
                co_return TunnelConnectResult::connected;
            }
            co_return TunnelConnectResult::retryable;
        }

        auto send(std::span<std::uint8_t const> bytes) -> capy::task<bool> {
            if (!peer_.port() || canceled_ || session_.closed) co_return false;
            auto frame = net::parse_datagram(framing, {}, bytes);
            if (frame.status != net::DatagramStatus::accepted || frame.consumed != bytes.size() || !frame.destination.port)
                co_return false;
            // parse_datagram consumed exactly one SOCKS address, its two-byte
            // payload length, and the payload.
            auto address = bytes.first(bytes.size() - frame.payload.size() - 2);
            auto& codec = codecs_[frame.destination.family == net::ProxyAddressFamily::ipv6 ? 1 : 0];
            if (!codec) {
                auto id = next_native_session_id();
                if (!id) co_return false;
                codec.emplace(profile_.key, *id, 8, profile_.method);
            }
            // Move the allocation out while the socket owns the send buffer.
            auto wire = codec->request(address, frame.payload, {}, Clock::now(), wall_seconds(),
                profile_.identities, std::move(send_storage_));
            if (!wire || wire->size() > (peer_.is_v4() ? 65507 : 65527)) co_return false;
            auto input = capy::const_buffer(wire->data(), wire->size());
            auto [error, sent] = co_await socket_.send_to(input, peer_);
            if (error || sent != wire->size() || canceled_ || session_.closed) co_return false;
            if (wire->capacity() <= 2048) send_storage_ = std::move(*wire);
            session_.touched = Clock::now();
            co_return true;
        }

        auto read(std::span<std::uint8_t> output) -> capy::task<std::expected<std::size_t, std::string>> {
            if (!peer_.port() || canceled_ || session_.closed || output.empty()) co_return std::unexpected("native SS UDP closed");
            if (reply_.empty()) {
                std::array<std::uint8_t, 65536> input;
                bool const fast_rx = !detour_ && platform::has_nonblock_udp_recvfrom() &&
                    (peer_.is_v4() || (peer_.is_v6() && peer_.address().to_v6().scope_id() == 0));
                while (!canceled_ && !session_.closed) {
                    io::endpoint source;
                    std::error_code error;
                    std::size_t size = 0;
                    bool got_fast = false;
                    if (fast_rx) {
                        auto h = socket_.native_handle();
                        if (h >= 0) {
                            auto r = platform::try_recvfrom_nonblock(platform::to_socket_handle(h),
                                std::as_writable_bytes(std::span(input)));
                            if (r.status == platform::FastIoStatus::ok) {
                                if (r.truncated || (r.source.family != 4 && r.source.family != 6)) continue;
                                if (r.source.family == 4) {
                                    io::ipv4_address::bytes_type b{}; std::copy_n(r.source.address.begin(), 4, b.begin());
                                    source = io::endpoint(io::ipv4_address(b), r.source.port);
                                } else {
                                    io::ipv6_address::bytes_type b{}; std::copy_n(r.source.address.begin(), 16, b.begin());
                                    source = io::endpoint(io::ipv6_address(b), r.source.port);
                                }
                                size = r.bytes;
                                got_fast = true;
                            } else if (r.status == platform::FastIoStatus::error) {
                                error = r.error;
                                got_fast = true;
                            }
                        }
                    }
                    if (!got_fast) {
                        auto buffer = capy::mutable_buffer(input.data(), input.size());
                        auto [rx_err, rx_sz] = co_await socket_.recv_from(buffer, source);
                        error = rx_err; size = rx_sz;
                    }
                    if (error || canceled_ || session_.closed) co_return std::unexpected("native SS UDP read failed");
                    if (source != peer_ || size > input.size()) continue;
                    auto result = decode_reply(std::span(input).first(size), output);
                    if (!result || *result) co_return result;
                    if (!reply_.empty()) break;
                }
            }
            if (reply_.empty()) co_return std::unexpected("native SS UDP closed");
            auto count = std::min(output.size(), reply_.size() - reply_offset_);
            std::ranges::copy(std::span(reply_).subspan(reply_offset_, count), output.begin());
            reply_offset_ += count;
            if (reply_offset_ == reply_.size()) {
                if (reply_.capacity() > 2048) std::vector<std::uint8_t>().swap(reply_);
                else reply_.clear();
                reply_offset_ = 0;
            }
            co_return count;
        }
    };
}
