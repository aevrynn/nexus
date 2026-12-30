module;
#include "../../include/nexus/protocol_plugin.h"
export module relay.plugin;
import std;
import capy;
import corosio;
import net.operation_token;
import config;
import rules;
#ifdef NEXUS_PLUGIN_QUIC
import quic.transport_options;
#endif
#if defined(NEXUS_PLUGIN_TLS) || defined(NEXUS_PLUGIN_QUIC)
import tls.profiles;
import tls.server_credential;
#endif
import net.datagram_frame;
import net.socket_stream;
import net.record_reader;

export namespace relay::plugin {
    auto register_builtin(std::string_view name, nx_protocol_v3 const* api) -> bool;
    using EndpointNetwork = nx_endpoint_network;
    using EndpointApi = nx_endpoint_v2;
    using EndpointStatus = nx_endpoint_status;
    inline constexpr auto status_abi = NX_STATUS_ABI;
    inline constexpr auto status_latency = NX_STATUS_LATENCY, status_peers = NX_STATUS_PEERS, status_login = NX_STATUS_NEEDS_LOGIN;
    inline constexpr auto status_pending = NX_STATUS_PENDING;
    inline constexpr auto target_size = offsetof(nx_endpoint_v2, target_command) + sizeof(nx_endpoint_v2::target_command);
    inline constexpr auto exits_size = offsetof(nx_endpoint_v2, exits) + sizeof(nx_endpoint_v2::exits);
    inline constexpr auto targeted = NX_ENDPOINT_SELECT_EXIT | NX_ENDPOINT_PING;
    inline constexpr auto command_size = offsetof(nx_endpoint_v2, command) + sizeof(nx_endpoint_v2::command);
    inline constexpr auto endpoint_actions = std::array{
        std::pair{"reconnect", NX_ENDPOINT_RECONNECT}, std::pair{"login", NX_ENDPOINT_LOGIN},
        std::pair{"logout", NX_ENDPOINT_LOGOUT}, std::pair{"cancel", NX_ENDPOINT_CANCEL},
        std::pair{"select-exit", NX_ENDPOINT_SELECT_EXIT}, std::pair{"ping", NX_ENDPOINT_PING},
        std::pair{"close-idle", NX_ENDPOINT_CLOSE_IDLE}};
    inline constexpr int accepted = NX_ACTION_ACCEPTED, busy = NX_ACTION_BUSY, stale = NX_ACTION_STALE, unavailable = NX_ACTION_UNAVAILABLE;
    inline constexpr auto status_size = offsetof(nx_endpoint_v2, status) + sizeof(nx_endpoint_v2::status);
    using DatagramView = nx_datagram_view;
    using DatagramApi = nx_datagram_v1;
    using TaskDone = nx_task_done;
    using TaskAddress = nx_ip_address;
    using Lifecycle = nx_lifecycle_v1;
    using UdpPacket = nx_udp_packet;
    using UdpDone = nx_udp_done;
    using UdpOpenDone = nx_udp_open_done;
    inline constexpr auto udp_gro = NX_UDP_GRO, udp_batch_max = NX_UDP_BATCH_MAX;
    inline constexpr int task_ok = NX_TASK_OK, task_cancelled = NX_TASK_CANCELLED, task_stale = NX_TASK_STALE,
                         task_timeout = NX_TASK_TIMEOUT, task_failed = NX_TASK_FAILED;

    using BlockLease = nx_block_lease;
    using RouteTarget = nx_destination;
    inline constexpr auto network_tcp = NX_TCP;
    using SocketAddress = nx_socket_address;
    using TcpDone = nx_tcp_done;
    using TcpRetire = nx_tcp_retire;
    inline constexpr int task_eof = NX_TASK_EOF;
    inline constexpr auto pool_batch_max = NX_POOL_BATCH_MAX;

#if defined(NEXUS_PLUGIN_TLS) || defined(NEXUS_PLUGIN_QUIC)
    auto load_tls(config::TcpProxyTls const&, bool http_default)
        -> std::expected<tls::ShapedClientProfile, std::string>;
#endif
#ifdef NEXUS_PLUGIN_QUIC
    struct QuicServerIdentity {
        tls::ServerCredential credential;
        std::string alpn;
        quic::CongestionControl congestion;
    };
    struct QuicClientIdentity {
        tls::ShapedClientProfile tls;
        quic::CongestionControl congestion;
    };
#endif
    struct Credential;
    struct Profile {
        std::shared_ptr<Credential const> credential;
        std::unique_ptr<rules::RouteProgram> carrier;
#ifdef NEXUS_PLUGIN_QUIC
        std::unique_ptr<QuicClientIdentity const> quic_identity;
        std::unique_ptr<QuicServerIdentity const> quic_server;
#endif
#ifdef NEXUS_PLUGIN_TLS
        std::unique_ptr<tls::ShapedClientProfile const> secure;
        auto requires_tls() const noexcept -> bool { return bool(secure); }
#else
        auto requires_tls() const noexcept -> bool { return false; }
#endif
        std::shared_ptr<Profile const> parent;
        nx_protocol_v3 const* api;
        void* configuration;
        nx_stream_v1 const* stream{};
        nx_record_v1 const* records{};
        decltype(nx_stream_v1::encode_into) encode_into{};
        DatagramApi const* datagram{};
        Lifecycle const* lifecycle{};
        nx_transport_v1 const* transport{};
        bool local_accept = false;
        std::uint32_t handshake_capacity, result_capacity;
        auto framing() const noexcept -> net::DatagramFraming {
            return {(api->capabilities & NX_SOCKS_ADDRESS) ? net::AddressWire::socks : net::AddressWire::uot,
                    false, (api->capabilities & NX_TRAILING_CRLF) != 0};
        }
        Profile(nx_protocol_v3 const* table, void* cfg, std::uint32_t handshake, std::uint32_t result)
            : api(table), configuration(cfg), handshake_capacity(handshake), result_capacity(result) {}
        Profile(Profile const&) = delete;
        void (*stop_endpoint)(void*) = nullptr;
        ~Profile() {
            if (!configuration) return;
            if (stop_endpoint) stop_endpoint(configuration);
            api->release(configuration);
        }
    };
    using Handle = std::shared_ptr<Profile const>;
    auto load(config::PluginSpec const&, bool inbound, bool udp) -> std::expected<Handle, std::string>;

    inline constexpr auto log_info = NX_LOG_INFO, log_warn = NX_LOG_WARN, log_error = NX_LOG_ERROR;
    auto load_service(config::PluginSpec const&) -> std::expected<Handle, std::string>;
    auto load_endpoint(config::PluginSpec const&) -> std::expected<Handle, std::string>;

    // Scoped to one configuration build. Views retain their parent even if
    // the outbound table destroys the base factory first.
    class EndpointProfiles {
        std::map<std::string_view, Handle, std::less<>> bases_;
    public:
        auto load(std::string_view name, config::PluginEndpoint const& ep) -> std::expected<Handle, std::string> {
            if (ep.exit_parent.empty()) {
                auto base = load_endpoint(ep.spec);
                if (base) bases_.emplace(name, *base);
                return base;
            }
            auto it = bases_.find(ep.exit_parent);
            if (it == bases_.end()) return std::unexpected("missing plugin identity");
            auto const& base = it->second;
            auto const& api = *base->api->endpoint;
            if (api.size < offsetof(nx_endpoint_v2, derive_exit) + sizeof(api.derive_exit) || !api.derive_exit)
                return std::unexpected("plugin does not support exit views");
            auto view = std::make_shared<Profile>(base->api, nullptr, base->handshake_capacity, base->result_capacity);
            view->parent = base;
            auto cfg = api.derive_exit(base->configuration, ep.exit_node.data(), ep.exit_node.size());
            if (!cfg || cfg == base->configuration) return std::unexpected("plugin rejected exit view");
            view->configuration = cfg;
            view->datagram = base->datagram;
            view->stop_endpoint = base->stop_endpoint;
            return view;
        }
    };

    using Deadline = net::StreamDeadline;
    using Bytes = std::span<std::uint8_t>;
    using Input = std::span<std::uint8_t const>;
    using Destination = std::optional<net::ProxyAddress>;

    // Keep short greetings in the coroutine frame. Large or unspecified
    // handshakes retain their advertised capacity without inflating every frame.
    class ControlBuffer {
        std::array<std::uint8_t, 64> local_;
        std::unique_ptr<std::uint8_t[]> storage_;
    public:
        explicit ControlBuffer(std::size_t capacity) {
            if (capacity > local_.size()) storage_ = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
        }
        auto get() noexcept -> std::uint8_t* { return storage_ ? storage_.get() : local_.data(); }
        auto take() noexcept -> std::unique_ptr<std::uint8_t[]> { return std::move(storage_); }
    };

    // Only allocated for record plugins. Pending input borrows wire until
    // every decoded byte has been drained, including after a short read.
    struct RecordInput {
        net::RecordDrain decoder;
        std::array<std::uint8_t,NX_STREAM_BLOCK_BYTES> wire;
    };

    template<class Raw>
    class Stream {
        Profile const& profile_;
        Raw& raw_;
        void* state_ = nullptr;
        static constexpr std::size_t chunk = NX_STREAM_BLOCK_BYTES;
        std::unique_ptr<std::uint8_t[]> tx_, rx_;
        Input pending_;
        std::unique_ptr<RecordInput> records_;
        bool eof_ = false, drain_ = false, finished_ = false;
        bool output_closed_ = false, interrupted_ = false;
        bool early_ = false;

        // No stop-state allocation on the usual read/write-only handshake.
        std::optional<std::stop_source> wait_stop_;
        auto handshake(bool inbound, nx_destination& target, Deadline until, std::stop_token parent) -> capy::task<bool> {
            if (state_ || interrupted_ || parent.stop_requested() ||
                (until && std::chrono::steady_clock::now() >= *until)) co_return false;
            if (auto t = profile_.transport) {
                auto limit = until ? static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                    until->time_since_epoch()).count()) : UINT64_MAX;
                state_ = t->open(profile_.configuration, inbound ? NX_INBOUND : NX_OUTBOUND,
                                 inbound ? nullptr : &target, limit);
            } else state_ = profile_.api->open(profile_.configuration);
            if (!state_) co_return false;
            struct HandshakeGuard {
                Stream& stream;
                bool committed = false;
                ~HandshakeGuard() {
                    if (!committed) stream.cancel_wait();
                    stream.wait_stop_.reset();
                }
            } guard{*this};
            std::size_t received = 0;
            ControlBuffer buffer(profile_.handshake_capacity);
            for (;;) {
                if (interrupted_ || parent.stop_requested() || (until && std::chrono::steady_clock::now() >= *until)) co_return false;
                std::size_t count = 0;
                auto op = profile_.api->handshake(state_, &target, buffer.get(), profile_.handshake_capacity, received, &count);
                if (op == NX_READ || op == NX_READ_PREFIX) {
                    if (op == NX_READ) received = 0;
                    if (count <= received || count > profile_.handshake_capacity) co_return false;
                    do {
                        auto n = co_await raw_.read(Bytes{buffer.get() + received, count - received}, until);
                        if (!n || !*n || *n > count - received || interrupted_ || parent.stop_requested())
                            co_return false;
                        received += *n;
                    } while (op == NX_READ && received < count);
                    continue;
                }
                received = 0;
                if (op == NX_READY) {
                    if (profile_.transport && count) {
                        if (count > profile_.handshake_capacity) co_return false;
                        bool const buffered = profile_.api->decode && !(profile_.api->capabilities & NX_DECODE_IN_PLACE);
                        if (!buffered || profile_.handshake_capacity >= chunk) rx_ = buffer.take();
                        if (!rx_) {
                            rx_ = std::make_unique_for_overwrite<std::uint8_t[]>(buffered ? std::max(chunk, count) : count);
                            std::copy_n(buffer.get(), count, rx_.get());
                        }
                        early_ = true;
                        pending_ = {rx_.get(), count};
                    }
                    guard.committed = true;
                    co_return true;
                }
                if (op == NX_FINISH && inbound && (profile_.api->capabilities & NX_LOCAL_SERVICE)) {
                    finished_ = guard.committed = true;
                    co_return true;
                }
                if (op == NX_WAIT) {
                    if (!count || !until || count > std::numeric_limits<std::uint32_t>::max()) co_return false;
                    auto now = std::chrono::steady_clock::now();
                    auto pause = std::chrono::milliseconds(count);
                    if (pause >= *until - now) co_return false;
                    if (!wait_stop_) wait_stop_.emplace();
                    std::stop_callback cancel_wait(parent, [this]() noexcept { wait_stop_->request_stop(); });
                    auto [ec] = co_await net::OperationToken(corosio::delay(pause), *wait_stop_);
                    if (ec || wait_stop_->stop_requested()) co_return false;
                    continue;
                }
                if (op != NX_WRITE || !count || count > profile_.handshake_capacity) co_return false;
                if (!co_await raw_.send(Input{buffer.get(), count}, until)) co_return false;
            }
        }
        static auto valid(int status, nx_io const& io, Input in, std::size_t cap) noexcept -> bool {
            if (io.produced > cap || io.consumed > in.size()) return false;
            if (status == NX_READY) return io.consumed == in.size();
            return status == NX_MORE && (io.consumed || io.produced);
        }
        // The relay can pass immutable input. Keep one writable allocation per
        // direction and wait for each raw send before reusing its storage.
        auto encode_blocks(Input in, Deadline until, bool final) -> capy::task<bool> {
            if (!state_ || output_closed_ || interrupted_) co_return false;
            if (in.empty() && !final) co_return true;
            // State may advance before a send fails or is cancelled. Only
            // reopen after the entire write commits, never retry a prefix.
            output_closed_ = true;
            auto const& stream = *profile_.stream;
            auto const head = std::size_t{stream.headroom};
            auto const tail = std::size_t{stream.tailroom};
            if (!tx_) {
                auto capacity = head + tail + (final ? 0 : chunk);
                tx_ = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
            }
            do {
                auto const size = std::min(in.size(), chunk);
                auto const capacity = head + size + tail;
                auto* const base = tx_.get();
                Input frame;
                if (auto encode_into = profile_.encode_into) {
                    std::size_t written = 0;
                    if (encode_into(state_, in.data(), size, base, capacity, &written, final) != NX_READY ||
                        written > capacity) {
                        co_return false;
                    }
                    frame = {base, written};
                } else {
                    if (size) std::memcpy(base + head, in.data(), size);
                    nx_buffer block{base, capacity, head, size};
                    if (stream.encode_block(state_, &block, final) != NX_READY ||
                        block.base != base || block.capacity != capacity || !nx_buffer_valid(&block)) {
                        co_return false;
                    }
                    frame = {base + block.offset, block.length};
                }
                if (!frame.empty() && !co_await raw_.send(frame, until)) {
                    co_return false;
                }
                if (interrupted_) co_return false;
                in = in.subspan(size);
            } while (!in.empty());
            output_closed_ = final;
            co_return true;
        }
        auto encode(Input in, Deadline until, bool final) -> capy::task<bool> {
            if (!state_ || output_closed_ || interrupted_) co_return false;
            output_closed_ = true;
            if (!tx_) tx_ = std::make_unique_for_overwrite<std::uint8_t[]>(chunk);
            for (;;) {
                nx_io io{in.data(), in.size(), 0, tx_.get(), chunk, 0};
                auto rc = profile_.api->encode(state_, &io, final);
                if (!valid(rc, io, in, chunk)) co_return false;
                if (io.produced && !co_await raw_.send(Input{tx_.get(), io.produced}, until)) co_return false;
                if (interrupted_) co_return false;
                if (rc == NX_READY) {
                    output_closed_ = final;
                    co_return true;
                }
                in = in.subspan(io.consumed);
            }
        }
    public:
        Stream(Profile const& p, Raw& raw) : profile_(p), raw_(raw) {}
        Stream(Stream const&) = delete;
        ~Stream() {
            if (state_) (profile_.transport ? profile_.transport->destroy : profile_.api->close)(state_);
        }

        auto framing() const noexcept -> net::DatagramFraming { return profile_.framing(); }
        auto principal() const -> std::optional<std::string_view> {
            if (!profile_.api->principal) return std::string_view{};
            std::size_t size = 0;
            auto name = profile_.api->principal(state_, &size);
            if (!size) return std::string_view{};
            if (!name || size > 255) return {};
            std::string_view user(name, size);
            if (std::ranges::any_of(user, [](unsigned char c) { return c < 32 || c == 127; })) return {};
            return user;
        }
        auto reply(bool connected, Deadline until) -> capy::task<bool> {
            if (!profile_.api->result) co_return true;
            ControlBuffer buffer(profile_.result_capacity);
            std::size_t size = 0;
            if (profile_.api->result(state_, connected, buffer.get(), profile_.result_capacity, &size) != NX_READY ||
                size > profile_.result_capacity) co_return false;
            if (!size) co_return true;
            co_return co_await raw_.send(Input{buffer.get(), size}, until);
        }
        auto accept(Deadline until, std::stop_token stop) -> capy::task<std::expected<Destination, std::string>> {
            nx_destination d{};
            if (!co_await handshake(true, d, until, stop)) co_return std::unexpected("plugin handshake failed");
            if (finished_) co_return Destination{};
            if (d.network == NX_UDP && (profile_.api->capabilities & NX_DATAGRAMS)) co_return Destination{};
            if (d.network != NX_TCP || (d.family != 4 && d.family != 6 && d.family != 0))
                co_return std::unexpected("invalid plugin destination");
            net::ProxyAddress a;
            a.family = d.family == 4 ? net::ProxyAddressFamily::ipv4 : d.family == 6 ?
                net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::domain;
            a.port = d.port;
            a.length = d.length;
            std::copy_n(d.host, d.length, a.bytes.begin());
            if (!a.port || !net::valid_proxy_address(a)) co_return std::unexpected("invalid plugin address");
            co_return Destination{a};
        }

        template<class Endpoint>
        auto connect(Endpoint target, std::string_view domain, bool packets, Deadline until, std::stop_token stop) -> capy::task<bool> {
            nx_destination d{};
            d.network = packets ? NX_UDP : NX_TCP;
            if (!packets) {
                d.port = target.port();
                if (!domain.empty()) {
                    if (domain.size() > sizeof(d.host)) co_return false;
                    d.length = static_cast<std::uint8_t>(domain.size());
                    std::ranges::copy(domain, d.host);
                } else if (target.address().is_v6()) {
                    d.family = 6; d.length = 16;
                    std::ranges::copy(target.address().to_v6().to_bytes(), d.host);
                } else {
                    d.family = 4; d.length = 4;
                    std::ranges::copy(target.address().to_v4().to_bytes(), d.host);
                }
            }
            co_return co_await handshake(false, d, until, stop);
        }
        auto served_locally() const noexcept -> bool { return finished_; }
        auto cancel_wait() noexcept -> void {
            if (std::exchange(interrupted_, true)) return;
            if (state_ && profile_.transport && profile_.transport->interrupt)
                profile_.transport->interrupt(state_);
            if (wait_stop_) wait_stop_->request_stop();
        }
        auto cancel() noexcept -> void { cancel_wait(); raw_.cancel(); }
        auto send(Input in, Deadline until = {}) -> capy::task<bool> {
            if (profile_.stream) return encode_blocks(in, until, false);
            return profile_.api->encode ? encode(in, until, false) : raw_.send(in, until);
        }
        auto close_output() -> capy::task<bool> {
            if (profile_.stream) {
                if (!co_await encode_blocks({}, {}, true)) co_return false;
            } else if (profile_.api->encode && !co_await encode({}, {}, true)) co_return false;
            co_return co_await raw_.close_output();
        }
        auto read(Bytes out, Deadline until = {}) -> capy::task<std::expected<std::size_t, std::string>> {
            if (out.empty() || finished_) co_return 0;
            if (early_) {
                auto n = std::min(pending_.size(), out.size());
                std::copy_n(pending_.data(), n, out.data());
                early_ = n != pending_.size();
                pending_ = pending_.subspan(n);
                if (!early_) {
                    pending_ = {};
                    if (!profile_.api->decode || (profile_.api->capabilities & NX_DECODE_IN_PLACE)) rx_.reset();
                }
                co_return n;
            }
            if (auto api=profile_.records) {
                if (!records_) records_=std::make_unique_for_overwrite<RecordInput>();
                for (;;) {
                    auto result=records_->decoder.drain(*api,state_,pending_,out);
                    if (!result) co_return std::unexpected("plugin record decode failed");
                    if (*result) co_return *result;
                    auto n=co_await raw_.read(records_->wire,until);
                    if (!n || *n>chunk) co_return std::unexpected("plugin read failed");
                    if (!*n) {
                        if (!records_->decoder.finish()) co_return std::unexpected("truncated plugin record");
                        finished_=true;
                        co_return 0;
                    }
                    pending_=Input{records_->wire.data(),*n};
                }
            }
            if (!profile_.api->decode) {
                auto n = co_await raw_.read(out, until);
                if (!n) co_return std::unexpected("plugin read failed");
                co_return *n;
            }
            if (profile_.api->capabilities & NX_DECODE_IN_PLACE) {
                for (;;) {
                    auto n = co_await raw_.read(out, until);
                    if (!n || *n > out.size()) co_return std::unexpected("plugin read failed");
                    nx_io io{out.data(), *n, 0, out.data(), *n, 0};
                    auto rc = profile_.api->decode(state_, &io, !*n);
                    if (rc != NX_READY || io.consumed != *n || io.produced > *n)
                        co_return std::unexpected("invalid in-place plugin decode");
                    finished_ = !*n;
                    if (io.produced || finished_) co_return io.produced;
                }
            }
            if (!rx_) rx_ = std::make_unique_for_overwrite<std::uint8_t[]>(chunk);
            for (;;) {
                if (!drain_ && !eof_) {
                    auto n = co_await raw_.read(Bytes{rx_.get(), chunk}, until);
                    if (!n) co_return std::unexpected("plugin read failed");
                    pending_ = Input{rx_.get(), *n};
                    eof_ = !*n;
                }
                nx_io io{pending_.data(), pending_.size(), 0, out.data(), out.size(), 0};
                auto rc = profile_.api->decode(state_, &io, eof_);
                if (!valid(rc, io, pending_, out.size())) co_return std::unexpected("plugin decode failed");
                pending_ = pending_.subspan(io.consumed);
                drain_ = rc == NX_MORE;
                finished_ = eof_ && !drain_;
                if (io.produced || finished_) co_return io.produced;
            }
        }
    };
}
