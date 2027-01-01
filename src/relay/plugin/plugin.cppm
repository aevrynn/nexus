module;
#include "../../../include/nexus/protocol_plugin.h"
#include "../../../include/nexus/protocol_pool.h"
#include "../../../include/nexus/protocol_admission.h"
#include "../../../include/nexus/protocol_listener.h"
#include "../../../include/nexus/protocol_packet_stream.h"
#include "../../../include/nexus/protocol_multiplex.h"
#include "../../../include/nexus/protocol_secure_stream.h"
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
#if defined(NEXUS_PLUGIN_TLS) || defined(NEXUS_PLUGIN_QUIC) || defined(MCPP_FEATURE_TLS_DIAL)
import tls.profiles;
import tls.server_credential;
#endif
import net.datagram_frame;
export import relay.plugin_io;
export import relay.plugin_keys;
import utility;
import net.record_reader;

export namespace relay::plugin {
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

#if defined(NEXUS_PLUGIN_TLS) || defined(NEXUS_PLUGIN_QUIC) || defined(MCPP_FEATURE_TLS_DIAL)
    struct TlsSettings {
        std::string_view server_name, ca_file;
        std::vector<std::array<std::uint8_t, 32>> const& certificate_sha256;
        config::TlsKeyExchange key_exchange;
        config::TlsFingerprint fingerprint;
        config::OutboundTlsFragment const& tls_fragment;
        std::span<std::string const> alpn;
        template<class T>
        explicit TlsSettings(T const& cfg) noexcept
            : server_name(cfg.server_name), ca_file(cfg.ca_file), certificate_sha256(cfg.certificate_sha256),
              key_exchange(cfg.key_exchange), fingerprint(cfg.fingerprint),
              tls_fragment(cfg.tls_fragment), alpn(cfg.alpn) {}
    };
    auto load_tls(TlsSettings const&, std::string_view default_alpn = {},
                  std::optional<std::uint16_t> limit = {}, net::finalmask::Config const* mask = nullptr)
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
    auto host_services() noexcept -> nx_host_v1 const*;
    using KeyView = nx_key_view;
    using Descriptor = nx_protocol_v4 const*;
    inline constexpr std::uint32_t native_packets = NX_PACKET_NATIVE, stream_packets = NX_PACKET_STREAM;
    inline constexpr int drop_packet = NX_PACKET_DROP;
    using PacketBuffer = nx_buffer;
    struct Credential;

    // The current profile and draining predecessors own these resources.
    // Failed candidates cannot keep new, unreferenced state alive.
    class ListenerResources {
        std::map<Descriptor, std::weak_ptr<void>> resources_;
    public:
        auto acquire(Descriptor api) -> std::expected<std::shared_ptr<void>, std::string>;
    };
    using Resources = std::shared_ptr<ListenerResources>;

    // Prepared synchronously on the configuration thread. No batch handle
    // or borrowed pointer is published with a live profile.
    class ConfigurationBatch {
        using Entry = std::unique_ptr<void, void (*)(void*)>;
        std::vector<std::pair<Descriptor, Entry>> active_;
    public:
        ConfigurationBatch() = default;
        ConfigurationBatch(ConfigurationBatch const&) = delete;
        ~ConfigurationBatch() { while (!active_.empty()) active_.pop_back(); }
        auto acquire(Descriptor api) -> std::expected<void*, std::string>;
    };
    struct Profile {
        std::shared_ptr<Credential const> credential;
        std::shared_ptr<void> resource;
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
        nx_protocol_v4 const* api;
        void* configuration;
        nx_stream_v1 const* stream{};
        nx_record_v1 const* records{};
        decltype(nx_stream_v1::encode_into) encode_into{};
        DatagramApi const* datagram{};
        Lifecycle const* lifecycle{};
        nx_transport_v1 const* transport{};
        nx_stream_pool_v1 const* pool{};
        nx_stream_cache_policy cache{};
        nx_setup_v1 const* setup{};
        nx_listener_v1 const* listener{};
        nx_record_v1 const* first_record{};
        nx_packet_filter_v1 const* filter{};
        nx_packet_stream_v1 const* packets{};
        decltype(nx_stream_constraints_v1::direct) direct{};
        nx_exchange_v1 const* exchange{};
        nx_multiplex_v1 const* multiplex{};
        nx_multiplex_policy limits{};
        std::uint32_t requirements{};
        bool uot_request = false;
        bool split_families = false;
        bool local_accept = false;
        std::uint32_t handshake_capacity, result_capacity;
        static auto framing_for(nx_protocol_v4 const* api) noexcept -> net::DatagramFraming {
            return {(api->capabilities & NX_SOCKS_ADDRESS) ? net::AddressWire::socks : net::AddressWire::uot,
                    false, (api->capabilities & NX_TRAILING_CRLF) != 0};
        }
        auto framing() const noexcept -> net::DatagramFraming {
            if (!filter) return framing_for(api);
            return {(filter->framing & NX_SOCKS_ADDRESS) ? net::AddressWire::socks : net::AddressWire::uot,
                    false, (filter->framing & NX_TRAILING_CRLF) != 0};
        }
        auto packet_transport(void const* session = nullptr) const noexcept -> net::PacketTransport {
            if (packets) return net::PacketTransport::plugin(*packets, configuration, session);
            if (!(api->capabilities & NX_DATAGRAMS)) return {};
            return {net::PacketTransportKind::framed, framing(), uot_request};
        }
        Profile(nx_protocol_v4 const* table, void* cfg, std::uint32_t handshake, std::uint32_t result)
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
    auto load(config::PluginSpec const&, bool inbound, bool udp, bool tls = false,
              config::TcpProxyTls const* tls_options = nullptr, ListenerResources* resources = nullptr,
              ConfigurationBatch* batch = nullptr)
        -> std::expected<Handle, std::string>;
    auto read_key(std::string_view path, std::span<std::uint8_t> output)
        -> std::expected<std::size_t, std::string>;
    auto bind_keyed(Descriptor, bool inbound, std::string_view method,
                    std::span<KeyView const> keys, std::uint32_t mode) -> std::expected<Handle, std::string>;
    auto bind_control(std::string_view module, nx_options_v1 const*) -> std::expected<Handle, std::string>;
    auto run_exchange(Profile const&, void*, StreamIo&, Deadline, std::stop_token) -> capy::task<bool>;

    inline constexpr auto log_info = NX_LOG_INFO, log_warn = NX_LOG_WARN, log_error = NX_LOG_ERROR;
    auto load_service(config::PluginSpec const&) -> std::expected<Handle, std::string>;
    auto load_endpoint(config::PluginSpec const&) -> std::expected<Handle, std::string>;

    using Text = nx_text_view;
    using AdmissionResult = nx_admission_result;
    inline constexpr auto no_index = NX_NO_INDEX, default_backend = NX_DEFAULT_BACKEND;
    inline constexpr int admit = NX_READY, append_prefix = NX_READ_PREFIX, replay_prefix = NX_ADMISSION_FALLBACK;
    inline constexpr auto network_udp = NX_UDP;
    struct Admission {
        Handle multiplex, filter;
        nx_admission_v1 const* api{};
        std::unique_ptr<void, void (*)(void*)> listener{nullptr, nullptr};
        std::vector<std::string> owned_alpn;
        std::vector<std::string_view> preferences;
        std::string_view required;
        net::DatagramFraming framing;
        bool datagrams = false;
    };
    auto load_admission(config::PluginSpec const& spec,
                        config::StreamInbound const& settings, ListenerResources* shared)
        -> std::expected<Admission, std::string>;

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

    using Destination = std::optional<net::ProxyAddress>;

    // Keep short greetings in the coroutine frame. Large or unspecified
    // handshakes retain their advertised capacity without inflating every frame.
    template<std::size_t Inline>
    class ControlBuffer {
        std::array<std::uint8_t, Inline> local_;
        std::unique_ptr<std::uint8_t[]> storage_;
    public:
        explicit ControlBuffer(std::size_t capacity) {
            if (capacity > local_.size()) storage_ = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
        }
        auto grow(std::size_t capacity, std::size_t keep, std::size_t sensitive = 0) -> void {
            auto next = std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
            if (keep) std::copy_n(get(), keep, next.get());
            if (sensitive) utility::secure_zero(get(), sensitive);
            storage_ = std::move(next);
        }
        auto get() noexcept -> std::uint8_t* { return storage_ ? storage_.get() : local_.data(); }
        auto take() noexcept -> std::unique_ptr<std::uint8_t[]> { return std::move(storage_); }
    };

    // Only allocated for record plugins. Pending input borrows wire until
    // every decoded byte has been drained, including after a short read.
    struct RecordInput {
        net::RecordDrain decoder;
        nx_record_v1 const* first = nullptr;
        std::array<std::uint8_t,NX_STREAM_BLOCK_BYTES> wire;
    };

    class Stream {
        Profile const& profile_;
        StreamIo raw_;
        void* state_ = nullptr;
        static constexpr std::size_t chunk = NX_STREAM_BLOCK_BYTES;
        std::unique_ptr<std::uint8_t[]> tx_, rx_;
        Input pending_;
        std::unique_ptr<RecordInput> records_;
        bool eof_ = false, drain_ = false, finished_ = false;
        bool output_closed_ = false, interrupted_ = false;
        bool early_ = false, established_ = false, rejected_ = false;
        bool direct_input_ = false, direct_output_ = false;
        bool parked_ = false, final_sent_ = false;
        std::uint32_t reply_timeout_ms_ = 0;

        auto io_deadline(this Stream const& self, Deadline until) noexcept -> Deadline {
            if (!until && self.profile_.cache.io_timeout_ms)
                return std::chrono::steady_clock::now() + std::chrono::milliseconds(self.profile_.cache.io_timeout_ms);
            return until;
        }

        std::optional<std::stop_source> wait_stop_;
        auto handshake(nx_destination* accepted, Deadline until, std::stop_token parent,
                       corosio::endpoint endpoint = {}, std::string_view domain = {}, bool packets = false,
                       net::ProxyAddress const* first = nullptr) -> capy::task<bool>;
        static auto valid(int status, nx_io const& io, Input in, std::size_t cap) noexcept -> bool {
            if (io.produced > cap || io.consumed > in.size()) return false;
            if (status == NX_READY) return io.consumed == in.size();
            return status == NX_MORE && (io.consumed || io.produced);
        }
        auto encode_blocks(Input in, Deadline until, bool final) -> capy::task<bool>;
        auto encode(Input in, Deadline until, bool final) -> capy::task<bool>;
    public:
        template<class Carrier>
        Stream(Profile const& p, Carrier& raw) noexcept : profile_(p), raw_(raw) {}
        Stream(Stream const&) = delete;
        ~Stream() {
            if (state_) (profile_.transport ? profile_.transport->destroy : profile_.api->close)(state_);
        }

        auto rejected() const noexcept -> bool { return rejected_; }
        auto token() const noexcept -> std::uint64_t {
            return state_ && profile_.listener ? profile_.listener->token(state_) : 0;
        }
        auto state() const noexcept -> void* { return state_; }
        auto adopt_exchange(void* state) noexcept -> void { state_ = state; established_ = drain_ = true; }
        auto framing() const noexcept -> net::DatagramFraming { return profile_.framing(); }
        [[nodiscard]] auto early_payload(this Stream const& self) noexcept -> Input {
            return self.early_ ? self.pending_ : Input{};
        }
        auto discard_early(this Stream& self) noexcept -> void {
            self.early_ = false;
            self.pending_ = {};
            if (self.direct_input_ || !self.profile_.api->decode || (self.profile_.api->capabilities & NX_DECODE_IN_PLACE)) self.rx_.reset();
        }
        [[nodiscard]] auto park(this Stream& self) noexcept -> bool {
            auto pool = self.profile_.pool;
            if (!pool || !self.established_ || !self.finished_ || !self.final_sent_ || self.interrupted_ ||
                self.eof_ || !self.pending_.empty() || pool->park(self.state_) != 1) return false;
            // Keep protocol state but release the per-transfer allocations.
            self.tx_.reset();
            self.rx_.reset();
            self.pending_ = {};
            self.established_ = self.finished_ = self.output_closed_ = self.final_sent_ = false;
            self.parked_ = true;
            return true;
        }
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
        auto reply_error(this Stream& self, std::uint8_t error, Deadline until) -> capy::task<bool> {
            return self.reply(false, until, error);
        }
        auto reply(bool connected, Deadline until, std::uint8_t error = 0) -> capy::task<bool> {
            auto failure = !connected && profile_.pool ? profile_.pool->failure : nullptr;
            if (!failure && !profile_.api->result) co_return true;
            ControlBuffer<64> buffer(profile_.result_capacity);
            std::size_t size = 0;
            auto status = failure ? failure(state_, error, buffer.get(), profile_.result_capacity, &size)
                                  : profile_.api->result(state_, connected, buffer.get(), profile_.result_capacity, &size);
            if (status != NX_READY || size > profile_.result_capacity) co_return false;
            if (!size) co_return true;
            co_return co_await raw_.send(Input{buffer.get(), size}, until);
        }
        auto accept(Deadline until, std::stop_token stop, Destination* peer = nullptr)
            -> capy::task<std::expected<Destination, std::string>> {
            if (peer) peer->reset();
            nx_destination d{};
            if (!co_await handshake(&d, until, std::move(stop))) co_return std::unexpected("plugin handshake failed");
            if (finished_) co_return Destination{};
            auto udp = d.network == NX_UDP && (profile_.api->capabilities & NX_DATAGRAMS);
            if (udp && !d.length && !d.family && !d.port) co_return Destination{};
            if ((!udp && d.network != NX_TCP) || (d.family != 4 && d.family != 6 && d.family != 0))
                co_return std::unexpected("invalid plugin destination");
            net::ProxyAddress a;
            a.family = d.family == 4 ? net::ProxyAddressFamily::ipv4 : d.family == 6 ?
                net::ProxyAddressFamily::ipv6 : net::ProxyAddressFamily::domain;
            a.port = d.port;
            a.length = d.length;
            std::copy_n(d.host, d.length, a.bytes.begin());
            if (!net::valid_proxy_address(a) || (!a.port && !udp))
                co_return std::unexpected("invalid plugin address");
            if (udp) {
                if (peer) *peer = a;
                co_return Destination{};
            }
            co_return Destination{a};
        }

        auto connect(corosio::endpoint target, std::string_view domain, bool packets, Deadline until,
                     std::stop_token stop, net::ProxyAddress const* first = nullptr,
                     std::uint32_t timeout_ms = 0) -> capy::task<bool> {
            reply_timeout_ms_ = profile_.pool && profile_.pool->awaiting_ack && !packets ? timeout_ms : 0;
            return handshake(nullptr, until, std::move(stop), target, domain, packets, first);
        }
        auto served_locally() const noexcept -> bool { return finished_; }
        auto cancel_wait() noexcept -> void {
            if (std::exchange(interrupted_, true)) return;
            if (!established_ && state_ && profile_.transport && profile_.transport->interrupt)
                profile_.transport->interrupt(state_);
            if (wait_stop_) wait_stop_->request_stop();
        }
        auto cancel() noexcept -> void { cancel_wait(); raw_.cancel(); }
        static auto rejected_write() -> capy::task<bool> { co_return false; }
        auto send(Input in, Deadline until = {}) -> capy::task<bool> {
            if (output_closed_ || interrupted_) return rejected_write();
            if (direct_output_) return raw_.send(in, until);
            if (profile_.stream) return encode_blocks(in, until, false);
            return profile_.api->encode ? encode(in, io_deadline(until), false) : raw_.send(in, until);
        }
        auto close_output() -> capy::task<bool> {
            if (output_closed_ || interrupted_) co_return false;
            if (direct_output_) {
                output_closed_ = true;
                co_return co_await raw_.close_output();
            }
            if (!profile_.stream && !profile_.api->encode) output_closed_ = true;
            if (profile_.stream) {
                if (!co_await encode_blocks({}, {}, true)) co_return false;
            } else if (profile_.api->encode && !co_await encode({}, io_deadline({}), true)) co_return false;
            if (profile_.pool) {
                final_sent_ = true;
                co_return true;
            }
            co_return co_await raw_.close_output();
        }
        auto read(Bytes out, Deadline until = {}, bool preserve = false) -> capy::task<std::expected<std::size_t, std::string>>;
    };
}

namespace relay::plugin {
    auto new_profile(Descriptor api) -> std::expected<std::shared_ptr<Profile>, std::string>;
    auto prepare_filter(Profile&, std::uint32_t role, std::uint32_t mode,
                        config::PluginSpec const&, ListenerResources*, std::span<KeyView const> keys, ConfigurationBatch*)
        -> std::expected<void, std::string>;
    auto prepare_multiplex(Profile&, std::uint32_t role, bool secure, nx_options_v1 const*)
        -> std::expected<void, std::string>;
}
