export module plugin.wireguard.endpoint;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.admission;
import plugin.wireguard.cookie;
import plugin.wireguard.crypto;
import plugin.wireguard.identity;
import plugin.wireguard.initiation;
import plugin.wireguard.noise;
import plugin.wireguard.routing;
import plugin.wireguard.session;

export namespace wireguard {
    // Common IPv4/IPv6 UDP payload ceiling without jumbo/extension headers.
    // Actual path MTU remains the socket/device host's responsibility.
    inline constexpr std::size_t endpoint_max_outer_payload=65535-20-8;
    inline constexpr std::size_t endpoint_max_inner_mtu=endpoint_max_outer_payload-transport_overhead;
    enum class EndpointError { configuration,closed,clock,invalid_packet,disallowed_source,disallowed_destination,
        source,index_exhausted,index_conflict,stale_attempt,not_due,queue_full,no_key,cookie_secret,protocol };
    struct EndpointFailure { EndpointError code; std::optional<Error> protocol; };
    using AllowedPrefix=routing::Prefix;
    using SourcePolicyView=routing::SourcePolicyView;
    struct InnerPacket {
        std::uint8_t family;
        std::array<std::uint8_t,16> source{},destination{};
        std::span<std::uint8_t const> packet;
    };
    using routing::valid_prefix;
    using routing::prefix_contains;
    [[nodiscard]] auto parse_inner_packet(std::span<std::uint8_t const>) noexcept -> std::expected<InnerPacket,EndpointFailure>;
    struct EndpointConfig {
        Key peer_public{};
        std::vector<AllowedPrefix> allowed_ips;
        std::optional<EndpointAddress> peer;
        std::size_t mtu=1420,queue_packets=64,queue_bytes=1024*1024;
        std::chrono::seconds persistent_keepalive{0};
        bool relay_only=false;
    };
    enum class HandshakeReason { data,rekey,retry,persistent_keepalive,manual,response };
    struct HandshakeRequest {
        std::uint64_t ticket;
        HandshakeReason reason;
        Clock::time_point expires;
    };
    using CookieRequest=admission::CookieRequest;
    enum class OutboundKind { initiation,response,data,keepalive,cookie };
    struct EndpointDatagram {
        std::uint64_t serial;
        EndpointAddress destination;
        std::vector<std::uint8_t> bytes;
        OutboundKind kind;
        bool relay=false;
    };
    struct EndpointPoll {
        std::optional<HandshakeRequest> handshake;
        std::optional<CookieRequest> cookie;
        std::optional<EndpointDatagram> datagram;
        bool gave_up=false;
    };
    struct EndpointReceived {
        std::vector<std::uint8_t> packet;
        std::optional<HandshakeRequest> handshake;
        std::optional<CookieRequest> cookie;
        bool keepalive=false,peer_changed=false,key_confirmed=false,cookie_consumed=false;
    };
    struct EndpointStatus {
        std::optional<EndpointAddress> peer;
        std::optional<std::uint32_t> current,previous,pending,handshake;
        std::uint64_t latest_attempt=0;
        std::size_t queued_packets=0,queued_bytes=0,indexes=0;
    };
    enum class IndexMode { probe,exact };
    struct ReceiverIndex {
        bool used{};
        std::uint32_t value{};
        std::uint64_t ticket{};
    };
    inline constexpr std::size_t index_count = 8;
    using ReceiverIndexes=std::array<ReceiverIndex,index_count>;
    // A stable, single-executor owner for one peer. No socket, clock sampling,
    // entropy source, detached task or global receiver-index registry is hidden
    // here. A multi-peer host must reserve indexes across its whole UDP port.
    class Endpoint {
    public:
        // Only create can make this key. It permits expected's in_place
        // construction of a nonmovable Endpoint without a heap/Impl wrapper.
        class ConstructionKey {
            friend class Endpoint;
            ConstructionKey()=default;
        public:
            ConstructionKey(ConstructionKey&&)=default;
        };
    private:
        using Index=ReceiverIndex;
        struct Generation {
            Session session;
            std::uint32_t index;
            std::uint64_t ticket;
            Clock::time_point born;
            bool initiator;
            Generation(Session key,std::uint32_t local,std::uint64_t attempt,Clock::time_point now,bool first) noexcept
                : session(std::move(key)),index(local),ticket(attempt),born(now),initiator(first) {}
            Generation(Generation&&)=default;
            auto operator=(Generation&&) -> Generation& = default;
        };
        enum class AttemptPhase : std::uint8_t {
            initiation_requested, initiation_sent, response_requested
        };
        struct Attempt {
            HandshakeRequest request;
            AttemptPhase phase;
            std::optional<Handshake> handshake;
            std::optional<std::uint32_t> index;
            std::optional<EndpointAddress> source;
            Clock::time_point retry{};
            Attempt(HandshakeRequest value,AttemptPhase step) noexcept : request(value),phase(step) {}
        };
        struct QueuedPacket {
            crypto::Services const& services;
            std::vector<std::uint8_t> bytes;
            std::size_t length;
            QueuedPacket(crypto::Services const& keys, Bytes payload, std::size_t mtu, std::vector<std::uint8_t>&& storage)
                : services(keys), bytes(std::move(storage)), length(payload.size()) {
                auto size = Session::wire_size(length, mtu);
                bytes.clear();
                bytes.reserve(size);
                bytes.resize(transport_header_size);
                bytes.append_range(payload);
                // Zero only the remaining padding and tag space. No bytes
                // from the previous datagram may extend the payload.
                bytes.resize(size);
            }
            ~QueuedPacket() {
                if (!bytes.empty()) services.host->crypto->cleanse(bytes.data(), bytes.size());
            }
            QueuedPacket(QueuedPacket const&) = delete;
            auto operator=(QueuedPacket const&) -> QueuedPacket& = delete;
            QueuedPacket(QueuedPacket&&) = default;
        };
        struct Sending { std::uint64_t serial,ticket; OutboundKind kind; };
        struct CookieBinding { std::uint64_t ticket; std::uint32_t sender; EndpointAddress destination; };
        struct IndexLease {
            Endpoint& owner; std::uint32_t index; std::uint64_t ticket; bool committed=false;
            ~IndexLease();
        };
        // Attempts borrow identity_; they are closed before identity_ resets.
        std::optional<crypto::X25519Private> identity_;
        CookieAdmission admission_;
        SecretKey psk_;
        EndpointConfig config_;
        TimestampGuard timestamps_;
        std::array<Index,index_count> indexes_{};
        std::optional<Generation> current_,previous_,pending_;
        // A crossed initiation needs a reply without displacing the
        // locally sent request or invalidating its receiver index.
        std::optional<Attempt> attempt_,response_;
        std::optional<CookieGenerator> cookie_generator_;
        std::optional<CookieBinding> cookie_binding_;
        std::optional<Sending> sending_;
        std::deque<QueuedPacket> queue_;
        std::size_t queued_bytes_=0;
        std::uint64_t latest_=0,serial_=0;
        std::optional<Clock::time_point> observed_;
        enum class Activity {
            begin, queue, manual, path, key_dropped, key_confirmed, key_installed,
            handshake_rx, data_rx, keepalive_rx, data_tx, keepalive_tx,
            handshake_tx, cookie_tx, send_failed
        };
        struct Timers {
            Clock::time_point window{}, allowed{}, receipt{}, keepalive{}, persistent{}, send_at{};
            bool manual{}, confirmation{}, rekey{};
        } timers_;
        bool closed_ = false, indexes_changed_ = false;
        static auto after(Clock::time_point, Clock::duration) noexcept -> Clock::time_point;
        static auto due(Clock::time_point, Clock::time_point) noexcept -> bool;
        auto rekey_due(Clock::time_point) const noexcept -> bool;
        auto activity(Activity event, Clock::time_point, bool current = false) noexcept -> void;
        auto validate_attempt(std::uint64_t ticket, AttemptPhase, Clock::time_point, std::int64_t jitter = 0) const noexcept
            -> std::expected<Clock::time_point, EndpointFailure>;
        static auto valid_address(EndpointAddress const&) noexcept -> bool;
        static auto validate(crypto::X25519Private const&,EndpointConfig&,std::span<std::uint8_t const>) -> std::expected<Key,EndpointFailure>;
        auto observe(Clock::time_point) noexcept -> std::expected<void,EndpointFailure>;
        auto reserve_index(std::uint32_t,std::uint64_t,IndexMode) noexcept -> std::expected<std::uint32_t,EndpointFailure>;
        auto release_index(std::uint32_t,std::uint64_t) noexcept -> void;
        auto clear_attempt(bool release=true) noexcept -> void;
        auto clear_cookie_challenge() noexcept -> void;
        static auto admission_failure(admission::Failure) noexcept -> EndpointFailure;
        auto drop(std::optional<Generation>&) noexcept -> void;
        auto prune(Clock::time_point) noexcept -> void;
        auto allowed(InnerPacket const&,bool source) const noexcept -> bool;
        auto issue(HandshakeReason,AttemptPhase,Clock::time_point) -> std::expected<HandshakeRequest,EndpointFailure>;
        auto promote_pending() noexcept -> void;
        auto install_current(Session,std::uint32_t,std::uint64_t,Clock::time_point) noexcept -> void;
        auto output(std::vector<std::uint8_t>,OutboundKind,std::uint64_t,EndpointAddress) -> std::expected<EndpointDatagram,EndpointFailure>;
        auto emit_transport(std::vector<std::uint8_t>&,OutboundKind,Clock::time_point) -> std::expected<EndpointDatagram,EndpointFailure>;
        auto authenticate_output(std::span<std::uint8_t>,std::uint64_t,EndpointAddress,Clock::time_point) -> std::expected<void,EndpointFailure>;
        auto admit_handshake(std::span<std::uint8_t const>,EndpointAddress,Clock::time_point,bool) -> std::expected<admission::Decision,EndpointFailure>;
        auto receive_cookie(std::span<std::uint8_t const>,EndpointAddress,Clock::time_point) -> std::expected<EndpointReceived,EndpointFailure>;
        auto receive_initiation(AdmittedHandshake,std::optional<EndpointAddress>,Clock::time_point) -> std::expected<EndpointReceived,EndpointFailure>;
        auto receive_opened(OpenedInitiation,std::optional<EndpointAddress>,Clock::time_point) -> std::expected<EndpointReceived,EndpointFailure>;
        auto receive_response(std::span<std::uint8_t const>,std::optional<EndpointAddress>,Clock::time_point) -> std::expected<EndpointReceived,EndpointFailure>;
        auto receive_transport(TransportView,std::optional<EndpointAddress>,Clock::time_point,SourcePolicyView const&) -> std::expected<EndpointReceived,EndpointFailure>;
    public:
        Endpoint(ConstructionKey,crypto::X25519Private,Key local_public,SecretKey,EndpointConfig);
        ~Endpoint();
        Endpoint(Endpoint const&)=delete;
        auto operator=(Endpoint const&) -> Endpoint& = delete;
        Endpoint(Endpoint&&)=delete;
        auto operator=(Endpoint&&) -> Endpoint& = delete;
        [[nodiscard]] static auto create(crypto::X25519Private,EndpointConfig,std::span<std::uint8_t const> psk={})
            -> std::expected<Endpoint,EndpointFailure>;
        [[nodiscard]] static auto emplace_into(std::optional<Endpoint>&,crypto::X25519Private,EndpointConfig,std::span<std::uint8_t const> psk={})
            -> std::expected<void,EndpointFailure>;
        auto close() noexcept -> void;
        // Move the same peer to another carrier while retaining established keys.
        [[nodiscard]] auto change_path(std::optional<EndpointAddress>,bool relay) noexcept -> std::expected<void,EndpointFailure>;
        // Drops staged business IP and invalidates only an unfinished data
        // datagram. Used nonces, keys, handshakes and cookies are unchanged.
        auto discard_business() noexcept -> void;
        auto replace_allowed(std::vector<AllowedPrefix> prefixes) noexcept -> void {
            config_.allowed_ips=std::move(prefixes);
        }
        // The route selector has already parsed this packet without padding.
        [[nodiscard]] auto enqueue(InnerPacket const&, Clock::time_point, std::vector<std::uint8_t>&& storage = {})
            -> std::expected<void, EndpointFailure>;
        [[nodiscard]] auto request_handshake(Clock::time_point) -> std::expected<void,EndpointFailure>;
        [[nodiscard]] auto poll(Clock::time_point) -> std::expected<EndpointPoll,EndpointFailure>;
        [[nodiscard]] auto initiate(HandshakeRequest,std::uint32_t index_seed,crypto::X25519Private,Timestamp const&,
            std::chrono::milliseconds jitter,Clock::time_point,IndexMode=IndexMode::probe) -> std::expected<EndpointDatagram,EndpointFailure>;
        [[nodiscard]] auto respond(HandshakeRequest,std::uint32_t index_seed,crypto::X25519Private,Clock::time_point,IndexMode=IndexMode::probe)
            -> std::expected<EndpointDatagram,EndpointFailure>;
        // Secret and reply nonce come from independent host cryptographic
        // entropy. Requiring cookies never runs Noise/DH before MAC2 passes.
        [[nodiscard]] auto rotate_cookie_secret(SecretKey,Clock::time_point) -> std::expected<void,EndpointFailure>;
        [[nodiscard]] auto respond_cookie(CookieRequest,std::span<std::uint8_t const,24> nonce,Clock::time_point)
            -> std::expected<EndpointDatagram,EndpointFailure>;
        // The optional source view is borrowed only for this call. A stale
        // peer generation is rejected; data's global LPM owner is checked
        // after authentication/local source policy and before promotion/roam.
        [[nodiscard]] auto receive(std::span<std::uint8_t const>,EndpointAddress,bool source_allowed,Clock::time_point,bool require_cookie=false,SourcePolicyView={})
            -> std::expected<EndpointReceived,EndpointFailure>;
        [[nodiscard]] auto receive_data(TransportView, EndpointAddress, Clock::time_point, SourcePolicyView)
            -> std::expected<EndpointReceived, EndpointFailure>;
        [[nodiscard]] auto receive_relay(std::span<const std::uint8_t>,Clock::time_point,SourcePolicyView)
            -> std::expected<EndpointReceived,EndpointFailure>;
        // Shared-identity dispatch must revalidate both public-key and route
        // generations. The move-only token is consumed even on rejection.
        [[nodiscard]] auto receive_selected(SelectedInitiation,PeerKeyView,Clock::time_point,SourcePolicyView)
            -> std::expected<EndpointReceived,EndpointFailure>;
        // The host retains one produced datagram through EAGAIN/backpressure,
        // tests output_valid before sending it, then reports the actual result.
        // Failed sends consume their nonce and never replay an inner packet.
        [[nodiscard]] auto output_valid(std::uint64_t serial) const noexcept -> bool;
        [[nodiscard]] auto complete_send(std::uint64_t serial,bool success,Clock::time_point) -> std::expected<void,EndpointFailure>;
        [[nodiscard]] auto next_poll(Clock::time_point now) const noexcept -> Clock::time_point;
        [[nodiscard]] auto has_current(this Endpoint const& self) noexcept -> bool { return self.current_.has_value(); }
        [[nodiscard]] auto status() const noexcept -> EndpointStatus;
        [[nodiscard]] auto queued_packets() const noexcept -> std::size_t { return queue_.size(); }
        [[nodiscard]] auto queued_bytes() const noexcept -> std::size_t { return queued_bytes_; }
        [[nodiscard]] auto latest_attempt() const noexcept -> std::uint64_t { return latest_; }
        [[nodiscard]] auto receiver_indexes() const & noexcept -> ReceiverIndexes const& { return indexes_; }
        [[nodiscard]] auto indexes_changed(this Endpoint const& self) noexcept -> bool { return self.indexes_changed_; }
        auto indexes_published(this Endpoint& self) noexcept -> void { self.indexes_changed_ = false; }
        [[nodiscard]] auto last_initiation_timestamp() const -> Timestamp { return timestamps_.last(); }
        auto seed_initiation_timestamp(Timestamp const& ts) -> void { timestamps_.seed(ts); }
    };
}

namespace wireguard {
    [[nodiscard]] inline auto failure(EndpointError code, std::optional<Error> protocol = {})
        -> std::unexpected<EndpointFailure> {
        return std::unexpected(EndpointFailure{code, protocol});
    }
}
