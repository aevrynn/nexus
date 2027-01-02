export module net.associated_udp_ingress;
export import net.associated_udp_direct;
import rules;
import std;
import capy;
import corosio;
import net.principal_bytes;
import platform.socket_options;
import net.stream_relay;

export namespace net::associated_udp {
    struct UdpIngressStep {
        bool input=false, forwarded=false, input_backpressured=false, route_pending=false, tunnel_pending=false, delivered=false, backpressured=false, output_dropped=false;
        std::optional<UdpDirectError> input_error, output_error;
    };
    struct UdpRouteMetadata {
        std::chrono::steady_clock::time_point deadline{};
        bool quic_inspected=false;
        std::optional<std::string> quic_domain;
        bool quic_matched=false;
        std::chrono::steady_clock::time_point started{};
    };
    struct UdpRouteLookahead {
        UdpDatagram packet;
        UdpPeer source;
        std::chrono::steady_clock::time_point deadline;
    };
    enum class UdpReplyStatus { queued, busy, dropped };
    struct UdpTunnelAlias {
        UdpPeer endpoint;
        std::shared_ptr<void> lease;
    };
    struct UdpTunnelPacket {
        UdpDatagram packet;
        UdpPeer target;
        std::size_t outbound;
        std::chrono::steady_clock::time_point deadline;
        std::optional<UdpTunnelAlias> alias{};
    };
    struct UdpRouteDelivery {
        void* context=nullptr;
        void (*record)(void*,bool,UdpSelection const&) noexcept=nullptr;
        auto operator()(bool ordered,UdpSelection const& route) const noexcept -> void {
            if (record) record(context,ordered,route);
        }
    };
    struct UdpTrafficDelivery {
        void* owner=nullptr;
        void (*record)(void*,bool,std::size_t,std::size_t) noexcept=nullptr;
        explicit operator bool() const noexcept { return record != nullptr; }
        auto operator()(bool upstream,std::size_t size,std::size_t outbound=0) const noexcept -> void {
            if (record) record(owner,upstream,size,outbound);
        }
    };
    // Synchronous delivery never allocates a coroutine. Only a new protected
    // socket has a pending task; the caller retains the admitted packet.
    struct UdpRouteSend {
        using Result=std::expected<void,UdpDirectError>;
        Result result{};
        std::optional<capy::task<Result>> pending{};
        UdpRouteSend() = default;
        UdpRouteSend(Result value) : result(std::move(value)) {}
        UdpRouteSend(std::unexpected<UdpDirectError> error) : result(std::move(error)) {}
        UdpRouteSend(capy::task<Result> task) : pending(std::move(task)) {}
        auto await_ready() const noexcept -> bool { return !pending || pending->await_ready(); }
        auto await_suspend(std::coroutine_handle<> next,capy::await_context const* ctx) {
            return pending->await_suspend(next,ctx);
        }
        auto await_resume() -> Result { return pending ? pending->await_resume() : std::move(result); }
    };
    // Single-owner driver. The policy and association outlive it.
    // Domain resolution is opt-in. The caller must drive step, enforce timeouts,
    // complete or discard a pending domain, and close it with the TCP session.
    class UdpIngress {
        UdpAssociation& association_;
        rules::RouteProgram const& policy_;
        std::optional<std::string_view> auth_user_;
        UdpDirect direct_;
        UdpTrafficDelivery delivery_;
        UdpRouteDelivery route_delivery_;
        net::PrincipalBytes const* byte_budget_=nullptr;
        auto reserve_bytes(bool upstream,std::size_t size) const -> std::optional<net::PrincipalBytes::Reservation>;
        auto send_target(UdpDatagram const&,UdpPeer,std::chrono::steady_clock::time_point)
            -> std::expected<void,UdpDirectError>;
        int fd_=-1;
        bool closed_=false, waiting_=false;
        std::uint8_t backpressured_family_=0;
        struct BufferedDatagram {
            UdpDatagram packet;
            std::size_t payload_size;
            explicit BufferedDatagram(UdpDatagram decoded) noexcept
                : packet(decoded), payload_size(decoded.data.size()) { packet.data = {}; }
            auto view(std::span<std::uint8_t const> wire) const noexcept -> UdpDatagram {
                auto result = packet;
                result.data = wire.last(payload_size);
                return result;
            }
        };
        std::array<std::uint8_t,65536> input_bytes_;
        std::size_t input_size_=0;
        UdpPeer input_source_{};
        std::optional<BufferedDatagram> input_packet_, parked_packet_;
        UdpRouteMetadata input_metadata_;
        bool input_pending_=false;
        bool allow_domains_=false, allow_tunnels_=false;
        bool external_route_=false,route_pending_=false,inline_ip_route_=false;
        struct AliasRelay {
            UdpPeer alias, target;
            std::shared_ptr<void> lease;
            std::unique_ptr<UdpSocket> socket;
            std::chrono::steady_clock::time_point touched;
        };
        std::vector<AliasRelay> aliases_;
        UdpSocket* pending_alias_=nullptr;
        auto send_protected(corosio::io_context&,bool const& session_closed,UdpSelection,
            std::span<std::uint8_t const>,std::optional<AliasRelay> alias={})
            -> capy::task<UdpRouteSend::Result>;
        auto delivered(UdpSelection const&,std::size_t) -> void;
        std::size_t next_alias_ = 0;
        bool alias_turn_ = false;
        platform::SocketBinding const* binding_;
        void const* filter_context_ = nullptr;
        bool (*allow_target_)(void const*, UdpPeer const&) noexcept = nullptr;
        struct DeferredRoute {
            std::vector<std::uint8_t> wire;
            UdpPeer source;
            UdpRouteMetadata metadata;
            BufferedDatagram packet;
        };
        std::deque<DeferredRoute> deferred_;
        std::size_t deferred_bytes_=0;
        static constexpr std::size_t kDefaultDeferredLimit = 16, kDefaultDeferredByteLimit = 256 * 1024;
        std::size_t deferred_limit_ = kDefaultDeferredLimit, deferred_byte_limit_ = kDefaultDeferredByteLimit;
        std::vector<std::uint8_t> parked_bytes_;
        UdpPeer parked_source_{};
        UdpRouteMetadata parked_metadata_;
        bool parked_=false,replaying_=false,collecting_=false;
        auto poll_aliases(UdpIngressStep&) -> void;
        auto step_replies(UdpIngressStep&) -> void;
        auto queue_reply(UdpDatagram const&,std::size_t outbound=0) -> std::expected<UdpReplyStatus,UdpDirectError>;
        auto promote_parked() -> void;
        auto read_lookahead(UdpIngressStep&) -> std::expected<void,UdpDirectError>;
        std::optional<UdpSelection> tunnel_,protected_route_;
        std::optional<UdpTunnelAlias> tunnel_alias_;
        // Wire length is always nonzero, including a header-only datagram.
        // Retain capacity between deliveries, and release it on close.
        UdpDirectReply reply_{};
        auto pending_reply() const noexcept -> bool { return !reply_.wire.empty(); }
        auto release_reply() noexcept -> void {
            reply_.wire.clear();
            reply_ready_.set();
        }
        struct Watch { int fd; corosio::udp_socket socket; };
        std::vector<Watch> watches_;
        capy::async_event changed_,work_,reply_ready_;
    public:
        // auth_user is borrowed until this driver and its pending work are destroyed.
        UdpIngress(UdpAssociation& association, rules::RouteProgram const& policy, bool allow_domains=false, bool allow_tunnels=false,
                   std::optional<std::string_view> auth_user={},platform::SocketBinding const* binding=nullptr,bool external_route=false,
                   UdpTrafficDelivery delivery={},UdpRouteDelivery route_delivery={}) noexcept
            : association_(association),policy_(policy),auth_user_(auth_user),direct_(association,policy,auth_user,binding),
              delivery_(delivery),route_delivery_(route_delivery),allow_domains_(allow_domains),allow_tunnels_(allow_tunnels),
              external_route_(external_route),binding_(binding) {}
        ~UdpIngress();
        auto set_byte_budget(net::PrincipalBytes const& budget) noexcept -> void {byte_budget_=&budget;}
        auto set_inline_ip_route(bool enabled) noexcept -> void {inline_ip_route_=enabled;}
        // The borrowed context must survive until the association drains.
        auto set_destination_filter(void const* context,
            bool (*allow)(void const*, UdpPeer const&) noexcept) noexcept -> void {
            filter_context_ = context;
            allow_target_ = allow;
        }
        UdpIngress(UdpIngress const&)=delete;
        auto operator=(UdpIngress const&) -> UdpIngress& = delete;
        // local must be an explicit non-wildcard IPv4 or unscoped IPv6 address;
        // port 0 requests an ephemeral port. IPv4-mapped IPv6 is not accepted.
        [[nodiscard]] auto open(UdpPeer local) -> std::expected<UdpPeer,UdpDirectError>;
        // A permanent ingress socket read failure closes the driver and is returned
        // as an error; malformed or unauthorized datagrams are reported per step.
        [[nodiscard]] auto step() -> std::expected<UdpIngressStep,UdpDirectError>;
        // Wait for an ingress or selected direct-reply socket to become ready.
        // This is the only idle wait used by the SOCKS UDP driver.
        auto wait(corosio::io_context&,UdpIngressStep const&,std::chrono::steady_clock::time_point)
            -> capy::task<bool>;
        [[nodiscard]] auto closed() const noexcept -> bool { return closed_; }
        auto changed() noexcept -> capy::async_event& { return changed_; }
        // A busy producer checks its own lifetime again after waking. A slot
        // can be reclaimed while a different producer is still backpressured.
        auto wait_reply_space() noexcept {
            if (!closed_ && pending_reply()) reply_ready_.clear();
            else reply_ready_.set();
            return reply_ready_.wait();
        }
        auto interrupt_replies() noexcept -> void { reply_ready_.set(); changed_.set(); }
        auto wake() noexcept -> void { work_.set(); changed_.set(); }
        // External routing owns the one admitted datagram until selection or
        // discard. This preserves both packet and authenticated source views.
        [[nodiscard]] auto pending_route() const noexcept -> std::optional<UdpDatagram>;
        [[nodiscard]] auto pending_route_source() const noexcept -> std::optional<UdpPeer> {
            return route_pending_ ? std::optional<UdpPeer>{input_source_} : std::nullopt;
        }
        // A borrowed head remains fixed through DNS, sniff and proxy handoff.
        // Metadata moves with it; replay never grants a fresh deadline.
        [[nodiscard]] auto route_metadata() const noexcept -> UdpRouteMetadata const* {
            return route_pending_ ? &input_metadata_ : nullptr;
        }
        auto limit_route(std::chrono::milliseconds limit) noexcept -> std::chrono::steady_clock::time_point {
            input_metadata_.deadline=std::min(input_metadata_.deadline,input_metadata_.started+limit);
            return input_metadata_.deadline;
        }
        [[nodiscard]] auto remember_route_sniff(std::optional<std::string>,bool matched=false) -> bool;
        // Only step() appends while collecting; the routing coroutine may read
        // and annotate stable tail indices, but cannot consume them yet.
        [[nodiscard]] auto begin_route_lookahead() -> bool;
        auto end_route_lookahead() noexcept -> void {collecting_=false;wake();}
        auto set_route_lookahead_limits(std::size_t max_packets, std::size_t max_bytes = kDefaultDeferredByteLimit) noexcept -> void {
            deferred_limit_ = max_packets;
            deferred_byte_limit_ = max_bytes;
        }
        [[nodiscard]] auto route_lookahead_full() const noexcept -> bool {
            // Defer/replay can leave the overflow packet in current.
            return parked_ || (deferred_limit_ != 0 && deferred_.size() >= deferred_limit_) ||
                (deferred_byte_limit_ != 0 && input_size_ + deferred_bytes_ > deferred_byte_limit_);
        }
        [[nodiscard]] auto lookahead_route(std::size_t) const noexcept -> std::optional<UdpRouteLookahead>;
        [[nodiscard]] auto remember_lookahead_sniff(std::size_t,std::optional<std::string>,bool matched=false) -> bool;
        [[nodiscard]] auto pending_direct() const noexcept -> bool { return protected_route_.has_value(); }
        [[nodiscard]] auto send_pending_direct(corosio::io_context&,bool const& session_closed) -> capy::task<bool>;
        [[nodiscard]] auto send_selected(corosio::io_context&,bool const& session_closed,UdpPeer candidate,std::size_t outbound,std::optional<std::size_t> rule={},
            bool replaced_address=false,std::uint16_t dial_port=0)
            -> UdpRouteSend;
        [[nodiscard]] auto send_alias(corosio::io_context&,bool const& session_closed,UdpDatagram const& domain,UdpPeer target,
            std::shared_ptr<void> lease,std::optional<std::size_t> rule={},
            std::optional<std::size_t> predicate={},std::size_t outbound=0,std::uint16_t dial_port=0)
            -> UdpRouteSend;
        auto discard_route() noexcept -> void;
        [[nodiscard]] auto reply_route(std::span<std::uint8_t const>) -> std::expected<UdpReplyStatus,UdpDirectError>;
        [[nodiscard]] auto replay_deferred() noexcept -> bool;
        // Holding this packet also prevents admission of another domain request,
        // serializing its bootstrap lookup with the preceding target lookup.
        // The packet borrows the input buffer until complete_tunnel() or close().
        // This handoff does not authorize replies; each tunnel must maintain its
        // own bounded target authorization and commit only after successful send.
        [[nodiscard]] auto pending_tunnel() const noexcept -> std::optional<UdpTunnelPacket>;
        auto complete_tunnel(bool delivered=false) noexcept -> void;
        // Caller verifies source against the particular tunnel's successful sends.
        // A busy result consumes nothing; queued data is owned until delivered.
        [[nodiscard]] auto queue_tunnel_reply(UdpPeer source, std::span<std::uint8_t const> payload, std::size_t outbound=1)
            -> std::expected<UdpReplyStatus,UdpDirectError>;
        auto close() noexcept -> void;
    };
}
