export module net.udp_flow_relay;
import std;
import capy;
import corosio;
import net.udp_dial;
import net.udp_socket;
import net.principal_bytes;
import platform.socket_options;
export import net.udp_flow_sessions;
export namespace net::udp_flow {
    enum class UdpRelayError { invalid_target, session_limit, target_limit, system };
    struct UdpRelayFailure { UdpRelayError kind; std::error_code system; };
    struct UdpRelayReply { std::array<std::uint8_t,8> session; UdpPeer source; std::vector<std::uint8_t> payload; };
    struct UdpRelayFdObserver {
        void* owner = nullptr;
        void (*opened)(void*, int, std::uint64_t) noexcept = nullptr;
        void (*closing)(void*, int) noexcept = nullptr;
    };
    enum class UdpSendState { sent, queued };
    // One serialized listener executor owns all flows for this dispatcher.
    // Suspended packets remain charged to its ordinary pending budget.
    struct UdpRelayExecutor {
        corosio::io_context* context=nullptr;
        void* owner=nullptr;
        void (*delivered)(void*,UdpSessionHandle,UdpPacket&) noexcept=nullptr;
        std::size_t writers=0, packets=0, bytes=0;
    };
    // Single owner, Linux nonblocking sockets. Caller must authenticate packets,
    // resolve and authorize every destination, and close IDs returned by expire().
    class UdpRelay {
        using Clock=std::chrono::steady_clock;
        struct Job {
            UdpPeer target;
            Clock::time_point deadline;
            UdpPacket packet;
            net::PrincipalBytes::Reservation credit;
        };
        struct Protection {
            UdpSessionHandle session;
            // The common first send needs just one allocation. Queue further
            // datagrams only when another arrives during the acknowledgement.
            std::optional<Job> first;
            std::vector<Job> waiting;
            std::size_t next=0;
            bool detached=false;
            bool reserved=false;
            [[nodiscard]] static auto current(void*) noexcept -> bool;
        };
        struct Entry {
            net::UdpDialSockets socket;
            std::vector<UdpPeer> targets;
            std::array<int,2> observed_fds{-1,-1};
            std::unique_ptr<Protection> protection;
            explicit Entry(platform::SocketBinding const* binding) : socket(binding) {}
        };
        udp_detail::IntrusiveU64Table<Entry> sockets_;
        std::uint32_t cursor_=udp_detail::IntrusiveU64Table<Entry>::kNull;
        std::size_t max_sessions_,max_targets_;
        platform::SocketBinding const* binding_;
        UdpRelayExecutor* executor_=nullptr;
        UdpRelayFdObserver fd_observer_{};
        auto sync_fds(Entry& entry, std::uint64_t key) noexcept -> void;
        auto unobserve_fds(Entry& entry) noexcept -> void;
        auto settle(Protection&,Job&,bool sent) noexcept -> void;
        auto write_loop(std::uint32_t) -> capy::task<>;
        auto writer_done(std::uint32_t) noexcept -> void;
        auto start_writer(std::uint32_t) -> void;
        auto enqueue(std::uint32_t,UdpPeer,UdpAccepted&,net::PrincipalBytes::Reservation&,Clock::time_point)
            -> std::expected<UdpSendState,UdpRelayFailure>;
        auto send_impl(std::array<std::uint8_t,8>,UdpPeer,std::span<std::uint8_t const>,
            UdpAccepted*,net::PrincipalBytes::Reservation*,Clock::time_point)
            -> std::expected<UdpSendState,UdpRelayFailure>;
    public:
        // The full UDP receive buffer belongs to the synchronous caller. A
        // borrowed reply is valid until that buffer is reused or destroyed.
        using ReceiveBuffer=std::array<std::uint8_t,65536>;
        struct RelayView {
            std::array<std::uint8_t,8> session;
            UdpPeer source;
            std::span<std::uint8_t const> payload;
        };
    private:
        [[nodiscard]] auto poll_entry(std::uint32_t idx,ReceiveBuffer& buffer)
            -> std::expected<std::optional<RelayView>,UdpRelayFailure>;
        [[nodiscard]] auto poll_owned(std::optional<std::uint64_t> key)
            -> std::expected<std::optional<UdpRelayReply>,UdpRelayFailure>;
    public:
        UdpRelay(std::size_t sessions,std::size_t targets,platform::SocketBinding const* binding=nullptr) : max_sessions_(sessions),max_targets_(targets),binding_(binding) {}
        ~UdpRelay();
        UdpRelay(UdpRelay const&)=delete;
        auto operator=(UdpRelay const&) -> UdpRelay& = delete;
        auto observe_fds(UdpRelayFdObserver observer) noexcept -> void;
        auto attach(UdpRelayExecutor& executor) noexcept -> void {
            if (binding_ && !binding_->protect_path.empty()) executor_=&executor;
        }
        [[nodiscard]] auto send(std::array<std::uint8_t,8> session,UdpPeer target,std::span<std::uint8_t const> payload)
            -> std::expected<void,UdpRelayFailure>;
        [[nodiscard]] auto submit(UdpAccepted&,UdpPeer,net::PrincipalBytes::Reservation&,Clock::time_point)
            -> std::expected<UdpSendState,UdpRelayFailure>;
        // Visit at most 64 sockets, consuming at most one packet per socket;
        // drop unauthorized packets and return at most one authorized reply.
        // A socket receive error closes only that session socket and is reported.
        [[nodiscard]] auto poll_into(ReceiveBuffer& buffer,std::optional<std::uint64_t> key={})
            -> std::expected<std::optional<RelayView>,UdpRelayFailure>;
        [[nodiscard]] auto poll() -> std::expected<std::optional<UdpRelayReply>,UdpRelayFailure> {
            return poll_owned({});
        }
        [[nodiscard]] auto poll_session(std::uint64_t key) -> std::expected<std::optional<UdpRelayReply>,UdpRelayFailure> {
            return poll_owned(key);
        }
        auto close(std::array<std::uint8_t,8> session) noexcept -> void;
        auto clear() noexcept -> void;
        [[nodiscard]] auto size() const noexcept -> std::size_t { return sockets_.size(); }
    };
}
