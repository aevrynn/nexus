export module shadowsocks.udp_relay;
import std;
import net.udp_dial;
import net.udp_socket;
import platform.socket_options;
export import shadowsocks.udp_sessions;
export namespace shadowsocks {
    enum class UdpRelayError { invalid_target, session_limit, target_limit, system };
    struct UdpRelayFailure { UdpRelayError kind; std::error_code system; };
    struct UdpRelayReply { std::array<std::uint8_t,8> session; UdpPeer source; std::vector<std::uint8_t> payload; };
    struct UdpRelayFdObserver {
        void* owner = nullptr;
        void (*opened)(void*, int, std::uint64_t) noexcept = nullptr;
        void (*closing)(void*, int) noexcept = nullptr;
    };
    // Single owner, Linux nonblocking sockets. Caller must authenticate packets,
    // resolve and authorize every destination, and close IDs returned by expire().
    class UdpRelay {
        struct Entry {
            net::UdpDialSockets socket;
            std::vector<UdpPeer> targets;
            std::array<int,2> observed_fds{-1,-1};
            explicit Entry(platform::SocketBinding const* binding) : socket(binding) {}
        };
        udp_detail::IntrusiveU64Table<Entry> sockets_;
        std::uint32_t cursor_=udp_detail::IntrusiveU64Table<Entry>::kNull;
        std::size_t max_sessions_,max_targets_;
        platform::SocketBinding const* binding_;
        UdpRelayFdObserver fd_observer_{};
        auto sync_fds(Entry& entry, std::uint64_t key) noexcept -> void;
        auto unobserve_fds(Entry& entry) noexcept -> void;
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
        [[nodiscard]] auto send(std::array<std::uint8_t,8> session,UdpPeer target,std::span<std::uint8_t const> payload)
            -> std::expected<void,UdpRelayFailure>;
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
