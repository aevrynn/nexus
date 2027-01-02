module;
#include "../../../include/nexus/protocol_listener.h"
export module net.udp_flow_sessions;
export import net.udp_flow_cache;
import net.datagram_frame;
import std;
import net.principal_bytes;

export namespace net::udp_flow {
    struct UdpPeer {
        std::uint8_t family = 0;
        std::array<std::uint8_t, 16> address{};
        std::uint16_t port = 0;
        std::size_t ingress = 0;
        auto operator<=>(UdpPeer const&) const = default;
    };
    enum class UdpSessionError {
        packet, invalid_peer, time_reversed, duplicate, too_old, full, missing, random, exhausted,
        invalid_state, session_id_conflict, other_listener_generation, admission, byte_quota
    };
    struct UdpRequestIdentity {
        nx_packet_route route{};
        std::string_view user;
        void const* principal = nullptr;
        net::PrincipalBytes const* byte_budget = nullptr;
        std::shared_ptr<void> (*acquire)(void const*) = nullptr;
        std::uint64_t account = 0;
    };
    struct UdpPacket {
        std::array<std::uint8_t, 8> session_id;
        net::ProxyAddress address;
        std::vector<std::uint8_t> payload;
        auto size() const noexcept -> std::size_t { return payload.size() + address.length + (address.family == net::ProxyAddressFamily::domain ? 4u : 3u); }
    };
    // Each pending operation owns its packet. Reuse a payload buffer
    // when the previous operation finished before the next receive.
    class UdpRequestStorage {
        std::vector<std::uint8_t> payload_;
    public:
        [[nodiscard]] auto take(this UdpRequestStorage& self, nx_packet_request const& request, net::ProxyAddress const& address) -> UdpPacket;
        auto reclaim(this UdpRequestStorage& self, UdpPacket& packet) noexcept -> void;
    };
    struct UdpReceiveScope {
        std::uint64_t listener_generation = 0;
        bool allow_new = true;
        std::optional<UdpRequestIdentity> identity{};
        UdpRequestStorage* storage = nullptr;
    };
    class UdpServerSessions;
    struct UdpSessionHandle {
        std::array<std::uint8_t, 8> id{};
        std::uint64_t generation = 0;
        UdpServerSessions const* owner = nullptr;
    };
    // The captured source may differ from the current reply peer once
    // the owner's asynchronous DNS or routing work has completed.
    struct UdpAccepted {
        UdpPacket packet;
        bool new_session;
        std::uint64_t generation;
        UdpServerSessions const* owner;
        UdpPeer source;
        std::optional<std::string_view> auth_user{};
    };
    struct UdpResponse {
        UdpPeer peer;
        std::vector<std::uint8_t> wire;
        UdpSessionHandle session;
        std::size_t payload_size = 0;
        std::size_t outbound = 0;
    };

    // One serialized owner per credential. Multiple listener generations
    // share this object until the last generation and pending sends drain.
    class UdpServerSessions {
        using Clock = std::chrono::steady_clock;
        struct Entry {
            std::shared_ptr<void> principal_lease;
            net::PrincipalBytes const* byte_budget = nullptr;
        };
        using State = std::unique_ptr<void, void (*)(void*)>;
        nx_packet_listener_v2 const& api_;
        State state_;
        std::string method_;
        std::vector<Entry> entries_;
        bool history_ = false;

        UdpServerSessions(nx_packet_listener_v2 const& api, State state, std::string_view method)
            : api_(api), state_(std::move(state)), method_(method) {}

        [[nodiscard]] auto current_index(this UdpServerSessions const& self, UdpSessionHandle const& session,
            std::optional<std::uint64_t> listener) noexcept -> std::optional<std::uint32_t>;
    public:
        [[nodiscard]] static auto create(nx_packet_listener_v2 const* api, void const* configuration,
            std::size_t capacity, std::string_view method) -> std::shared_ptr<UdpServerSessions>;
        [[nodiscard]] auto method(this UdpServerSessions const& self) noexcept -> std::string_view {
            return self.method_;
        }
        [[nodiscard]] auto has_history(this UdpServerSessions const& self) noexcept -> bool { return self.history_; }
        [[nodiscard]] auto active(this UdpServerSessions const& self, std::uint64_t generation) noexcept -> bool {
            return self.api_.active(self.state_.get(), generation);
        }
        [[nodiscard]] auto receive(this UdpServerSessions& self, std::span<std::uint8_t const> wire,
            UdpPeer peer, Clock::time_point now, std::uint64_t wall, UdpReceiveScope scope)
            -> std::expected<UdpAccepted, UdpSessionError>;
        [[nodiscard]] auto response_from(this UdpServerSessions& self, UdpResponse& output,
            std::array<std::uint8_t, 8> flow, UdpPeer source, std::span<std::uint8_t const> payload,
            Clock::time_point now, std::uint64_t wall, std::uint64_t listener)
            -> std::expected<bool, UdpSessionError>;
        [[nodiscard]] auto expire(this UdpServerSessions& self, Clock::time_point now,
            std::uint64_t wall, std::optional<std::uint64_t> listener = {})
            -> std::expected<std::vector<std::array<std::uint8_t, 8>>, UdpSessionError>;
        [[nodiscard]] auto peer(this UdpServerSessions const& self, std::array<std::uint8_t, 8> id)
            -> std::optional<UdpPeer>;
        auto retire_listener(this UdpServerSessions& self, std::uint64_t listener, Clock::time_point now)
            noexcept -> void;
        [[nodiscard]] auto current(this UdpServerSessions const& self, UdpAccepted const& packet,
            std::optional<std::uint64_t> listener = {}) noexcept -> bool {
            return self.current_index({packet.packet.session_id, packet.generation, packet.owner}, listener).has_value();
        }
        [[nodiscard]] auto current(this UdpServerSessions const& self, UdpSessionHandle const& session,
            std::optional<std::uint64_t> listener = {}) noexcept -> bool {
            return self.current_index(session, listener).has_value();
        }
        [[nodiscard]] auto retire(this UdpServerSessions& self, UdpSessionHandle const& session,
            Clock::time_point now, std::optional<std::uint64_t> listener = {}) noexcept -> bool;
        [[nodiscard]] auto reserve_bytes(this UdpServerSessions const& self, UdpSessionHandle const& session,
            std::uint64_t listener, bool upstream, std::size_t size, Clock::time_point now)
            -> std::optional<net::PrincipalBytes::Reservation>;
        [[nodiscard]] auto size(this UdpServerSessions const& self) noexcept -> std::size_t {
            return self.api_.count(self.state_.get());
        }
    };
}
