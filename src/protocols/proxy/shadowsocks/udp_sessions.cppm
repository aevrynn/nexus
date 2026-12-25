export module shadowsocks.udp_sessions;
export import shadowsocks.udp_common;
import std;
import crypto.aead_context;
import shadowsocks.key;
import shadowsocks.udp_cipher;
import shadowsocks.udp_packet;
import shadowsocks.udp_replay;
import net.principal_bytes;

export namespace shadowsocks {
    struct UdpPeer {
        // Family is 4 or 6; IPv4 uses the first four address bytes and zeros the rest.
        std::uint8_t family=0;
        std::array<std::uint8_t,16> address{};
        std::uint16_t port=0;
        // Opaque owner-local listener index, used only for client replies.
        std::size_t ingress=0;
        auto operator<=>(UdpPeer const&) const = default;
    };
    enum class UdpSessionError { packet, invalid_peer, time_reversed, duplicate, too_old, full, missing, random, exhausted, key_mismatch,
                                 invalid_state, session_id_conflict, other_listener_generation, admission, byte_quota };
    struct UdpRequestIdentity {
        std::array<std::uint8_t,16> header;
        std::string_view user;
        void const* principal=nullptr;
        net::PrincipalBytes const* byte_budget=nullptr;
        std::shared_ptr<void> (*acquire)(void const*)=nullptr;
    };
    // One spare pair per dispatcher. Taking moves ownership into the new
    // packet. A pending DNS lookup or tunnel send never shares this storage.
    class UdpRequestStorage {
        std::vector<std::uint8_t> address_,payload_;
    public:
        [[nodiscard]] auto take(UdpPacketView const& view) -> UdpPacket;
        auto reclaim(UdpPacket& packet) noexcept -> void;
    };
    struct UdpReceiveScope {
        std::uint64_t listener_generation=0;
        bool allow_new=true;
        std::optional<UdpRequestIdentity> identity{};
        UdpRequestStorage* storage=nullptr;
    };
    class UdpServerSessions;
    struct UdpSessionHandle {
        std::array<std::uint8_t,8> id{};
        std::uint64_t generation=0;
        UdpServerSessions const* owner=nullptr;
    };
    // Capture the authenticated datagram's sender. The session's reply peer
    // can change while this packet is waiting for DNS or another operation.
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
        std::size_t payload_size=0;
        std::size_t outbound=0;
    };
    // One serialized owner for one PSK across all listeners and workers. The
    // caller must preserve it while that key is active. The first authenticated
    // packet binds the PSK; mismatched keys fail closed. Removing this object or
    // restarting loses replay protection.
    class UdpServerSessions {
        using Clock=std::chrono::steady_clock;
        struct Entry {
            UdpReplayWindow replay; UdpPeer peer; Clock::time_point last; std::uint64_t generation=0;
            std::uint64_t listener_generation=0;
            std::shared_ptr<void> principal_lease;
            net::PrincipalBytes const* byte_budget=nullptr;
            std::optional<std::array<std::uint8_t,8>> server_id;
            crypto::AeadContext rx_aead{};
            crypto::AeadContext tx_aead{};
            std::uint64_t next_packet=0; bool exhausted=false,retired=false;
        };
        udp_detail::IntrusiveU64Table<Entry> entries_;
        // Active server session IDs for currently non-expired entries; pruned on
        // expiry (>= 62s idle, outside the +/-30s SS-2022 timestamp window).
        udp_detail::FlatU64Set issued_server_ids_;
        std::size_t capacity_;
        CipherMethod method_;
        UdpPskState psk_state_{};
        std::optional<Clock::time_point> last_;
        Clock::time_point anchor_mono_{};
        std::uint64_t anchor_wall_=0;
        std::uint64_t last_wall_=0;
        std::optional<std::pair<Clock::time_point,std::uint64_t>> recovery_anchor_;
        std::optional<std::uint64_t> next_server_id_;
        bool server_ids_exhausted_=false;
        std::uint64_t next_generation_=1;
        bool generations_exhausted_=false;
        [[nodiscard]] auto current_index(UdpSessionHandle const& session,
            std::optional<std::uint64_t> listener_generation) const noexcept -> std::optional<std::uint32_t>;
        auto touch_order(std::uint32_t idx) noexcept -> void;
        auto allocate_server_id(std::array<std::uint8_t,8> client) -> std::expected<std::array<std::uint8_t,8>,UdpSessionError>;
        auto advance(Clock::time_point now, std::uint64_t wall) -> bool;
        [[nodiscard]] auto encode_response(std::uint32_t idx,std::span<std::uint8_t const> address,
            std::span<std::uint8_t const> payload,std::span<std::uint8_t const> padding,
            Clock::time_point now,std::uint64_t wall,std::vector<std::uint8_t> storage)
            -> std::expected<UdpResponse,UdpSessionError>;
    public:
        explicit UdpServerSessions(std::size_t capacity, CipherMethod method=CipherMethod::aes)
            : capacity_(capacity),method_(method) {}
        [[nodiscard]] auto method() const noexcept -> CipherMethod {return method_;}
        ~UdpServerSessions();
        [[nodiscard]] auto has_history() const noexcept -> bool {return psk_state_.valid();}
        [[nodiscard]] auto active(std::uint64_t generation) const noexcept -> bool {
            for (auto cur=entries_.head();cur!=udp_detail::IntrusiveU64Table<Entry>::kNull;cur=entries_.next_of(cur)) {
                auto const& e=entries_.at(cur);
                if (!e.retired && e.listener_generation==generation) return true;
            }
            return false;
        }
        UdpServerSessions(UdpServerSessions const&) = delete;
        auto operator=(UdpServerSessions const&) -> UdpServerSessions& = delete;
        [[nodiscard]] auto receive(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> wire,
            UdpPeer peer, Clock::time_point now, std::uint64_t wall,UdpReceiveScope scope={})
            -> std::expected<UdpAccepted,UdpSessionError>;
        [[nodiscard]] auto response(std::span<std::uint8_t const> psk, std::array<std::uint8_t,8> client,
            std::span<std::uint8_t const> address, std::span<std::uint8_t const> payload,
            std::span<std::uint8_t const> padding, Clock::time_point now, std::uint64_t wall)
            -> std::expected<UdpResponse,UdpSessionError>;
        // An oversized encapsulated datagram is a packet-level drop. Output
        // owns the wire bytes and can be reused after the send completes.
        [[nodiscard]] auto response_from(UdpResponse& output,std::span<std::uint8_t const> psk,
            std::array<std::uint8_t,8> client,UdpPeer source,std::span<std::uint8_t const> payload,
            Clock::time_point now,std::uint64_t wall,std::uint64_t listener_generation) -> std::expected<bool,UdpSessionError>;
        [[nodiscard]] auto expire(Clock::time_point now, std::uint64_t wall,
            std::optional<std::uint64_t> listener_generation={})
            -> std::expected<std::vector<std::array<std::uint8_t,8>>,UdpSessionError>;
        [[nodiscard]] auto peer(std::array<std::uint8_t,8> id) const -> std::optional<UdpPeer>;
        auto retire_listener(std::uint64_t listener_generation,Clock::time_point now) noexcept -> void;
        [[nodiscard]] auto current(UdpAccepted const& packet,std::optional<std::uint64_t> listener_generation={}) const noexcept -> bool;
        [[nodiscard]] auto retire(UdpSessionHandle const& session,Clock::time_point now,
            std::optional<std::uint64_t> listener_generation={}) noexcept -> bool;
        [[nodiscard]] auto current(UdpSessionHandle const& session,std::optional<std::uint64_t> listener_generation={}) const noexcept -> bool;
        [[nodiscard]] auto reserve_bytes(UdpSessionHandle const&,std::uint64_t listener_generation,
            bool upstream,std::size_t size,Clock::time_point now) const -> std::optional<net::PrincipalBytes::Reservation>;
        [[nodiscard]] auto size() const noexcept -> std::size_t { return entries_.size(); }
    };
}
