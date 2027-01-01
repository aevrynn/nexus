// Disco wire messages, endpoint candidates and per-peer discovery state.
export module plugin.tailscale.disco_wire;
import std;
import plugin.tailscale.services;
import plugin.tailscale.control_messages;
import plugin.tailscale.framing;
import plugin.tailscale.peer_relay;
import plugin.tailscale.stun_queries;
import plugin.tailscale.wireguard_routes;
import plugin.sdk.box;

export namespace tailscale::discovery {
    using Clock = std::chrono::steady_clock;
    using Wall = std::chrono::system_clock;
    using Key = control_messages::DiscoKey;
    using Address = SocketAddress;
    using Transaction = stun::Transaction;
    using Bytes = std::span<const std::uint8_t>;
    inline constexpr std::array<std::uint8_t,6> magic{0x54,0x53,0xf0,0x9f,0x92,0xac};
    inline constexpr std::size_t header = magic.size() + Key{}.size() + box::nonce_size;
    inline constexpr std::uint8_t msg_ping = 0x01;
    inline constexpr std::uint8_t msg_pong = 0x02;
    inline constexpr std::uint8_t msg_call_me_maybe = 0x03;
    inline constexpr std::uint8_t msg_version = 0x00;
    inline constexpr std::size_t call_me_maybe_entry_size = 18;
    inline constexpr std::size_t max_call_me_maybe_endpoints = 32;
    inline constexpr std::size_t max_candidates = control_messages::max_endpoints;
    inline constexpr std::size_t max_plaintext_size = 1024;
    inline constexpr auto interval = std::chrono::seconds(1);
    inline constexpr auto lifetime = std::chrono::seconds(3);
    inline constexpr auto call_me_maybe_interval = std::chrono::seconds(5);

    struct AllowAll {
        constexpr auto operator()(Address const&) const noexcept -> bool { return true; }
    };

    struct NoRelay {
        constexpr auto operator()(Key const&, Bytes) const noexcept -> bool { return false; }
    };

    [[nodiscard]] inline auto valid_endpoint(Address const& ep) noexcept -> bool {
        std::size_t const width = ep.family == 4 ? 4u : ep.family == 6 ? 16u : 0u;
        return width != 0 && ep.port != 0 &&
               std::ranges::any_of(std::span(ep.address).first(width), [](auto b) { return b != 0; });
    }

    [[nodiscard]] inline auto normalize_endpoint(Address const& ep) noexcept -> Address {
        Address out{ep.family, {}, ep.port};
        if (ep.family == 4) std::copy_n(ep.address.begin(), 4, out.address.begin());
        else if (ep.family == 6) out.address = ep.address;
        return out;
    }

    [[nodiscard]] inline auto is_disco_frame(Bytes packet) noexcept -> bool {
        return packet.size() >= header + box::tag_size + 2 &&
               std::ranges::equal(packet.first(magic.size()), magic);
    }

    using AdvertisedEndpoints = std::array<std::uint8_t,2+max_call_me_maybe_endpoints*call_me_maybe_entry_size>;

    [[nodiscard]] inline auto encode_call_me_maybe(AdvertisedEndpoints& out,std::span<Address const> local,
                                                   std::optional<Address> mapped) -> Bytes {
        inplace_vector<Address,max_call_me_maybe_endpoints> unique;
        auto include=[&](Address const& ep) {
            if (unique.size()==max_call_me_maybe_endpoints || !valid_endpoint(ep)) return;
            auto normalized=normalize_endpoint(ep);
            if (!std::ranges::contains(unique,normalized)) unique.push_back(normalized);
        };
        for (auto const& ep:local) include(ep);
        if (mapped) include(*mapped);
        out[0]=msg_call_me_maybe;
        out[1]=msg_version;
        auto* pos=out.data()+2;
        for (auto const& ep:unique) {
            if (!wire::disco_write_address(pos,call_me_maybe_entry_size,ep.family,ep.address.data(),ep.port)) return {};
            pos+=call_me_maybe_entry_size;
        }
        return {out.data(),pos};
    }

    [[nodiscard]] inline auto decode_call_me_maybe(Bytes payload)
        -> std::optional<inplace_vector<Address, max_call_me_maybe_endpoints>> {

        if (payload.size()<2 || ::tailscale::wire::disco_read(payload.data(),payload.size(),nullptr)!=msg_call_me_maybe)
            return std::nullopt;
        auto const body = payload.subspan(2);
        auto const count = body.size() / call_me_maybe_entry_size;
        if (count > max_call_me_maybe_endpoints) return std::nullopt;
        inplace_vector<Address, max_call_me_maybe_endpoints> out;
        for (std::size_t i = 0; i < count; ++i) {
            Address ep;
            auto entry=body.data()+i*call_me_maybe_entry_size;
            if (::tailscale::wire::disco_address(entry,call_me_maybe_entry_size,&ep.family,ep.address.data(),&ep.port) &&
                std::ranges::find(out,ep)==out.end()) out.push_back(ep);
        }
        return out;
    }

    struct PendingPing {
        Address target{};
        Transaction transaction{};
        Clock::time_point sent{};
        bool active = false;
    };

    struct RelayPath {
        peer_relay::Offer offer;
        box::SharedKey server_key;
        peer_relay::Bind bind;
        Clock::time_point expires, next;
        inplace_vector<Address,peer_relay::max_addresses> candidates;
        std::optional<Address> source;
        Transaction probe{};
        bool pending=false;
        bool ready=false;
        bool notify=false;
        std::optional<Key> allocator;
    };
    struct RelayAllocation {
        Key server;
        std::uint32_t generation;
        Clock::time_point expires;
    };

    struct Peer {
        Key node, key;
        box::SharedKey secret;
        inplace_vector<Address, max_candidates> candidates;
        inplace_vector<Address, max_candidates> control_candidates;
        std::optional<Address> verified;
        std::array<PendingPing, max_candidates> pending_pings{};
        std::size_t pending_cursor = 0;
        Clock::time_point next{}, expires{}, next_call_me_maybe{};
        std::optional<Clock::time_point> last_ping, last_cmm_rx;
        std::size_t cursor = 0;
        std::unique_ptr<RelayPath> relay;
        std::optional<RelayAllocation> allocation;
        Clock::time_point next_allocation{};
    };

}
