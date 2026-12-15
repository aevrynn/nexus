export module net.udp_authorization;
export import net.udp_socket;
import containers.flat_hash_set;
import std;

export namespace net {
    enum class UdpAuthorizationError { closed, busy, invalid_address, stale, exhausted };
    enum class UdpReplyAuthorization { accepted, pending, rejected };
    // One stream and executor own this dynamically unbounded authorization table.
    // A target is committed only after its complete send succeeds.
    class UdpAuthorization {
        static auto next_hash_seed() noexcept -> std::uint64_t {
            static std::atomic<std::uint64_t> counter{
                static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()) ^
                reinterpret_cast<std::uintptr_t>(&counter)};
            std::uint64_t x = counter.fetch_add(0x9e3779b97f4a7c15ULL, std::memory_order_relaxed);
            x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
            x ^= x >> 27; x *= 0x94d049bb133111ebULL;
            return x ^ (x >> 31);
        }
        struct EndpointHash {
            std::uint64_t seed = next_hash_seed();
            [[nodiscard]] auto operator()(UdpEndpoint const& peer) const noexcept -> std::size_t {
                std::uint64_t h = seed ^ ((std::uint64_t{peer.family} << 16) | peer.port);
                std::uint64_t lo = 0, hi = 0;
                std::memcpy(&lo, peer.address.data(), 8);
                std::memcpy(&hi, peer.address.data() + 8, 8);
                auto mix = [](std::uint64_t x) noexcept {
                    x ^= x >> 30; x *= 0xbf58476d1ce4e5b9ULL;
                    x ^= x >> 27; x *= 0x94d049bb133111ebULL;
                    return x ^ (x >> 31);
                };
                return static_cast<std::size_t>(mix(h ^ mix(lo ^ seed) ^ (mix(hi ^ (seed * 0x9e3779b97f4a7c15ULL)) * 0x9e3779b97f4a7c15ULL)));
            }
        };
        containers::FlatHashSet<UdpEndpoint, EndpointHash> entries_{};
        UdpEndpoint pending_peer_{};
        std::uint64_t serial_=0, pending_token_=0;
        bool closed_=false;
    public:
        UdpAuthorization() = default;
        ~UdpAuthorization() noexcept = default;
        UdpAuthorization(UdpAuthorization const&) = default;
        auto operator=(UdpAuthorization const&) -> UdpAuthorization& = default;
        UdpAuthorization(UdpAuthorization&&) noexcept = default;
        auto operator=(UdpAuthorization&&) noexcept -> UdpAuthorization& = default;
        [[nodiscard]] auto begin(UdpEndpoint peer) noexcept -> std::expected<std::uint64_t,UdpAuthorizationError> {
            if (closed_) return std::unexpected(UdpAuthorizationError::closed);
            if (pending_token_) return std::unexpected(UdpAuthorizationError::busy);
            if ((peer.family!=4 && peer.family!=6) || !peer.port ||
                std::ranges::all_of(peer.address,[](auto b){return b==0;}) ||
                (peer.family==4 && std::ranges::any_of(std::span(peer.address).subspan(4),[](auto b){return b!=0;})))
                return std::unexpected(UdpAuthorizationError::invalid_address);
            if (serial_==std::numeric_limits<std::uint64_t>::max()) return std::unexpected(UdpAuthorizationError::exhausted);
            pending_peer_=peer; pending_token_=++serial_;
            return pending_token_;
        }
        [[nodiscard]] auto finish(std::uint64_t token,bool success) noexcept -> std::expected<void,UdpAuthorizationError> {
            if (closed_) return std::unexpected(UdpAuthorizationError::closed);
            if (!token || token!=pending_token_) return std::unexpected(UdpAuthorizationError::stale);
            if (success) {
                try { (void)entries_.insert(pending_peer_); }
                catch (...) { pending_token_=0; pending_peer_={}; return std::unexpected(UdpAuthorizationError::exhausted); }
            }
            pending_token_=0; pending_peer_={};
            return {};
        }
        [[nodiscard]] auto classify(UdpEndpoint peer) const noexcept -> UdpReplyAuthorization {
            if (closed_) return UdpReplyAuthorization::rejected;
            if (entries_.contains(peer)) return UdpReplyAuthorization::accepted;
            if (pending_token_ && pending_peer_==peer) return UdpReplyAuthorization::pending;
            return UdpReplyAuthorization::rejected;
        }
        [[nodiscard]] auto accepts(UdpEndpoint peer) const noexcept -> bool { return classify(peer)==UdpReplyAuthorization::accepted; }
        auto close() noexcept -> void { closed_=true; entries_.clear(); pending_token_=0; }
    };
}
