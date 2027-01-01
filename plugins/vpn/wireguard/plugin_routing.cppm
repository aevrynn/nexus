export module plugin.wireguard.routing;
import std;
import plugin.wireguard.packet;

export namespace wireguard::routing {
    struct PeerHandle {
        std::uint16_t slot=0;
        std::uint64_t generation=0;
        auto operator==(PeerHandle const&) const -> bool = default;
    };
    struct Prefix {
        std::uint8_t family=0;
        std::array<std::uint8_t,16> address{};
        std::uint8_t bits=0;
        auto operator<=>(Prefix const&) const = default;
    };
    [[nodiscard]] inline auto valid_prefix(Prefix const& prefix) noexcept -> bool {
        auto width = prefix.family == 4 ? 32u : prefix.family == 6 ? 128u : 0u;
        if (!width || prefix.bits > width) return false;
        auto whole = prefix.bits / 8;
        auto part = prefix.bits % 8;
        if (part && (prefix.address[whole] & ((1u << (8 - part)) - 1))) return false;
        auto unused = std::span(prefix.address).subspan(whole + (part != 0));
        return std::ranges::all_of(unused, [](auto b) { return b == 0; });
    }
    [[nodiscard]] inline auto contains_valid_prefix(Prefix const& prefix, Bytes address) noexcept -> bool {
        auto whole = prefix.bits / 8;
        auto part = prefix.bits % 8;
        return !std::memcmp(prefix.address.data(), address.data(), whole) &&
            (!part || ((prefix.address[whole] ^ address[whole]) >> (8 - part)) == 0);
    }
    [[nodiscard]] inline auto prefix_contains(Prefix const& prefix, std::uint8_t family, Bytes address) noexcept -> bool {
        return prefix.family == family && valid_prefix(prefix) && address.size() == (family == 4 ? 4u : 16u) &&
            contains_valid_prefix(prefix, address);
    }
    [[nodiscard]] inline auto prepare_prefixes(std::span<Prefix> prefixes) noexcept -> bool {
        if (!std::ranges::all_of(prefixes, valid_prefix)) return false;
        if (!std::ranges::is_sorted(prefixes)) std::ranges::sort(prefixes);
        return std::ranges::adjacent_find(prefixes) == prefixes.end();
    }
    struct PeerGeneration {
        bool live{};
        std::uint64_t generation{};
    };
    struct Route4 {
        std::uint64_t generation;
        std::uint32_t network, mask;
        std::uint16_t slot;
        std::uint8_t bits;
    };
    struct Route6 {
        std::uint64_t hi, lo, generation;
        std::uint16_t slot;
        std::uint8_t bits;
    };
    struct Routes {
        Route4 const* v4;
        Route6 const* v6;
        PeerGeneration const* peers;
        std::size_t v4_count, v6_count, peer_count;
    };
    struct RouteMatch {
        std::uint64_t generation;
        std::uint16_t slot;
        std::uint8_t bits;
    };
    enum class RouteError { invalid_peer,stale_peer,invalid_prefix,full,not_owner };
    struct RouteStatus { std::size_t peers=0,prefixes=0; };
    namespace detail {
        using V4Entry=Route4;
        using V6Entry=Route6;
        inline auto peer_of(auto const& entry) noexcept -> PeerHandle {
            return {entry.slot,entry.generation};
        }
        [[nodiscard]] constexpr auto v4_mask(std::uint8_t bits) noexcept -> std::uint32_t {
            return bits==0 ? std::uint32_t{0} : (~std::uint32_t{0}<<(32u-bits));
        }
        inline auto valid(std::span<PeerGeneration const> peers,PeerHandle peer) noexcept -> bool {
            return peer.slot<peers.size() && peer.generation && peers[peer.slot].live && peers[peer.slot].generation==peer.generation;
        }
        // Generation zero is never live. Keep the winning length with the
        // handle so explicit exits never require a second prefix walk.
        inline auto lookup(Routes const& table,std::uint8_t family,std::span<std::uint8_t const> address) noexcept -> RouteMatch {
            auto current = [&](auto const& entry) {
                return valid({table.peers, table.peer_count}, peer_of(entry));
            };
            if (family == 4 && address.size() == 4) {
                auto host = load_integer<std::endian::big, std::uint32_t>(address.first<4>());
                for (auto const& entry : std::span(table.v4, table.v4_count)) {
                    if ((host & entry.mask) == entry.network && current(entry))
                        return {entry.generation, entry.slot, entry.bits};
                }
            } else if (family == 6 && address.size() == 16) {
                auto hi = load_integer<std::endian::big, std::uint64_t>(address.first<8>());
                auto lo = load_integer<std::endian::big, std::uint64_t>(address.last<8>());
                for (auto const& entry : std::span(table.v6, table.v6_count)) {
                    auto bits = entry.bits;
                    constexpr auto full = std::numeric_limits<std::uint64_t>::max();
                    auto upper = !bits ? 0 : bits >= 64 ? full : full << (64 - bits);
                    auto lower = bits <= 64 ? 0 : full << (128 - bits);
                    if ((hi & upper) == entry.hi && (lo & lower) == entry.lo && current(entry))
                        return {entry.generation, entry.slot, entry.bits};
                }
            }
            return {};
        }
    }
    template<class Policy>
    concept ExitPolicy = requires(Policy const& policy,PeerHandle peer,std::uint8_t family,
                                  std::span<std::uint8_t const> packet,std::chrono::steady_clock::time_point now) {
        { policy.allows_exit(peer,family) } noexcept -> std::same_as<bool>;
        { policy.allows_exit_reply(peer,packet,now) } noexcept -> std::same_as<bool>;
    };
    template<std::size_t PeerCapacity=32,std::size_t PrefixCapacity=1024> class RouteTable;
    // This view borrows one table for a synchronous admission operation. It
    // must not be retained by Endpoint/tasks or across an executor suspension.
    class SourcePolicyView {
        template<std::size_t,std::size_t> friend class RouteTable;
        Routes const* routes_=nullptr;
        std::optional<PeerHandle> peer_;
        using Bytes=std::span<std::uint8_t const>;
        using Time=std::chrono::steady_clock::time_point;
        void const* exit_policy_=nullptr;
        bool (*exit_reply_)(void const*,PeerHandle,std::uint8_t,Bytes,Time) noexcept=nullptr;
        SourcePolicyView(Routes const& routes,PeerHandle peer) noexcept : routes_(&routes),peer_(peer) {}
    public:
        SourcePolicyView()=default;
        [[nodiscard]] auto enabled() const noexcept -> bool { return peer_.has_value(); }
        [[nodiscard]] auto current() const noexcept -> bool { return !peer_ || detail::valid({routes_->peers,routes_->peer_count},*peer_); }
        [[nodiscard]] auto matches_peer(PeerHandle peer) const noexcept -> bool { return peer_ && *peer_==peer && current(); }
        [[nodiscard]] auto permits(std::uint8_t family,Bytes source) const noexcept -> bool {
            return permits(family,source,{},{});
        }
        [[nodiscard]] auto permits(std::uint8_t family,Bytes source,Bytes packet,Time now) const noexcept -> bool {
            if (!peer_) return true;
            if (!current()) return false;
            auto winner=detail::lookup(*routes_,family,source);
            if (winner.generation==peer_->generation && winner.slot==peer_->slot) return true;
            // Only an explicitly selected alternate default may return a
            // previously authorized flow. A more specific owner always wins.
            return !winner.bits && exit_reply_ && !packet.empty() &&
                source.size()==(family==4 ? 4u : family==6 ? 16u : 0u) && !source.empty() &&
                exit_reply_(exit_policy_,*peer_,family,packet,now);
        }
    };
    // One local identity/UDP port owns one table on its executor. Tombstones
    // remain after deletion; old handles cannot reactivate or clear a reused
    // peer slot. Exact-prefix reassignment does not retain an old-owner stack.
    template<std::size_t PeerCapacity,std::size_t PrefixCapacity> class RouteTable {
        static_assert(PeerCapacity<=4096 && PrefixCapacity<=65536);
        static constexpr bool kDynamicPeers=(PeerCapacity==0);
        static constexpr bool kDynamicPrefixes=(PrefixCapacity==0);
        using PeerStorage=std::conditional_t<kDynamicPeers,std::vector<PeerGeneration>,std::array<PeerGeneration,PeerCapacity ? PeerCapacity : 1>>;
        using V4Storage=std::conditional_t<kDynamicPrefixes,std::vector<detail::V4Entry>,std::array<detail::V4Entry,PrefixCapacity ? PrefixCapacity : 1>>;
        using V6Storage=std::conditional_t<kDynamicPrefixes,std::vector<detail::V6Entry>,std::array<detail::V6Entry,PrefixCapacity ? PrefixCapacity : 1>>;
        PeerStorage peers_{};
        V4Storage v4_{};
        V6Storage v6_{};
        // Views refer to this stable descriptor, never directly to vector
        // elements which may move during a peer or prefix update.
        Routes routes_{v4_.data(),v6_.data(),peers_.data(),0,0,peers_.size()};
        auto erase_slot(std::uint16_t slot) noexcept -> void {
            std::size_t w4=0;
            for (std::size_t r=0;r<routes_.v4_count;++r) if (v4_[r].slot!=slot) v4_[w4++]=v4_[r];
            routes_.v4_count=w4;
            if constexpr (kDynamicPrefixes) v4_.resize(routes_.v4_count);
            std::size_t w6=0;
            for (std::size_t r=0;r<routes_.v6_count;++r) if (v6_[r].slot!=slot) v6_[w6++]=v6_[r];
            routes_.v6_count=w6;
            if constexpr (kDynamicPrefixes) v6_.resize(routes_.v6_count);
        }
    public:
        RouteTable()=default;
        RouteTable(RouteTable const&)=delete;
        auto operator=(RouteTable const&) -> RouteTable& = delete;
        RouteTable(RouteTable&&)=delete;
        auto operator=(RouteTable&&) -> RouteTable& = delete;
        [[nodiscard]] auto valid(PeerHandle peer) const noexcept -> bool { return detail::valid(peers_,peer); }
        [[nodiscard]] auto activate(PeerHandle peer) noexcept -> std::expected<void,RouteError> {
            if (!peer.generation) return std::unexpected(RouteError::invalid_peer);
            if constexpr (kDynamicPeers) {
                if (peer.slot>=peers_.size()) {
                    peers_.resize(static_cast<std::size_t>(peer.slot) + 1);
                    routes_.peers = peers_.data();
                    routes_.peer_count = peers_.size();
                }
            } else {
                if (peer.slot>=PeerCapacity) return std::unexpected(RouteError::invalid_peer);
            }
            auto& slot=peers_[peer.slot];
            if (peer.generation<slot.generation || (peer.generation==slot.generation && !slot.live)) return std::unexpected(RouteError::stale_peer);
            if (peer.generation==slot.generation) return {};
            erase_slot(peer.slot); slot={true,peer.generation}; return {};
        }
        [[nodiscard]] auto erase(PeerHandle peer) noexcept -> std::expected<void,RouteError> {
            if (!valid(peer)) return std::unexpected(RouteError::stale_peer);
            erase_slot(peer.slot); peers_[peer.slot].live=false; return {};
        }
        // Transfers only routes currently owned by old_peer to new_peer without disturbing prefixes owned by other peers.
        [[nodiscard]] auto rebind_peer(PeerHandle old_peer,PeerHandle new_peer) noexcept -> std::expected<void,RouteError> {
            if (!valid(old_peer)) return std::unexpected(RouteError::stale_peer);
            if (old_peer==new_peer) return {};
            if (new_peer.slot==old_peer.slot) {
                if (new_peer.generation<=old_peer.generation) return std::unexpected(RouteError::stale_peer);
                peers_[new_peer.slot].generation=new_peer.generation;
            } else {
                auto activated=activate(new_peer);
                if (!activated) return activated;
                peers_[old_peer.slot].live=false;
            }
            for (std::size_t i=0;i<routes_.v4_count;++i) if (detail::peer_of(v4_[i])==old_peer) { v4_[i].slot=new_peer.slot; v4_[i].generation=new_peer.generation; }
            for (std::size_t i=0;i<routes_.v6_count;++i) if (detail::peer_of(v6_[i])==old_peer) { v6_[i].slot=new_peer.slot; v6_[i].generation=new_peer.generation; }
            return {};
        }
        // Grow both arrays before an exact prefix can transfer from a live
        // owner. Failure leaves routes and all source views valid.
        [[nodiscard]] auto prepare_assign(std::span<Prefix const> prefixes) noexcept -> bool requires kDynamicPrefixes {
            auto v4_count=static_cast<std::size_t>(std::ranges::count(prefixes,4,&Prefix::family));
            auto grow=[](auto& rows,std::size_t extra) {
                if (extra>rows.max_size()-rows.size()) return false;
                auto needed=rows.size()+extra;
                if (needed>rows.capacity()) rows.reserve(std::max(needed,rows.capacity()+rows.capacity()/2));
                return true;
            };
            if (!grow(v4_, v4_count)) return false;
            routes_.v4 = v4_.data();
            if (!grow(v6_, prefixes.size() - v4_count)) return false;
            routes_.v6 = v6_.data();
            return true;
        }
        [[nodiscard]] auto assign(PeerHandle peer,Prefix const& prefix) noexcept -> std::expected<void,RouteError> {
            if (!valid(peer)) return std::unexpected(RouteError::stale_peer);
            if (!valid_prefix(prefix)) return std::unexpected(RouteError::invalid_prefix);
            if (prefix.family==4) {
                auto const net=load_integer<std::endian::big, std::uint32_t>(std::span<std::uint8_t const,4>(prefix.address.data(),4));
                std::size_t pos=routes_.v4_count;
                for (std::size_t i=0;i<routes_.v4_count;++i) {
                    if (v4_[i].bits<prefix.bits) { pos=i; break; }
                    if (v4_[i].bits==prefix.bits && v4_[i].network==net) {
                        v4_[i].slot=peer.slot; v4_[i].generation=peer.generation; return {};
                    }
                }
                if constexpr (kDynamicPrefixes) {
                    v4_.insert(v4_.begin() + static_cast<std::ptrdiff_t>(pos),
                               detail::V4Entry{peer.generation, net, detail::v4_mask(prefix.bits), peer.slot, prefix.bits});
                    routes_.v4=v4_.data(); ++routes_.v4_count;
                    return {};
                } else {
                    if (routes_.v4_count+routes_.v6_count>=PrefixCapacity) return std::unexpected(RouteError::full);
                    for (std::size_t i=routes_.v4_count;i>pos;--i) v4_[i]=v4_[i-1];
                    v4_[pos]=detail::V4Entry{peer.generation,net,detail::v4_mask(prefix.bits),peer.slot,prefix.bits};
                    ++routes_.v4_count;
                    return {};
                }
            }
            auto const hi=load_integer<std::endian::big, std::uint64_t>(std::span<std::uint8_t const,8>(prefix.address.data(),8));
            auto const lo=load_integer<std::endian::big, std::uint64_t>(std::span<std::uint8_t const,8>(prefix.address.data()+8,8));
            std::size_t pos=routes_.v6_count;
            for (std::size_t i=0;i<routes_.v6_count;++i) {
                if (v6_[i].bits<prefix.bits) { pos=i; break; }
                if (v6_[i].bits==prefix.bits && v6_[i].hi==hi && v6_[i].lo==lo) {
                    v6_[i].slot=peer.slot; v6_[i].generation=peer.generation; return {};
                }
            }
            if constexpr (kDynamicPrefixes) {
                v6_.insert(v6_.begin() + static_cast<std::ptrdiff_t>(pos),
                           detail::V6Entry{hi, lo, peer.generation, peer.slot, prefix.bits});
                routes_.v6=v6_.data(); ++routes_.v6_count;
                return {};
            } else {
                if (routes_.v4_count+routes_.v6_count>=PrefixCapacity) return std::unexpected(RouteError::full);
                for (std::size_t i=routes_.v6_count;i>pos;--i) v6_[i]=v6_[i-1];
                v6_[pos]=detail::V6Entry{hi,lo,peer.generation,peer.slot,prefix.bits};
                ++routes_.v6_count;
                return {};
            }
        }
        [[nodiscard]] auto unassign(PeerHandle peer,Prefix const& prefix) noexcept -> std::expected<void,RouteError> {
            if (!valid(peer)) return std::unexpected(RouteError::stale_peer);
            if (!valid_prefix(prefix)) return std::unexpected(RouteError::invalid_prefix);
            if (prefix.family==4) {
                auto const net=load_integer<std::endian::big, std::uint32_t>(std::span<std::uint8_t const,4>(prefix.address.data(),4));
                for (std::size_t i=0;i<routes_.v4_count;++i) {
                    if (v4_[i].bits<prefix.bits) break;
                    if (v4_[i].bits==prefix.bits && v4_[i].network==net) {
                        if (detail::peer_of(v4_[i])!=peer) return std::unexpected(RouteError::not_owner);
                        for (std::size_t j=i+1;j<routes_.v4_count;++j) v4_[j-1]=v4_[j];
                        --routes_.v4_count;
                        if constexpr (kDynamicPrefixes) v4_.resize(routes_.v4_count);
                        return {};
                    }
                }
                return {};
            }
            auto const hi=load_integer<std::endian::big, std::uint64_t>(std::span<std::uint8_t const,8>(prefix.address.data(),8));
            auto const lo=load_integer<std::endian::big, std::uint64_t>(std::span<std::uint8_t const,8>(prefix.address.data()+8,8));
            for (std::size_t i=0;i<routes_.v6_count;++i) {
                if (v6_[i].bits<prefix.bits) break;
                if (v6_[i].bits==prefix.bits && v6_[i].hi==hi && v6_[i].lo==lo) {
                    if (detail::peer_of(v6_[i])!=peer) return std::unexpected(RouteError::not_owner);
                    for (std::size_t j=i+1;j<routes_.v6_count;++j) v6_[j-1]=v6_[j];
                    --routes_.v6_count;
                    if constexpr (kDynamicPrefixes) v6_.resize(routes_.v6_count);
                    return {};
                }
            }
            return {};
        }
        [[nodiscard]] auto lookup(std::uint8_t family,std::span<std::uint8_t const> address) const noexcept -> std::optional<PeerHandle> {
            auto match=detail::lookup(routes_,family,address);
            if (!match.generation) return {};
            return PeerHandle{match.slot,match.generation};
        }
        [[nodiscard]] auto has_specific_route(std::uint8_t family,std::span<std::uint8_t const> address) const noexcept -> bool {
            return detail::lookup(routes_,family,address).bits!=0;
        }
        [[nodiscard]] auto view(PeerHandle peer) const noexcept -> SourcePolicyView {
            return SourcePolicyView(routes_,peer);
        }
        template<class Policy>
        [[nodiscard]] auto view(PeerHandle peer,Policy& policy) const noexcept -> SourcePolicyView {
            auto result=view(peer);
            if constexpr (ExitPolicy<Policy>) {
                result.exit_policy_=std::addressof(policy);
                result.exit_reply_=[](void const* context,PeerHandle from,std::uint8_t family,
                                     std::span<std::uint8_t const> packet,std::chrono::steady_clock::time_point now) noexcept {
                    auto const& exit=*static_cast<Policy const*>(context);
                    return exit.allows_exit(from,family) && exit.allows_exit_reply(from,packet,now);
                };
            }
            return result;
        }
        [[nodiscard]] auto status() const noexcept -> RouteStatus {
            RouteStatus result{0,routes_.v4_count+routes_.v6_count}; for (auto const& peer:peers_) result.peers+=peer.live; return result;
        }
    };
}
