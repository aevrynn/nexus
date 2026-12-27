export module net.udp_domain_cache;
import std;
import corosio;
import net.udp_socket;

export namespace net {
    [[nodiscard]] inline auto to_udp_endpoints(std::span<corosio::endpoint const> endpoints) -> std::vector<UdpEndpoint> {
        std::vector<UdpEndpoint> out;
        out.reserve(endpoints.size());
        for (auto const& endpoint : endpoints) {
            if (endpoint.address().is_v6() && endpoint.address().to_v6().scope_id()) continue;
            UdpEndpoint peer{endpoint.address().is_v4() ? std::uint8_t{4} : std::uint8_t{6}, {}, endpoint.port()};
            if (peer.family == 4) {
                auto bytes = endpoint.address().to_v4().to_bytes();
                std::ranges::copy(bytes, peer.address.begin());
            } else {
                auto bytes = endpoint.address().to_v6().to_bytes();
                std::ranges::copy(bytes, peer.address.begin());
            }
            out.push_back(peer);
        }
        return out;
    }

    [[nodiscard]] inline auto to_corosio_endpoints(std::span<UdpEndpoint const> endpoints) -> std::vector<corosio::endpoint> {
        std::vector<corosio::endpoint> out;
        out.reserve(endpoints.size());
        for (auto const& peer : endpoints) {
            if (peer.family == 4) {
                corosio::ipv4_address::bytes_type bytes{};
                std::copy_n(peer.address.begin(), 4, bytes.begin());
                out.emplace_back(corosio::ipv4_address(bytes), peer.port);
            } else if (peer.family == 6) {
                corosio::ipv6_address::bytes_type bytes{};
                std::copy_n(peer.address.begin(), 16, bytes.begin());
                out.emplace_back(corosio::ipv6_address(bytes), peer.port);
            }
        }
        return out;
    }

    // Bounded per-stream/association cache mapping (domain, port) -> resolved
    // UDP endpoints so high-PPS datagram streams avoid re-resolving on every packet.
    class UdpDomainCache {
    public:
        using Clock = std::chrono::steady_clock;
        static constexpr std::size_t kCapacity = 16;
        static constexpr auto kTtl = std::chrono::seconds(30);

    private:
        struct Entry {
            std::string domain;
            std::uint16_t port = 0;
            std::vector<UdpEndpoint> endpoints;
            Clock::time_point expires{};
        };

        std::vector<Entry> entries_;
        std::uint64_t route_gen_ = 0;
        void const* route_ptr_ = nullptr;
        std::uint64_t net_ver_ = 0;
        bool version_set_ = false;

        [[nodiscard]] static auto eq_ci(std::string_view a, std::string_view b) noexcept -> bool {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                auto ca = static_cast<unsigned char>(a[i]);
                auto cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca + ('a' - 'A'));
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb + ('a' - 'A'));
                if (ca != cb) return false;
            }
            return true;
        }

        auto find(std::string_view domain, std::uint16_t port) noexcept {
            return std::ranges::find_if(entries_, [&](Entry const& e) noexcept {
                return e.port == port && eq_ci(e.domain, domain);
            });
        }

    public:
        auto sync_version(std::uint64_t route_gen, void const* route_ptr, std::uint64_t net_ver) noexcept -> void {
            if (!version_set_) {
                route_gen_ = route_gen;
                route_ptr_ = route_ptr;
                net_ver_ = net_ver;
                version_set_ = true;
                return;
            }
            if (route_gen != route_gen_ || route_ptr != route_ptr_ || net_ver != net_ver_) {
                entries_.clear();
                route_gen_ = route_gen;
                route_ptr_ = route_ptr;
                net_ver_ = net_ver;
            }
        }

        // Only the serialized routing task accesses this cache. A returned view
        // is borrowed until the next cache operation. Empty entries are never stored.
        [[nodiscard]] auto lookup(std::string_view domain, std::uint16_t port,
            Clock::time_point now = Clock::now()) -> std::span<UdpEndpoint const> {
            auto it = find(domain, port);
            if (it == entries_.end()) return {};
            if (now >= it->expires) {
                entries_.erase(it);
                return {};
            }
            if (std::next(it) != entries_.end())
                std::rotate(it, std::next(it), entries_.end());
            return entries_.back().endpoints;
        }

        auto store(std::string_view domain, std::uint16_t port, std::vector<UdpEndpoint> endpoints,
            Clock::time_point now = Clock::now()) -> std::span<UdpEndpoint const> {
            if (domain.empty() || !port || endpoints.empty()) return {};
            std::erase_if(entries_, [&](Entry const& e) noexcept {
                return now >= e.expires || (e.port == port && eq_ci(e.domain, domain));
            });
            while (entries_.size() >= kCapacity) entries_.erase(entries_.begin());
            entries_.push_back({std::string(domain), port, std::move(endpoints), now + kTtl});
            return entries_.back().endpoints;
        }

        auto invalidate(std::string_view domain, std::uint16_t port) noexcept -> void {
            std::erase_if(entries_, [&](Entry const& e) noexcept {
                return e.port == port && eq_ci(e.domain, domain);
            });
        }

        auto clear() noexcept -> void { entries_.clear(); }
    };

    template<class Session>
    auto sync_udp_domain_cache(UdpDomainCache& cache, Session const& session) noexcept -> void {
        std::uint64_t route_gen = 0, net_ver = 0;
        void const* route_ptr = nullptr;
        if constexpr (requires { session.route_snapshot; }) {
            if (session.route_snapshot) {
                if constexpr (requires { session.route_snapshot.get(); })
                    route_ptr = session.route_snapshot.get();
                else if constexpr (std::is_pointer_v<std::remove_cvref_t<decltype(session.route_snapshot)>>)
                    route_ptr = session.route_snapshot;
                if constexpr (requires { session.route_snapshot->generation; })
                    route_gen = session.route_snapshot->generation;
            }
        }
        if constexpr (requires { session.network_monitor; }) {
            if (session.network_monitor) {
                if constexpr (requires { session.network_monitor->version(); })
                    net_ver = session.network_monitor->version();
            }
        }
        cache.sync_version(route_gen, route_ptr, net_ver);
    }
}
