export module cli.dns_detour_state;
import std;
import corosio;
import dns.corosio_query;
import platform.network_state;
import relay;
import rules;

export namespace cli::plain_dns_detail {
    struct Route {
        std::size_t outbound;
        dns::detail::TransportSnapshotRef snapshot;
        std::weak_ptr<relay::SharedOutbounds const> outbounds;
        bool require_outbounds;

        auto server(corosio::io_context& io) const noexcept -> relay::Server* {
            if (!require_outbounds) return relay::Server::from_context(io);
            auto pinned = outbounds.lock();
            if (!pinned) return nullptr;
            relay::ScopedDnsOutboundsSelector select(pinned.get(), true);
            return relay::Server::from_context(io);
        }
    };

    // Allocated on the first idle reuse only. Keep the caller's random wire
    // ID when possible. Every bit stays set until the tunnel is destroyed.
    class DetourIds {
        using Word = std::uint64_t;
        static constexpr unsigned width = std::numeric_limits<Word>::digits;
        static constexpr unsigned count = 1u << std::numeric_limits<std::uint16_t>::digits;
        std::array<Word, count / width> bits_{};
    public:
        auto mark(std::uint16_t id) noexcept -> void {
            bits_[id / width] |= Word{1} << (id % width);
        }
        // The caller checks the lifetime transaction count before admission.
        auto available(std::uint16_t id) const noexcept -> std::uint16_t {
            std::size_t i = id / width;
            if (!(bits_[i] & (Word{1} << (id % width)))) return id;
            while (bits_[i] == ~Word{0}) i = (i + 1) % bits_.size();
            return static_cast<std::uint16_t>(i * width + static_cast<unsigned>(std::countr_one(bits_[i])));
        }
    };

    class DetourLifetime {
        using Time = std::chrono::steady_clock::time_point;
        Time until_ = Time::max();
        std::uint64_t version_ = 0, generation_ = 0;
        bool tun_ = false;

        auto read_generation(platform::network::Monitor const& monitor) noexcept -> std::uint64_t {
            version_ = monitor.version();
            if (auto snapshot = monitor.get()) return snapshot->generation;
            return 0;
        }
    public:
        auto attach_tun(relay::Session const& session) noexcept -> void {
            tun_ = true;
            if (session.network_monitor) generation_ = read_generation(*session.network_monitor);
        }
        auto idle() const noexcept -> bool { return until_ != Time::max(); }

        // Only DNS admission examines the monitor. A neighbor update can
        // publish a new snapshot without changing the topology generation.
        auto expired(relay::Server const& server, relay::Session const& session, Time now) noexcept -> bool {
            if (idle() && now >= until_) return true;
            if (!tun_) return false;
            if (server.current_route_snapshot() != session.route_snapshot || (idle() && server.shedding_memory()))
                return true;
            auto* monitor = session.network_monitor;
            return monitor && monitor->version() != version_ && read_generation(*monitor) != generation_;
        }

        auto park(relay::Server const& server, relay::Session& session, std::chrono::milliseconds limit,
                  Time deadline) noexcept -> bool {
            limit = std::min(limit, std::chrono::milliseconds(session.relay_idle_timeout_ms));
            if (limit.count() <= 0 || session.touched >= deadline || session.lifetime_deadline != Time::max())
                return false;
            if (tun_) {
                if (server.shedding_memory() || (session.network_monitor && !generation_) ||
                    !session.ordered_tcp || !session.ordered_tcp->program.has_dns_hijack()) return false;
                auto const& route = session.route_snapshot;
                if (route && (route->dns_disabled ||
                    (route->dns_transports && route->dns_transports != session.dns_transport_override))) return false;
            }
            until_ = session.touched + limit;
            // TUN's existing Server::finish_poll walks registered sessions.
            // A dedicated DNS listener has its own maintenance tick.
            if (tun_) session.lifetime_deadline = until_;
            return true;
        }
        auto resume(relay::Session& session) noexcept -> void {
            if (tun_) session.lifetime_deadline = Time::max();
            until_ = Time::max();
            session.touched = std::chrono::steady_clock::now();
        }
    };
}
