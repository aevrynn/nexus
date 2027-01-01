// Materialize a public packet-port snapshot as native TUN routes.
export module cli.masque_tun_policy;
import std;
import capy;
import corosio;
import relay.http3_datagrams.network;
import packet;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;

export namespace cli::masque_tun {
    using Ip = std::array<std::uint8_t, 16>;

    inline auto parse_route(std::string_view text) noexcept -> std::optional<packet::TunCidr> {
        return packet::parse_tun_cidr(text, true);
    }

    inline auto route_contains(packet::TunCidr const& network, packet::TunCidr const& host) noexcept -> bool {
        return packet::tun_cidr_covers(network, host);
    }

    inline auto last_address(packet::TunCidr prefix) noexcept -> Ip {
        std::size_t const bytes = prefix.family == 4 ? 4u : 16u;
        for (unsigned bit = prefix.prefix; bit < bytes * 8u; ++bit)
            prefix.address[bit / 8u] |= static_cast<std::uint8_t>(128u >> (bit % 8u));
        return prefix.address;
    }

    inline auto valid_endpoint_ip(std::uint8_t family, std::array<std::uint8_t, 16> const& b) noexcept -> bool {
        if (family == 4) return b[0] != 0 && b[0] != 127 && b[0] < 224 && !(b[0] == 169 && b[1] == 254);
        bool zero = std::ranges::all_of(b, [](auto x) { return !x; });
        bool lo = std::ranges::all_of(std::span(b).first<15>(), [](auto x) { return !x; }) && b[15] == 1;
        bool map = std::ranges::all_of(std::span(b).first<10>(), [](auto x) { return !x; }) && b[10] == 255 && b[11] == 255;
        return !zero && !lo && !map && b[0] != 255 && !(b[0] == 254 && (b[1] & 192) == 128);
    }

    inline auto format_cidr(packet::TunCidr const& c) -> std::string {
        auto ip = platform::format_ip_address(std::span(c.address).first(c.family == 4 ? 4u : 16u));
        return ip ? *ip + "/" + std::to_string(c.prefix) : std::string{};
    }

    inline auto append_range(std::vector<packet::TunCidr>& routes, std::uint8_t family, Ip first, Ip const& last) -> bool {
        std::size_t const width = family == 4 ? 4u : 16u;
        while (first <= last) {
            packet::TunCidr route{family, first, static_cast<std::uint8_t>(width * 8u)};
            while (route.prefix > 0) {
                auto wider = route;
                --wider.prefix;
                if (first[wider.prefix / 8u] & (128u >> (wider.prefix % 8u))) break;
                if (last_address(wider) > last) break;
                route = wider;
            }
            if (!std::ranges::contains(routes, route)) {
                if (routes.size() >= 64) return false;
                routes.push_back(route);
            }
            first = last_address(route);
            if (first == last) break;
            for (auto i = width; i && ++first[i - 1] == 0; --i) {}
        }
        return true;
    }

    struct SnapshotResult {
        packet::EndpointTunConfig config;
        std::vector<packet::TunCidr> addresses;
        std::vector<packet::TunCidr> routes;
    };

    [[nodiscard]] inline auto snapshot(std::string_view ifname, relay::http3_datagrams::Network const& network,
                                       std::span<packet::TunCidr const> outer_hosts) -> std::optional<SnapshotResult> {
        SnapshotResult out;
        out.config.interface_name = ifname;
        out.config.mtu = network.mtu;
        for (auto const& entry : network.addresses) {
            packet::TunCidr addr{entry.address.family, std::to_array(entry.address.bytes), entry.prefix};
            if (out.addresses.size() >= 16 || !valid_endpoint_ip(addr.family, addr.address)) return {};
            out.addresses.push_back(addr);
            out.config.addresses.push_back(format_cidr(addr));
        }
        for (auto const& route : network.routes) {
            auto family = route.start.address.family;
            auto first = std::to_array(route.start.address.bytes);
            auto last = route.end.family ? std::to_array(route.end.bytes) :
                last_address({family, first, route.start.prefix});
            if (!append_range(out.routes, family, first, last)) return {};
        }
        for (auto const& route : out.routes) {
            if (std::ranges::any_of(outer_hosts, [&](auto const& peer) { return route_contains(route, peer); })) return {};
            out.config.include_routes.push_back(format_cidr(route));
        }
        for (auto const& peer : outer_hosts) out.config.exclude_routes.push_back(format_cidr(peer));
        return out;
    }

    struct TunWakeState {
        std::mutex mu;
        std::condition_variable pause_cv;
        std::shared_ptr<capy::BoundWake<corosio::io_context>> bound =
            std::make_shared<capy::BoundWake<corosio::io_context>>();
        std::atomic_bool pending{false}, open{true}, paused{false};
        [[nodiscard]] auto event() noexcept -> capy::async_event& { return bound->event(); }
        auto set_paused(bool value) noexcept -> void {
            if (paused.exchange(value, std::memory_order_acq_rel) == value) return;
            std::lock_guard lk(mu);
            pause_cv.notify_all();
        }
        auto notify() noexcept -> void {
            pending.store(true, std::memory_order_release);
            (void)bound->notify();
        }
        auto close() noexcept -> void {
            { std::lock_guard lk(mu); open = false; pause_cv.notify_all(); }
            bound->close();
            bound->event().set();
        }
    };

    struct TunWatcher {
        std::shared_ptr<TunWakeState> wake = std::make_shared<TunWakeState>();
        std::jthread thread;
        packet::EndpointTunPort* port = nullptr;
        auto start(corosio::io_context& c, packet::EndpointTunPort& tun) -> void {
            stop();
            wake->bound->attach(c);
            { std::lock_guard lk(wake->mu); wake->open = true; wake->paused = false; }
            port = &tun;
            thread = std::jthread([w = wake, p = &tun](std::stop_token st) noexcept {
                while (!st.stop_requested()) {
                    {
                        std::unique_lock lk(w->mu);
                        w->pause_cv.wait(lk, [&] {
                            return st.stop_requested() || !w->open.load(std::memory_order_acquire) ||
                                   !w->paused.load(std::memory_order_acquire);
                        });
                    }
                    if (st.stop_requested() || !w->open.load(std::memory_order_acquire)) break;
                    auto r = (*p)->wait_readable(std::chrono::milliseconds(250));
                    if (r == packet::EndpointTunWaitResult::readable && !w->paused.load(std::memory_order_acquire)) w->notify();
                    else if (r == packet::EndpointTunWaitResult::error) break;
                }
            });
        }
        auto stop() noexcept -> void {
            if (thread.joinable()) {
                thread.request_stop();
                { std::lock_guard lk(wake->mu); wake->paused.store(false, std::memory_order_release); wake->pause_cv.notify_all(); }
                if (port && *port) (*port)->wake();
                thread.join();
            }
            thread = {}; port = nullptr;
        }
        ~TunWatcher() { stop(); if (wake) wake->close(); }
    };

    inline auto parse_static_addresses(std::span<std::string const> raw_list,
                                       std::span<packet::TunCidr const> outer_hosts)
        -> std::expected<std::vector<packet::TunCidr>, std::string> {
        std::vector<packet::TunCidr> out;
        for (auto const& raw : raw_list) {
            std::optional<packet::TunCidr> cidr;
            if (raw.contains('/')) cidr = packet::parse_tun_cidr(raw, false);
            else if (auto ip = platform::parse_ip_address(raw)) {
                std::uint8_t fam = ip->size == 4 ? 4 : 6;
                cidr = packet::TunCidr{fam, ip->bytes, static_cast<std::uint8_t>(fam == 4 ? 32 : 128)};
                if (fam == 4) std::fill(cidr->address.begin() + 4, cidr->address.end(), 0);
            }
            if (!cidr || !valid_endpoint_ip(cidr->family, cidr->address) ||
                std::ranges::any_of(outer_hosts, [&](auto const& h) { return cidr->family == h.family && cidr->address == h.address; }))
                return std::unexpected("CONNECT-IP TUN local-address is invalid or collides with outer server");
            if (out.size() >= 16) return std::unexpected("too many CONNECT-IP TUN local-addresses");
            out.push_back(*cidr);
        }
        return out;
    }

    inline auto await_bridge_events(capy::async_event& rx_ev, TunWatcher* watcher,
                                    std::chrono::steady_clock::time_point dl) -> capy::task<> {
        if (!watcher) {
            (void)co_await corosio::timeout(rx_ev.wait(), dl);
            co_return;
        }
        (void)co_await capy::when_any(rx_ev.wait(), watcher->wake->event().wait(), corosio::delay(dl));
    }
}
