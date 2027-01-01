// Device and route state only exists on hosts which own a system TUN.
module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.mesh_system_link;
import std;
import capy;
import corosio;
import cli.endpoint_tun_config;
import cli.mesh_bootstrap;
import cli.mesh_registry;
import cli.mesh_tun;
import packet.endpoint_tun;
import packet.tun_network_plan;
import net.udp_socket;
import relay;

export namespace cli::mesh_endpoint {
    class SystemLink {
        using Clock = std::chrono::steady_clock;
        using Wake = capy::BoundWake<corosio::io_context>;
        TunWorker& tun_;
        EndpointServices& services_;
        std::uint64_t version_{};
        std::uint16_t mtu_{};
        std::unique_ptr<std::uint8_t[]> storage_ = std::make_unique_for_overwrite<std::uint8_t[]>(65536);
        std::size_t pending_size_{};
        std::vector<std::string> optional_, lan_;
        TunSnapshot active_;
        Clock::time_point applying_until_ = Clock::time_point::max();
        std::vector<std::shared_ptr<Wake>> route_wakes_;
        std::atomic_uint waiters_{};

        auto set_tun(TunSnapshot state) noexcept -> void {
            active_ = std::move(state);
            services_.set_system_tun_state(active_);
        }
        auto reset() noexcept -> void {
            pending_size_ = 0;
            version_ = 0;
            optional_.clear();
            lan_.clear();
            applying_until_ = Clock::time_point::max();
            set_tun({});
        }

    public:
        SystemLink(TunWorker& tun, EndpointServices& services) : tun_(tun), services_(services) {}
        SystemLink(SystemLink const&) = delete;
        auto operator=(SystemLink const&) -> SystemLink& = delete;

        auto attach(corosio::io_context& context, std::size_t count, void (*notify)(void*) noexcept, void* owner) -> void {
            route_wakes_.reserve(count);
            for (std::size_t i = 0; i < count; ++i)
                route_wakes_.emplace_back(std::make_shared<Wake>())->attach(context);
            tun_.set_notify_cb(notify, owner);
        }
        auto detach() noexcept -> void {
            tun_.set_notify_cb(nullptr, nullptr);
            for (auto& wake : route_wakes_) wake->close();
            route_wakes_.clear();
        }
        [[nodiscard]] auto drain_generation() -> bool {
            reset();
            return tun_.drain_generation();
        }
        auto notify(bool force = false) noexcept -> void {
            if (force || waiters_.load(std::memory_order_acquire))
                for (auto& wake : route_wakes_) (void)wake->notify();
        }

        auto stage_routes(nx_ip_prefix const* optional, std::size_t n, nx_ip_prefix const* lan, std::size_t m) -> int {
            if (relay::endpoints::ip_detail::assign_prefixes(optional, n, optional_) &&
                relay::endpoints::ip_detail::assign_prefixes(lan, m, lan_)) return 0;
            optional_.clear();
            lan_.clear();
            return -1;
        }
        auto reachable(nx_ip_address const& ip) noexcept -> int {
            auto result = tun_.cached_underlay_reachable(ip.family, std::to_array(ip.bytes));
            return result ? static_cast<int>(*result) : -1;
        }
        auto underlay_version() const noexcept -> std::uint64_t { return tun_.underlay_version(); }

        auto withdraw() noexcept -> void {
            reset();
            tun_.request_revoke();
        }
        auto publish(relay::endpoints::RawIpNetworkSpec&& network, std::string const& interface_name) -> bool {
            auto cfg = endpoint_tun_detail::to_tun_config(std::move(network), interface_name);
            cfg.optional_exclude_routes = std::move(optional_);
            cfg.lan_bypass_routes = std::move(lan_);
            auto mtu = cfg.mtu;
            if (!active_ || !tun_.unchanged(cfg)) {
                set_tun({});
                if (!tun_.request_apply(std::move(cfg))) return false;
                applying_until_ = Clock::now() + std::chrono::seconds(2);
            }
            mtu_ = mtu;
            pending_size_ = 0;
            return true;
        }

        auto receive(std::span<nx_ip_packet const> packets) -> int {
            if (!active_) return 0;
            int sent = 0;
            for (auto const& packet : packets) {
                if (!relay::endpoints::ip_detail::valid_packet(packet, mtu_)) { ++sent; continue; }
                auto result = tun_.write_packet({packet.data, packet.length});
                if (!result) return endpoint_tun_detail::transient(result.error()) ? sent : -1;
                ++sent;
            }
            return sent;
        }
        auto pump(Binding const& binding, void* worker, std::uint64_t revision, std::uint64_t current) -> int {
            if (!active_) return 0;
            int count = 0;
            for (; count < 32; ++count) {
                if (!pending_size_) {
                    auto read = tun_.read_packet({storage_.get(), 65536});
                    if (!read) { if (endpoint_tun_detail::transient(read.error())) break; return -1; }
                    if (!*read || !**read) break;
                    pending_size_ = **read;
                }
                nx_ip_packet packet{storage_.get(), pending_size_, static_cast<std::uint8_t>(storage_[0] >> 4)};
                int result = binding.ip->send_ip(worker, revision, &packet, 1, current);
                if (result < 0 || result > 1) return -1;
                if (!result) break;
                pending_size_ = 0;
            }
            if (!pending_size_) tun_.resume_waiter();
            return count;
        }

        auto deadline() const noexcept -> Clock::time_point { return applying_until_; }
        auto device() const noexcept -> std::string_view {
            return active_ ? std::string_view(active_->device_name) : std::string_view{};
        }
        auto descriptor() const noexcept -> std::pair<int, std::uint64_t> {
            if (active_ && !pending_size_) return tun_.native_fd_with_gen();
            return {-1, 0};
        }
        auto sync(bool* pending = nullptr) -> bool {
            auto status = tun_.sync(version_);
            if (pending) *pending = status.pending;
            if (status.failed || (!status.ready && (active_ ||
                (applying_until_ != Clock::time_point::max() && (!status.pending || Clock::now() >= applying_until_))))) {
                set_tun({});
                return false;
            }
            if (!status.state) return true;
            if (status.state->device_name.empty()) return false;
            version_ = status.version;
            set_tun(std::move(status.state));
            applying_until_ = Clock::time_point::max();
            tun_.resume_waiter();
            return true;
        }
        auto protect(std::size_t slot, std::vector<corosio::endpoint>& eps, Clock::time_point deadline,
                     bool const& stopped, bool const& failed) -> capy::task<bool> {
            struct Guard {
                std::atomic_uint& waiting;
                ~Guard() { waiting.fetch_sub(1, std::memory_order_release); }
            } guard{waiters_};
            waiters_.fetch_add(1, std::memory_order_release);
            auto& wake = route_wakes_[slot]->event();
            auto until = std::min(deadline, Clock::now() + std::chrono::seconds(2));
            for (;;) {
                wake.clear();
                // A completion between two separate state reads could otherwise
                // let a dial bypass the newly installed route exclusions.
                bool pending;
                if (stopped || failed || !sync(&pending)) co_return false;
                if (!pending) break;
                auto [ec] = co_await corosio::timeout(wake.wait(), until);
                if (ec) co_return false;
            }
            if (!active_) co_return !eps.empty();
            // Require a confirmed bypass before dialing a peer through a captured prefix.
            std::erase_if(eps, [&](corosio::endpoint const& ep) {
                auto a = bootstrap_detail::from_corosio_endpoint(ep);
                packet::TunCidr host{a.family, a.address, static_cast<std::uint8_t>(a.family == 6 ? 128 : 32)};
                return active_->path(host) != AppliedTun::Path::underlay;
            });
            co_return !eps.empty();
        }
    };
}
