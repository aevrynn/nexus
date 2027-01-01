// Cross-platform CONNECT-IP system TUN server port backed by EndpointSystemTunDevice.
module cli.http3_listener_ip;
import std;
import proxy.v5;
import config;
import relay.http3_datagrams.network;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;

namespace cli::quic_application {
    namespace {
        using namespace relay::http3_datagrams;

        auto cidr(auto const& entry) -> std::string {
            auto const& address = entry.address;
            auto size = address.family == 4 ? 4u : 16u;
            auto name = platform::format_ip_address(std::span(address.bytes).first(size));
            return name ? *name + "/" + std::to_string(entry.prefix) : std::string{};
        }

        class SystemIpServerPort {
            packet::EndpointTunConfig cfg_;
            packet::EndpointTunPort tun_;
            mutable std::mutex dev_mu_;
            std::string live_device_name_;
            std::mutex wake_mu_;
            std::condition_variable wake_done_cv_;
            void (*wake_fn_)(void*) noexcept = nullptr;
            void* wake_ctx_ = nullptr;
            std::size_t wake_active_ = 0;
            std::jthread wait_thread_;
            bool cleanup_failed_ = false;

            auto stop_waiter() noexcept -> void {
                if (wait_thread_.joinable()) {
                    wait_thread_.request_stop();
                    if (tun_) tun_->wake();
                    wait_thread_.join();
                }
                wait_thread_ = {};
            }
            auto fire_wake() noexcept -> void {
                void (*fn)(void*) noexcept = nullptr;
                void* ctx = nullptr;
                {
                    std::lock_guard lk(wake_mu_);
                    fn = wake_fn_; ctx = wake_ctx_;
                    if (!fn) return;
                    ++wake_active_;
                }
                fn(ctx);
                {
                    std::lock_guard lk(wake_mu_);
                    if (--wake_active_ == 0) wake_done_cv_.notify_all();
                }
            }
        public:
            explicit SystemIpServerPort(packet::EndpointTunConfig cfg) : cfg_(std::move(cfg)) {}
            ~SystemIpServerPort() { close(); }

            auto open(Network const& network) -> bool {
                if (tun_ || cleanup_failed_ || cfg_.mtu != network.mtu || network.addresses.empty()) return false;
                cfg_.addresses.clear();
                cfg_.include_routes.clear();
                for (auto const& item : network.addresses) cfg_.addresses.push_back(cidr(item));
                for (auto const& route : network.routes) {
                    if (route.end.family || route.protocol) return false;
                    cfg_.include_routes.push_back(cidr(route.start));
                }
                if (!packet::build_endpoint_tun_route_plan(cfg_)) return false;
                try {
                    auto dev = packet::EndpointSystemTunDevice::open(cfg_);
                    if (!dev) return false;
                    tun_ = std::move(*dev);
                    { std::lock_guard lk(dev_mu_); live_device_name_ = std::string(tun_->device_name()); }
                    wait_thread_ = std::jthread([this](std::stop_token st) noexcept {
                        while (!st.stop_requested()) {
                            auto r = tun_->wait_readable(std::chrono::milliseconds(250));
                            if (r == packet::EndpointTunWaitResult::readable) fire_wake();
                            else if (r == packet::EndpointTunWaitResult::error) break;
                        }
                    });
                    return true;
                } catch (...) {
                    close();
                    return false;
                }
            }
            auto close() noexcept -> void {
                stop_waiter();
                { std::lock_guard lk(dev_mu_); live_device_name_.clear(); }
                if (tun_) {
                    bool ok = tun_->healthy();
                    tun_->close();
                    ok = ok && tun_->drained();
                    cleanup_failed_ |= !ok;
                    tun_.reset();
                }
            }
            auto healthy() const noexcept -> bool { return !cleanup_failed_ && (!tun_ || tun_->healthy()); }
            static auto recoverable_io_error(std::error_code ec) noexcept -> bool {
                return ec == std::errc::resource_unavailable_try_again ||
                    ec == std::errc::operation_would_block ||
                    ec == std::errc::no_buffer_space ||
                    ec == std::errc::not_enough_memory ||
                    ec == std::errc::interrupted;
            }
            auto read(std::span<std::uint8_t> bytes) noexcept -> std::optional<std::size_t> {
                if (!tun_) return {};
                auto rd = tun_->read_packet(bytes);
                if (!rd) return recoverable_io_error(rd.error()) ? std::optional<std::size_t>{0} : std::nullopt;
                return rd->value_or(0);
            }
            auto write(std::span<std::uint8_t const> bytes) noexcept -> Write {
                if (!tun_) return Write::failed;
                auto wr = tun_->write_packet(bytes);
                if (wr) return Write::sent;
                if (recoverable_io_error(wr.error()))
                    return Write::blocked;
                return Write::failed;
            }
            auto device_name() const -> std::string { std::lock_guard lk(dev_mu_); return live_device_name_; }
            auto set_wake(void(*fn)(void*) noexcept, void* ctx) noexcept -> void {
                std::unique_lock lk(wake_mu_);
                wake_fn_ = fn; wake_ctx_ = ctx;
                if (!fn) wake_done_cv_.wait(lk, [&] { return wake_active_ == 0; });
            }
        };
    }

    auto make_ip_server_port(std::string const& interface_name, std::uint16_t mtu)
        -> std::expected<Device, std::string> {
        if (!packet::valid_endpoint_tun_name(interface_name) || interface_name.empty())
            return std::unexpected("invalid HTTP/3 tunnel interface-name");
        packet::EndpointTunConfig cfg{.interface_name = interface_name, .mtu = mtu};
        return pro::make_proxy<DeviceFacade, SystemIpServerPort>(std::move(cfg));
    }

    auto make_system_endpoint_ip_server_port(config::Http3ServerEndpoint const& ep)
        -> std::expected<Device, std::string> {
        return make_ip_server_port(ep.l3.interface_name, ep.l3.mtu);
    }
}
