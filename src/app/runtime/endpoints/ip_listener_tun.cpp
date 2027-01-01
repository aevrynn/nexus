// System TUN bridge implementation for IpListenerRuntime.
module cli.ip_listener_tun;
import std;
import config;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;
import relay.endpoints.ip_listener;

namespace cli::ip_listener_detail {
    namespace {
        auto format_cidr_ip(packet::TunCidr const& c) -> std::string {
            auto ip = platform::format_ip_address(std::span(c.address).first(c.family == 4 ? 4u : 16u));
            return ip ? *ip + "/" + std::to_string(c.prefix) : std::string{};
        }

    }

    auto build_ip_listener_tun_config(config::IpListenerEndpoint const& ep,
                                         relay::endpoints::IpListener const& host)
        -> std::expected<packet::EndpointTunConfig, std::string> {
        packet::EndpointTunConfig cfg{};
        cfg.interface_name = ep.l3.interface_name.empty() ? "nx0" : ep.l3.interface_name;
        cfg.mtu = ep.l3.mtu;
        for (auto const& gateway : host.state->addresses()) {
            auto family = gateway.address.family;
            if ((family != 4 && family != 6) || gateway.prefix > (family == 4 ? 32 : 128))
                return std::unexpected("invalid IP listener gateway");
            packet::TunCidr address{.family = family, .prefix = gateway.prefix};
            std::copy_n(gateway.address.bytes, family == 4 ? 4 : 16, address.address.begin());
            cfg.addresses.push_back(format_cidr_ip(address));
            cfg.include_routes.push_back(format_cidr_ip(packet::mask_tun_cidr(address)));
        }
        if (cfg.addresses.empty())
            return std::unexpected("IP listener system TUN requires at least one address pool");
        return cfg;
    }

    auto IpListenerTunBridge::start(config::IpListenerEndpoint const& ep,
                                       relay::endpoints::IpListener& host)
        -> std::expected<void, std::string> {
        open_drained_.store(true, std::memory_order_release);
        auto cfg = build_ip_listener_tun_config(ep, host);
        if (!cfg) return std::unexpected(cfg.error());
        bool open_drained = true;
        auto opened = packet::EndpointSystemTunDevice::open(*cfg, &open_drained);
        if (!opened) { open_drained_.store(open_drained, std::memory_order_release); return std::unexpected(opened.error()); }
        tun_ = std::move(*opened);
        stop_.store(false, std::memory_order_release);
        reader_failed_.store(false, std::memory_order_release);
        reader_ = std::jthread([this, state = host.state](std::stop_token) {
            constexpr std::size_t max_packet = 65536;
            auto scratch = std::make_unique_for_overwrite<std::uint8_t[]>(2 * max_packet);
            std::array<relay::endpoints::ListenerPacket, relay::endpoints::ip_listener_batch> packets;
            while (!stop_.load(std::memory_order_acquire)) {
                auto wait = tun_->wait_readable(std::chrono::milliseconds(250));
                if (stop_.load(std::memory_order_acquire)) break;
                if (wait == packet::EndpointTunWaitResult::error) {
                    reader_failed_.store(true, std::memory_order_release);
                    break;
                }
                if (wait == packet::EndpointTunWaitResult::timeout) continue;
                std::size_t count = 0, used = 0;
                while (!stop_.load(std::memory_order_acquire)) {
                    // Keep an entire maximum-size datagram available for every read.
                    auto slot = std::span(scratch.get() + used, max_packet);
                    auto rd = tun_->read_packet(slot);
                    if (!rd) {
                        auto ec = rd.error();
                        if (ec == std::errc::operation_would_block || ec == std::errc::resource_unavailable_try_again ||
                            ec == std::errc::interrupted || ec == std::errc::no_buffer_space ||
                            ec == std::errc::not_enough_memory)
                            break;
                        if (count) state->submit_tun(std::span(packets).first(count));
                        reader_failed_.store(true, std::memory_order_release);
                        return;
                    }
                    if (!*rd) break;
                    packets[count++] = slot.first(**rd);
                    used += **rd;
                    if (count == packets.size() || used > max_packet) {
                        state->submit_tun(std::span(packets).first(count));
                        count = used = 0;
                    }
                }
                if (count) state->submit_tun(std::span(packets).first(count));
            }
        });
        return {};
    }

    auto IpListenerTunBridge::write_from_peer(std::span<std::uint8_t const> ip_packet) noexcept -> bool {
        if (!tun_ || stop_.load(std::memory_order_acquire) || ip_packet.empty()) return false;
        std::lock_guard lk(write_mu_);
        if (!tun_ || stop_.load(std::memory_order_acquire)) return false;
        return tun_->write_packet(ip_packet).has_value();
    }

    auto IpListenerTunBridge::stop_reader() noexcept -> void {
        stop_.store(true, std::memory_order_release);
        if (tun_) tun_->wake();
        if (reader_.joinable()) reader_.join();
    }

    auto IpListenerTunBridge::close() noexcept -> void {
        stop_reader();
        std::lock_guard lk(write_mu_);
        if (tun_) {
            bool ok = tun_->healthy();
            tun_->close();
            if (!ok || !tun_->drained()) reader_failed_.store(true, std::memory_order_release);
            tun_.reset();
        }
    }

    auto IpListenerTunBridge::healthy() const noexcept -> bool {
        return !reader_failed_.load(std::memory_order_acquire) && (!tun_ || tun_->healthy());
    }
    auto IpListenerTunBridge::drained() const noexcept -> bool {
        return open_drained_.load(std::memory_order_acquire) && (!tun_ || tun_->drained());
    }

    auto IpListenerTunBridge::device_name() const noexcept -> std::string_view {
        return tun_ ? tun_->device_name() : std::string_view{};
    }
}
