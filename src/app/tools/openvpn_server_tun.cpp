// System TUN bridge implementation for OpenVpnServerRuntime.
module cli.openvpn_server_tun;
import std;
import config;
import packet.endpoint_tun;
import packet.tun_network_plan;
import platform.ip_address;
import relay.endpoints.openvpn_server;

namespace cli::openvpn_server_detail {
    namespace {
        auto format_cidr_ip(packet::TunCidr const& c) -> std::string {
            auto ip = platform::format_ip_address(std::span(c.address).first(c.family == 4 ? 4u : 16u));
            return ip ? *ip + "/" + std::to_string(c.prefix) : std::string{};
        }

        auto gateway_from_pool(packet::TunCidr pool) noexcept -> std::optional<packet::TunCidr> {
            auto masked = packet::mask_tun_cidr(pool);
            if (pool.family == 4) {
                if (pool.prefix > 30) return std::nullopt;
                auto const rd = [](auto const& a) {
                    return (std::uint32_t(a[0]) << 24) | (std::uint32_t(a[1]) << 16) |
                           (std::uint32_t(a[2]) << 8) | std::uint32_t(a[3]);
                };
                std::uint32_t const raw = rd(pool.address);
                std::uint32_t const mask = ~std::uint32_t{0} << (32u - pool.prefix);
                std::uint32_t const net = raw & mask;
                std::uint32_t const bcast = net | ~mask;
                std::uint32_t const gw = (raw > net && raw < bcast) ? raw : (net + 1u);
                packet::TunCidr out{.family = 4, .prefix = pool.prefix};
                out.address[0] = static_cast<std::uint8_t>((gw >> 24) & 0xffu);
                out.address[1] = static_cast<std::uint8_t>((gw >> 16) & 0xffu);
                out.address[2] = static_cast<std::uint8_t>((gw >> 8) & 0xffu);
                out.address[3] = static_cast<std::uint8_t>(gw & 0xffu);
                return out;
            }
            if (pool.prefix == 0 || pool.prefix > 127) return std::nullopt;
            packet::TunCidr out = pool;
            if (pool.prefix <= 126 && out.address == masked.address) out.address[15] |= 1u;
            return out;
        }
    }

    auto build_openvpn_server_tun_config(config::OpenVpnServerEndpoint const& ep)
        -> std::expected<packet::EndpointTunConfig, std::string> {
        packet::EndpointTunConfig cfg{};
        cfg.interface_name = ep.l3.interface_name.empty() ? "ovpns0" : ep.l3.interface_name;
        cfg.mtu = ep.l3.mtu;
        for (auto const& raw : ep.addresses) {
            auto pool = packet::parse_tun_cidr(raw, false);
            if (!pool) return std::unexpected("invalid OpenVPN server address CIDR: " + raw);
            auto gw = gateway_from_pool(*pool);
            if (!gw) return std::unexpected("OpenVPN server address pool too narrow for gateway: " + raw);
            cfg.addresses.push_back(format_cidr_ip(*gw));
            cfg.include_routes.push_back(format_cidr_ip(packet::mask_tun_cidr(*pool)));
        }
        if (cfg.addresses.empty())
            return std::unexpected("OpenVPN server system TUN requires at least one address pool");
        return cfg;
    }

    auto OpenVpnServerTunBridge::start(config::OpenVpnServerEndpoint const& ep,
                                       relay::endpoints::OpenVpnServer& host)
        -> std::expected<void, std::string> {
        open_drained_.store(true, std::memory_order_release);
        auto cfg = build_openvpn_server_tun_config(ep);
        if (!cfg) return std::unexpected(cfg.error());
        bool open_drained = true;
        auto opened = packet::EndpointSystemTunDevice::open(*cfg, &open_drained);
        if (!opened) { open_drained_.store(open_drained, std::memory_order_release); return std::unexpected(opened.error()); }
        tun_ = std::move(*opened);
        stop_.store(false, std::memory_order_release);
        reader_failed_.store(false, std::memory_order_release);
        reader_ = std::jthread([this, state = host.state, submit = host.ops->submit_tun](std::stop_token) {
            constexpr std::size_t max_packet = 65536;
            auto scratch = std::make_unique_for_overwrite<std::uint8_t[]>(2 * max_packet);
            std::array<relay::endpoints::OpenVpnPacket, relay::endpoints::openvpn_batch_size> packets;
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
                        if (count) submit(state.get(), std::span(packets).first(count));
                        reader_failed_.store(true, std::memory_order_release);
                        return;
                    }
                    if (!*rd) break;
                    packets[count++] = slot.first(**rd);
                    used += **rd;
                    if (count == packets.size() || used > max_packet) {
                        submit(state.get(), std::span(packets).first(count));
                        count = used = 0;
                    }
                }
                if (count) submit(state.get(), std::span(packets).first(count));
            }
        });
        return {};
    }

    auto OpenVpnServerTunBridge::write_from_peer(std::span<std::uint8_t const> ip_packet) noexcept -> bool {
        if (!tun_ || stop_.load(std::memory_order_acquire) || ip_packet.empty()) return false;
        std::lock_guard lk(write_mu_);
        if (!tun_ || stop_.load(std::memory_order_acquire)) return false;
        return tun_->write_packet(ip_packet).has_value();
    }

    auto OpenVpnServerTunBridge::stop_reader() noexcept -> void {
        stop_.store(true, std::memory_order_release);
        if (tun_) tun_->wake();
        if (reader_.joinable()) reader_.join();
    }

    auto OpenVpnServerTunBridge::close() noexcept -> void {
        stop_reader();
        std::lock_guard lk(write_mu_);
        if (tun_) {
            bool ok = tun_->healthy();
            tun_->close();
            if (!ok || !tun_->drained()) reader_failed_.store(true, std::memory_order_release);
            tun_.reset();
        }
    }

    auto OpenVpnServerTunBridge::healthy() const noexcept -> bool {
        return !reader_failed_.load(std::memory_order_acquire) && (!tun_ || tun_->healthy());
    }
    auto OpenVpnServerTunBridge::drained() const noexcept -> bool {
        return open_drained_.load(std::memory_order_acquire) && (!tun_ || tun_->drained());
    }

    auto OpenVpnServerTunBridge::device_name() const noexcept -> std::string_view {
        return tun_ ? tun_->device_name() : std::string_view{};
    }
}
