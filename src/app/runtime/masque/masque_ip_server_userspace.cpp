module cli.masque_ip_server;
import std;
import proxy.v5;
import config;
import functional;
import relay.http3_datagrams.network;

namespace cli::masque_enabled {
    namespace {
        using namespace relay::http3_datagrams;
        auto ip_checksum(std::span<std::uint8_t const> data) noexcept -> std::uint16_t {
            std::uint32_t sum = 0;
            for (std::size_t i = 0; i + 1 < data.size(); i += 2)
                sum += static_cast<std::uint32_t>((data[i] << 8u) | data[i + 1]);
            if (data.size() & 1u) sum += static_cast<std::uint32_t>(data.back() << 8u);
            while (sum >> 16u) sum = (sum & 0xffffu) + (sum >> 16u);
            return static_cast<std::uint16_t>(~sum);
        }

        auto try_icmpv4_echo_reply(std::span<std::uint8_t const> pkt,
            Network const& network) -> std::optional<std::vector<std::uint8_t>> {
            if (pkt.size() < 28 || (pkt[0] >> 4u) != 4) return std::nullopt;
            std::size_t ihl = static_cast<std::size_t>(pkt[0] & 0x0fu) * 4u;
            if (ihl < 20 || pkt.size() < ihl + 8 || pkt[9] != 1) return std::nullopt;
            if (pkt[ihl] != 8 || pkt[ihl + 1] != 0) return std::nullopt; // ICMP Echo Request
            bool for_server = network.addresses.empty() || std::ranges::any_of(network.addresses, [&](auto const& s) {
                return s.address.family == 4 && std::ranges::equal(std::span(s.address.bytes).first(4), pkt.subspan(16, 4));
            });
            if (!for_server) return std::nullopt;
            std::vector<std::uint8_t> reply(pkt.begin(), pkt.end());
            for (std::size_t i = 0; i < 4; ++i) std::swap(reply[12 + i], reply[16 + i]);
            reply[8] = 64; // TTL
            reply[10] = reply[11] = 0;
            auto hsum = ip_checksum(std::span(reply).first(ihl));
            reply[10] = static_cast<std::uint8_t>(hsum >> 8u);
            reply[11] = static_cast<std::uint8_t>(hsum & 0xffu);
            reply[ihl] = 0; // ICMP Echo Reply
            reply[ihl + 2] = reply[ihl + 3] = 0;
            auto isum = ip_checksum(std::span(reply).subspan(ihl));
            reply[ihl + 2] = static_cast<std::uint8_t>(isum >> 8u);
            reply[ihl + 3] = static_cast<std::uint8_t>(isum & 0xffu);
            return reply;
        }

        class UserspaceIpServerPort {
            Network network_;
            std::deque<std::vector<std::uint8_t>> rx_queue_;
            std::shared_ptr<MasqueUserspacePortHooks> hooks_;
            bool open_ = false;
            static constexpr std::size_t max_queue_ = 64;

        public:
            explicit UserspaceIpServerPort(std::shared_ptr<MasqueUserspacePortHooks> hooks)
                : hooks_(std::move(hooks)) {}
            ~UserspaceIpServerPort() { close(); }

            auto open(Network const& network) -> bool {
                if (open_) return false;
                network_ = network;
                open_ = true;
                if (hooks_) hooks_->leases_acquired.fetch_add(1, std::memory_order_relaxed);
                return true;
            }

            auto close() noexcept -> void {
                if (!open_) return;
                open_ = false;
                rx_queue_.clear();
                if (hooks_) {
                    try {
                        std::lock_guard lock(hooks_->mu);
                        hooks_->leases_released.fetch_add(1, std::memory_order_release);
                    } catch (...) {
                        hooks_->leases_released.fetch_add(1, std::memory_order_release);
                    }
                    hooks_->cv.notify_all();
                }
            }

            auto healthy() const noexcept -> bool { return true; }

            auto read(std::span<std::uint8_t> bytes) noexcept -> std::optional<std::size_t> {
                if (!open_) return std::nullopt;
                if (rx_queue_.empty()) return std::size_t{0};
                auto& front = rx_queue_.front();
                if (front.size() > bytes.size()) return std::nullopt;
                std::size_t n = front.size();
                std::ranges::copy(front, bytes.begin());
                rx_queue_.pop_front();
                if (hooks_) hooks_->packets_out.fetch_add(1, std::memory_order_relaxed);
                return n;
            }

            auto write(std::span<std::uint8_t const> bytes) noexcept -> Write {
                if (!open_) return Write::failed;
                if (rx_queue_.size() == max_queue_) return Write::blocked;
                if (hooks_) hooks_->packets_in.fetch_add(1, std::memory_order_relaxed);
                try {
                    auto enqueue = [&](std::span<std::uint8_t const> reply) {
                        if (rx_queue_.size() < max_queue_ && !reply.empty() && reply.size() <= network_.mtu)
                            rx_queue_.emplace_back(reply.begin(), reply.end());
                    };
                    bool handled = false;
                    if (hooks_) {
                        std::lock_guard lock(hooks_->mu);
                        if (hooks_->on_packet) {
                            hooks_->on_packet(bytes, functional::function_ref<void(std::span<std::uint8_t const>)>{enqueue});
                            handled = true;
                        }
                    }
                    if (!handled) {
                        if (auto reply = try_icmpv4_echo_reply(bytes, network_))
                            rx_queue_.push_back(std::move(*reply));
                    }
                    return Write::sent;
                } catch (...) {
                    return Write::failed;
                }
            }

            auto device_name() const -> std::string { return {}; }
            auto set_wake(void(*)(void*) noexcept, void*) noexcept -> void {}
        };
    }

    auto make_userspace_ip_server_port(config::Http3ServerEndpoint const&,
        std::shared_ptr<MasqueUserspacePortHooks> hooks) -> std::expected<Device, std::string> {
        return pro::make_proxy<DeviceFacade, UserspaceIpServerPort>(std::move(hooks));
    }

    auto make_endpoint_ip_server_port(config::Http3ServerEndpoint const& ep,
        std::shared_ptr<MasqueUserspacePortHooks> hooks) -> std::expected<Device, std::string> {
        if (ep.l3.system) return make_system_endpoint_ip_server_port(ep);
        return make_userspace_ip_server_port(ep, std::move(hooks));
    }
}
