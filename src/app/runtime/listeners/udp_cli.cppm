export module cli.udp;
import std;
import config;
import corosio;
import cli.dns_transports;
import relay;
import rules;

export namespace cli {
    // The TCP-only build still diagnoses explicitly requested datagram sockets.
    class UdpRuntime {
    public:
        UdpRuntime()=default;
        auto stage_admission(UdpRuntime const*,std::uint64_t) noexcept -> void {}
        auto publish_admission() noexcept -> void {}
        auto set_dynamic_users(std::shared_ptr<relay::ListenerUserDirectory>) noexcept -> void {}
        [[nodiscard]] auto has_listeners() const noexcept -> bool {return false;}
        [[nodiscard]] auto uses_shared_context() const noexcept -> bool {return false;}
        [[nodiscard]] auto idle() const noexcept -> bool {return true;}
        [[nodiscard]] auto drained() const noexcept -> bool {return true;}
        UdpRuntime(UdpRuntime const&)=delete;
        auto operator=(UdpRuntime const&) -> UdpRuntime& = delete;
        auto resize(std::size_t) -> void {}
        auto remember(std::size_t,std::unique_ptr<relay::ListenerKeys>) -> void {}
        [[nodiscard]] auto configure(config::Config const& configuration,
            std::span<rules::ProgramRule const> = {},relay::Server* = nullptr,std::span<relay::Server* const> = {},
            std::span<DnsProtection const> = {},relay::SharedWorkerPool* = nullptr) -> std::expected<void,std::string> {
            if ((!configuration.ordered_tcp || configuration.ordered_tcp->udp) && std::ranges::any_of(configuration.inbounds,[](auto const& inbound) {
                return inbound.native_listener();
            })) {
                return std::unexpected("native UDP listeners are unavailable in this build");
            }
            return {};
        }
        [[nodiscard]] auto bind_shared_dns(relay::SharedDnsGeneration&,std::size_t,std::size_t) -> bool { return true; }
        [[nodiscard]] auto start() -> std::expected<void,std::string> { return {}; }
        [[nodiscard]] auto healthy() const noexcept -> bool { return true; }
        [[nodiscard]] auto failed() const noexcept -> bool { return false; }
        [[nodiscard]] auto wait(std::chrono::milliseconds value) const noexcept -> std::chrono::milliseconds { return value; }
        auto poll(std::chrono::milliseconds = std::chrono::milliseconds(1)) -> void {}
        [[nodiscard]] auto stop() noexcept -> bool { return true; }
        [[nodiscard]] auto prepare_retention_slot(std::size_t) -> bool { return true; }
        auto retain_dns_owner(std::unique_ptr<relay::SharedDnsGeneration>) noexcept -> void {}
        auto retain_server_owner(std::unique_ptr<relay::Server>) noexcept -> void {}
        [[nodiscard]] static auto has_retained_shared_context(corosio::io_context const*) noexcept -> bool { return false; }
    };
}
