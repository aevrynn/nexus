export module cli.proxy_control:format;
import std;
import config;
import platform.ip_address;
import relay;

export namespace cli::run_detail {
    template<class... Args>
    inline auto append_control(std::string& out, std::format_string<Args...> fmt, Args&&... args) -> void {
        std::format_to(std::back_inserter(out), fmt, std::forward<Args>(args)...);
    }

    inline auto control_path(relay::ConnectPath path) noexcept -> std::string_view {
        switch (path) {
        case relay::ConnectPath::dialing: return "dialing"; case relay::ConnectPath::direct: return "direct";
        case relay::ConnectPath::tunnel: return "tunnel"; case relay::ConnectPath::datagrams: return "datagrams";
        }
        return {};
    }

    inline auto control_endpoint(auto const& endpoint) -> std::string {
        if (endpoint.family == 6) {
            std::array<std::uint8_t, 16> v6{};
            std::copy_n(endpoint.address.begin(), 16, v6.begin());
            return std::format("[{}]:{}", platform::format_ipv6(v6), endpoint.port);
        }
        std::array<std::uint8_t, 4> v4{};
        std::copy_n(endpoint.address.begin(), 4, v4.begin());
        return std::format("{}:{}", platform::format_ipv4(v4), endpoint.port);
    }

    inline auto control_group_mode(config::OutboundGroupMode mode) noexcept -> std::string_view {
        switch (mode) {
        case config::OutboundGroupMode::select: return "selector"; case config::OutboundGroupMode::fallback: return "fallback";
        case config::OutboundGroupMode::url_test: return "url-test"; case config::OutboundGroupMode::load_balance: return "load-balance";
        }
        std::unreachable();
    }
}
