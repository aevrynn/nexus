export module cli.proxy_control:format;
import std;
import relay.tun_tcp_resets;
import config;
import cli.dns_transports;
import cli.control_types;
import net.connect_stage;
import platform.ip_address;
import relay;

export namespace cli::run_detail {
    inline auto control_diagnostics(ControlDiagnostics const& info) -> std::string {
        auto [connect, send, receive] = detour_timeouts();
        auto out = std::format("authorized={} unauthorized={} expired={} reply-failed={} "
                               "dns-detour-connect-timeouts={} dns-detour-send-timeouts={} dns-detour-receive-timeouts={}",
                               info.authorized, info.unauthorized, info.expired, info.reply_failed, connect, send, receive);
        auto stages = detour_connect_timeouts();
        for (std::size_t i = 0; i < stages.size(); ++i)
            std::format_to(std::back_inserter(out), " dns-detour-connect-{}-timeouts={}", net::connect_stage_names[i], stages[i]);
        auto resets = relay::tun_tcp_reset_counts();
        for (std::size_t i = 0; i < resets.size(); ++i)
            std::format_to(std::back_inserter(out), " tun-tcp-{}-resets={}", relay::tcp_reset_reason_names[i], resets[i]);
        out.push_back('\n');
        return out;
    }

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
