// Non-TLS TCP proxy outbound implementation (SOCKS5 and plain HTTP CONNECT).
module relay;
import :tcp_proxy_impl;
import std;
import capy;
import config;

namespace relay {
    auto validate_plugin_transport(config::TcpProxyOutbound const& cfg) -> std::expected<void, std::string> {
        if (cfg.tls) return std::unexpected("TCP proxy TLS is unavailable in this build");
        return {};
    }

    namespace tcp_proxy_detail {
        struct NoTlsOps {
            using Profile = std::monostate;
            static constexpr bool supported = false;
            struct State {};

            static auto load(config::TcpProxyOutbound const&, bool) -> std::expected<Profile, std::string> {
                return std::unexpected("TCP proxy TLS is unavailable in this build");
            }
            static auto active(State const&) noexcept -> bool { return false; }
            static auto cancel(State&) noexcept -> bool { return false; }
            static auto send(State&, std::span<std::uint8_t const>) -> capy::task<bool> {
                co_return false;
            }
            static auto read(State&, std::span<std::uint8_t>)
                -> capy::task<std::expected<std::size_t, std::string>> {
                co_return std::unexpected("HTTP CONNECT TLS stream read failed");
            }
            static auto close_output(State&) -> capy::task<bool> { co_return false; }
        };
    }

    auto Server::add_tcp_proxy(config::TcpProxyOutbound const& config) -> std::expected<std::size_t, std::string> {
        bool busy = !can_mutate_outbounds();
        return tcp_proxy_detail::add_tcp_proxy_impl<tcp_proxy_detail::NoTlsOps>(
            config, outbounds, dns_routing, max_bootstrap_index, busy);
    }
}
