// Adapt protocol-specific configuration once. The system TUN host owns only
// a restartable session factory and sees no protocol configuration or keys.
export module relay.endpoint_factory;
import std;
import functional;
import config;
import relay;

export namespace relay::endpoints {
    using RawFactory = functional::move_only_function<std::expected<RawL3Session, std::string>(RawL3Callbacks)>;

    auto raw_factory(config::NamedEndpoint const& ep) -> RawFactory {
        if (!ep.is_system()) return {};
        return std::visit([](auto const& cfg) -> RawFactory {
            using T = std::remove_cvref_t<decltype(cfg)>;
            if constexpr (std::same_as<T, config::WireGuardEndpoint>) {
                return [cfg](RawL3Callbacks callbacks) {
                    return make_wireguard_raw_l3(cfg, std::move(callbacks));
                };
            } else if constexpr (std::same_as<T, config::OpenVpnClientEndpoint> ||
                                 std::same_as<T, config::OpenConnectEndpoint>) {
                return [cfg](RawL3Callbacks callbacks) {
                    constexpr auto system_generation = std::numeric_limits<std::uint64_t>::max();
                    if constexpr (std::same_as<T, config::OpenVpnClientEndpoint>)
                        return make_openvpn_raw_l3(cfg, system_generation, std::move(callbacks));
                    else
                        return make_openconnect_raw_l3(cfg, system_generation, std::move(callbacks));
                };
            } else return {};
        }, ep.config);
    }
}
