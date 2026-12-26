export module cli.tun_resolved;
import std;
import packet.tun_network;

export namespace cli::tun_enabled {
    class TunResolvedLease {
        struct State;
        std::unique_ptr<State> state_;
    public:
        TunResolvedLease();
        ~TunResolvedLease();
        auto start(packet::TunNetworkLease<>& network, std::string_view address) -> bool;
        [[nodiscard]] auto healthy() const noexcept -> bool;
        auto stop() noexcept -> bool;
    };
}
