export module cli.http3_listener_ip;
import std;
import config;
import functional;
import relay.http3_datagrams.network;

export namespace cli::quic_application {
    struct Http3UserspacePortHooks {
        using ReplyFn = functional::function_ref<void(std::span<std::uint8_t const>)>;
        using PacketFn = functional::move_only_function<void(std::span<std::uint8_t const>, ReplyFn)>;
        std::mutex mu;
        std::condition_variable cv;
        PacketFn on_packet;
        std::atomic<std::uint64_t> packets_in{0};
        std::atomic<std::uint64_t> packets_out{0};
        std::atomic<std::uint64_t> leases_acquired{0};
        std::atomic<std::uint64_t> leases_released{0};
    };

    auto make_ip_server_port(std::string const&,
                             std::uint16_t mtu = 1280) ->
        std::expected<relay::http3_datagrams::Device, std::string>;
    auto make_system_endpoint_ip_server_port(config::Http3ServerEndpoint const&) ->
        std::expected<relay::http3_datagrams::Device, std::string>;
    auto make_userspace_ip_server_port(config::Http3ServerEndpoint const&,
        std::shared_ptr<Http3UserspacePortHooks> hooks = {}) ->
        std::expected<relay::http3_datagrams::Device, std::string>;
    auto make_endpoint_ip_server_port(config::Http3ServerEndpoint const&,
        std::shared_ptr<Http3UserspacePortHooks> hooks = {}) ->
        std::expected<relay::http3_datagrams::Device, std::string>;
}
