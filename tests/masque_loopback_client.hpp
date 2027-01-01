#pragma once
namespace masque_loopback {
    namespace h3 = relay::http3_datagrams;
    using Clock = std::chrono::steady_clock;

    inline auto profile(std::string_view name, std::string_view ca, std::string_view authority,
                        std::string_view bearer_file, std::uint16_t key_share, bool hybrid_only,
                        quic::TransportOptions options, tls::Fingerprint fingerprint,
                        std::span<std::array<std::uint8_t, 32> const> pins = {},
                        std::span<std::uint8_t const> spki = {}, bool ip = false)
        -> std::expected<std::unique_ptr<h3::ClientProfile>, std::string> {
        auto block = config::PluginSpec::parse_options(std::format(
            "authority \"{}\"\nauthentication {{ bearer-file \"{}\"; }}\nmode \"{}\"\n",
            authority, std::filesystem::path(bearer_file).generic_string(), ip ? "connect-ip" : "connect-udp"));
        if (!block) return std::unexpected(block.error());
        config::PluginSpec spec{
            .library = "builtin:masque", .protocol = "masque", .structured_options = std::move(*block)
        };
        auto binding = h3::Binding::load(spec, h3::Role::outbound);
        if (!binding) return std::unexpected(binding.error());
        return h3::ClientProfile::load(std::move(*binding), name, ca, authority, key_share, hybrid_only,
            std::move(options), fingerprint, pins, spki);
    }

    inline auto receive_ip(h3::Client<>& client, Clock::time_point deadline)
        -> capy::task<std::optional<h3::Packet>> {
        while (client.ready() && Clock::now() < deadline) {
            client.rx_event().clear();
            if (auto packet = client.try_receive()) co_return std::move(packet);
            auto [ec] = co_await corosio::timeout(client.rx_event().wait(), deadline);
            if (ec) break;
        }
        co_return std::nullopt;
    }

    inline auto open_udp(h3::Client<>& client, std::uint16_t port, Clock::time_point deadline)
        -> capy::task<std::expected<std::int64_t, h3::UdpOpenError>> {
        constexpr std::array<std::uint8_t, 4> loopback{127,0,0,1};
        co_return co_await client.open_udp_stream(4, loopback, port, deadline);
    }

    struct Stop {
        h3::Client<>& client;
        ~Stop() { client.request_stop(); }
    };
}
