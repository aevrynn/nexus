#pragma once

extern "C" auto nx_builtin_trojan() -> nx_protocol_v4 const*;

// The test host uses only the static plugin's public roles. It also supplies
// deliberately chosen password digests for byte-for-byte request vectors.
namespace trojan {
    using Address = net::ProxyAddress;
    using Family = net::ProxyAddressFamily;
    using Key = std::array<std::uint8_t, 56>;
    using Header = std::array<std::uint8_t, 320>;
    using Handle = std::unique_ptr<void, void (*)(void*)>;
    enum class Command : std::uint8_t { tcp = NX_TCP, udp = NX_UDP };

    inline auto packet_transport() -> net::PacketTransport {
        auto api = nx_builtin_trojan();
        constexpr auto required = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS;
        if (!api || (api->capabilities & required) != required) return {};
        auto flags = api->capabilities;
        return {net::PacketTransportKind::framed,
                {flags & NX_SOCKS_ADDRESS ? net::AddressWire::socks : net::AddressWire::uot,
                 false, (flags & NX_TRAILING_CRLF) != 0}, false};
    }

    inline auto target(Command command, Address const& address) -> nx_destination {
        nx_destination result{};
        result.network = std::to_underlying(command);
        result.family = address.family == Family::ipv4 ? 4 : address.family == Family::ipv6 ? 6 : 0;
        result.port = address.port;
        result.length = address.length;
        std::copy_n(address.bytes.begin(), address.length, result.host);
        return result;
    }

    struct Outbound {
        nx_setup_v2 const* setup;
        Handle configuration;

        static auto create(nx_passwords_v1 const* passwords) -> std::optional<Outbound> {
            auto api = nx_builtin_trojan();
            auto setup = nx_protocol_setup(api);
            if (!nx_setup_role_valid(api, setup) || setup->words != 1 ||
                !(setup->requirements & NX_SETUP_TLS) || !(setup->requirements & NX_SETUP_PASSWORD)) return {};
            nx_options_v1 options{.version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1), .passwords = passwords};
            Handle config{setup->prepare(nullptr, &options), api->release};
            if (!config) return {};
            return Outbound{setup, std::move(config)};
        }

        auto write(this Outbound const& self, nx_destination const& destination,
                   std::span<std::uint8_t> output) -> std::size_t {
            std::uint64_t scratch{};
            std::size_t count{};
            auto step = [&] {
                return self.setup->step(self.configuration.get(), &scratch, &destination, output.data(),
                                        output.size(), 0, &count);
            };
            if (step() != NX_WRITE || count < sizeof(Key) || count > sizeof(Header) || count > output.size()) return 0;
            auto written = count;
            if (step() != NX_READY || count || step() >= 0) return 0;
            return written;
        }
    };

    struct Listener {
        nx_admission_v2 const* admission;
        Handle state;

        static auto create(nx_host_v1 const& host, nx_admission_config const& settings)
            -> std::expected<Listener, int> {
            auto api = nx_protocol_admission(nx_builtin_trojan());
            if (!nx_admission_valid(api) || api->words != 1 || api->max_header != sizeof(Header))
                return std::unexpected(NX_ADMISSION_REJECT);
            void* state = nullptr;
            auto result = api->prepare(&host, &settings, &state);
            if (result != NX_READY) return std::unexpected(result);
            if (!state) return std::unexpected(NX_ADMISSION_REJECT);
            return Listener{api, Handle{state, api->destroy}};
        }

        auto step(this Listener const& self, std::uint64_t& scratch, std::span<std::uint8_t const> bytes,
                  std::size_t received, nx_admission_result& result, bool eof = false, std::string_view alpn = {})
            -> int {
            return self.admission->step(self.state.get(), &scratch, bytes.data(), bytes.size(),
                                        received, eof, {alpn.data(), alpn.size()}, &result);
        }
    };
}
