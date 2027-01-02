export module dns.fakeip_request;
import std;
import dns.fakeip_registry;
import dns.fakeip_target;
import dns.fakeip_shared;
import net.datagram_frame;

export namespace dns {
    struct FakeIpRequest {
        net::ProxyAddress request;
        // Null for an ordinary destination. Registry must outlive this handle;
        // release after all connection activity, on the registry executor.
        std::unique_ptr<FakeIpTarget> target;
    };

    struct SharedFakeIpRequest {
        net::ProxyAddress request;
        std::unique_ptr<FakeIpShared::Target> target;
    };

    [[nodiscard]] auto acquire_fakeip_target(FakeIpRegistry& registry, std::span<std::uint8_t const> address,
        std::uint64_t view, std::chrono::steady_clock::time_point now)
        -> std::expected<std::unique_ptr<FakeIpTarget>, FakeIpRegistryError>;

    [[nodiscard]] auto acquire_fakeip_target(FakeIpShared& registry, std::span<std::uint8_t const> address,
        std::uint64_t view) -> std::expected<std::unique_ptr<FakeIpShared::Target>, FakeIpRegistryError>;

    // Converts IPv4 and IPv4-mapped IPv6 FakeIPs to their domain before route
    // preflight and resolution. Ordinary addresses and domains pass through.
    [[nodiscard]] auto translate_fakeip_request(FakeIpRegistry& registry, net::ProxyAddress const& request,
        std::uint64_t view, std::chrono::steady_clock::time_point now)
        -> std::expected<FakeIpRequest, FakeIpRegistryError>;

    [[nodiscard]] auto translate_fakeip_request(FakeIpShared& registry, net::ProxyAddress const& request,
        std::uint64_t view) -> std::expected<SharedFakeIpRequest, FakeIpRegistryError>;

    // Reject every resolved address in a registered FakeIP range, including
    // mapped IPv4, before it is considered for a network connection.
    [[nodiscard]] auto validate_fakeip_resolution(FakeIpRegistry const& registry,
        std::span<std::uint8_t const> address) -> std::expected<void, FakeIpRegistryError>;
    [[nodiscard]] auto validate_fakeip_resolution(FakeIpShared const& registry,
        std::span<std::uint8_t const> address) -> std::expected<void, FakeIpRegistryError>;
}
