module dns.fakeip_request;
import std;
import dns.fakeip;
import dns.fakeip_registry;
import dns.fakeip_target;
import dns.fakeip_shared;
import net.datagram_frame;

namespace dns {
    namespace {
        template<class Result, class Acquire>
        auto translate_request(net::ProxyAddress const& request, Acquire acquire)
            -> std::expected<Result, FakeIpRegistryError> {
            if (!request.port || !net::valid_proxy_address(request))
                return std::unexpected(FakeIpRegistryError::invalid);
            if (request.family == net::ProxyAddressFamily::domain) return Result{request, {}};
            auto target = acquire(net::address_view(request).bytes);
            if (!target) return std::unexpected(target.error());
            if (!*target) return Result{request, {}};
            auto const& domain = (*target)->mapping().domain;
            net::ProxyAddress converted;
            if (!net::AddressView{net::ProxyAddressFamily::domain,
                    {reinterpret_cast<std::uint8_t const*>(domain.data()), domain.size()}, request.port}.store(converted))
                return std::unexpected(FakeIpRegistryError::invalid);
            return Result{converted, std::move(*target)};
        }
    }

    auto acquire_fakeip_target(FakeIpRegistry& registry, std::span<std::uint8_t const> address,
        std::uint64_t view, std::chrono::steady_clock::time_point now)
        -> std::expected<std::unique_ptr<FakeIpTarget>, FakeIpRegistryError> {
        auto key = fakeip_ipv4_key(address);
        if (!key) return std::unique_ptr<FakeIpTarget>{};
        return registry.acquire(*key, view, now);
    }

    auto acquire_fakeip_target(FakeIpShared& registry, std::span<std::uint8_t const> address,
        std::uint64_t view) -> std::expected<std::unique_ptr<FakeIpShared::Target>, FakeIpRegistryError> {
        if (!registry.sealed()) return std::unexpected(FakeIpRegistryError::unsealed);
        return registry.acquire(address, view);
    }

    auto translate_fakeip_request(FakeIpRegistry& registry, net::ProxyAddress const& request,
        std::uint64_t view, std::chrono::steady_clock::time_point now)
        -> std::expected<FakeIpRequest, FakeIpRegistryError> {
        return translate_request<FakeIpRequest>(request,
            [&](auto address) { return acquire_fakeip_target(registry, address, view, now); });
    }

    auto translate_fakeip_request(FakeIpShared& registry, net::ProxyAddress const& request,
        std::uint64_t view) -> std::expected<SharedFakeIpRequest, FakeIpRegistryError> {
        return translate_request<SharedFakeIpRequest>(request,
            [&](auto address) { return acquire_fakeip_target(registry, address, view); });
    }

    auto validate_fakeip_resolution(FakeIpRegistry const& registry, std::span<std::uint8_t const> address)
        -> std::expected<void, FakeIpRegistryError> {
        if (address.size() != 4 && address.size() != 16) return std::unexpected(FakeIpRegistryError::invalid);
        auto key = fakeip_ipv4_key(address);
        if (key && registry.contains(*key)) return std::unexpected(FakeIpRegistryError::unknown);
        return {};
    }

    auto validate_fakeip_resolution(FakeIpShared const& registry, std::span<std::uint8_t const> address)
        -> std::expected<void, FakeIpRegistryError> {
        auto inside = registry.contains(address);
        if (!inside) return std::unexpected(inside.error());
        if (*inside) return std::unexpected(FakeIpRegistryError::unknown);
        return {};
    }
}
