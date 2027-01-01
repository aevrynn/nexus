#pragma once
#include "protocol_plugin.h"
#include <memory>
#include <span>

namespace nexus::plugin {
using bytes = std::span<uint8_t>;
using input = std::span<const uint8_t>;

// Resolve a typed extension only once when binding the profile. The supplied
// validator defines the mandatory prefix, including every required callback.
template<class Table>
[[nodiscard]] inline auto extension(nx_protocol_v4 const* api, char const* name, uint32_t version,
                                    int (*valid)(Table const*)) noexcept -> Table const* {
    auto* table = static_cast<Table const*>(nx_protocol_extension(api, name, version));
    return table && valid && valid(table) ? table : nullptr;
}

// A view is valid only during the host callback that supplied the block.
class buffer {
    nx_buffer& block;
    static bytes view(uint8_t* ptr, size_t n) noexcept {
        return ptr ? bytes{ptr, n} : bytes{};
    }
public:
    explicit buffer(nx_buffer& b) noexcept : block(b) {}
    [[nodiscard]] bool valid() const noexcept { return nx_buffer_valid(&block); }
    [[nodiscard]] bytes data() const noexcept { return view(nx_buffer_data(&block), block.length); }
    [[nodiscard]] bytes prepend(size_t n) noexcept { return view(nx_buffer_prepend(&block, n), n); }
    [[nodiscard]] bytes append(size_t n) noexcept { return view(nx_buffer_append(&block, n), n); }
    [[nodiscard]] bool consume(size_t n) noexcept { return nx_buffer_consume(&block, n); }
    [[nodiscard]] bool trim(size_t n) noexcept { return nx_buffer_trim(&block, n); }
};

// Keep the key within the lifetime of its host configuration.
using key = std::unique_ptr<nx_aead, void (*)(nx_aead*)>;
[[nodiscard]] inline key make_key(const nx_host_v1* host, uint32_t algorithm, input secret) noexcept {
    if (host && host->version == NX_HOST_ABI &&
        host->size >= offsetof(nx_host_v1, crypto) + sizeof(host->crypto)) {
        const auto* api = host->crypto;
        if (nx_crypto_v1_has_keys(api))
            return key(api->create(algorithm, secret.data(), secret.size()), api->destroy);
    }
    return key(nullptr, +[](nx_aead*) {});
}

[[nodiscard]] constexpr nx_protocol_v4 descriptor(const char *name, uint32_t capabilities) noexcept {
    nx_protocol_v4 api{};
    api.version = NX_PROTOCOL_ABI;
    api.size = sizeof(api);
    api.capabilities = capabilities;
    api.name = name;
    return api;
}
}
