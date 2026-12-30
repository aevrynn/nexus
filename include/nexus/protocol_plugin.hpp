#pragma once
#include "protocol_plugin.h"
#include <memory>
#include <span>

namespace nexus::plugin {
using bytes = std::span<uint8_t>;
using input = std::span<const uint8_t>;

class request_codec {
    nx_request_v1 const* api_ = nullptr;
public:
    constexpr request_codec() noexcept = default;
    explicit constexpr request_codec(nx_request_v1 const* api) noexcept : api_(api) {}
    [[nodiscard]] constexpr auto valid() const noexcept -> bool {
        return api_ && api_->version == NX_REQUEST_ABI &&
            api_->size >= sizeof(nx_request_v1) && api_->name &&
            api_->key_bytes != 0 && api_->key_bytes <= api_->max_header &&
            api_->max_header != 0 && api_->derive && api_->write && api_->read;
    }
    [[nodiscard]] constexpr auto key_bytes() const noexcept -> size_t {
        return valid() ? api_->key_bytes : 0;
    }
    [[nodiscard]] constexpr auto max_header() const noexcept -> size_t {
        return valid() ? api_->max_header : 0;
    }
    [[nodiscard]] auto derive(nx_sha224 digest, input password, bytes key) const noexcept -> int {
        if (!valid() || key.size() < api_->key_bytes)
            return NX_REQUEST_BAD_KEY;
        return api_->derive(digest, password.data(), password.size(), key.data());
    }
    [[nodiscard]] auto write(input key, nx_destination const& destination, bytes output,
                             size_t& used) const noexcept -> int {
        if (!valid() || key.size() != api_->key_bytes)
            return NX_REQUEST_BAD_KEY;
        return api_->write(key.data(), &destination, output.data(), output.size(), &used);
    }
    [[nodiscard]] auto read(input input_bytes, nx_destination& destination,
                            input& key, size_t& used) const noexcept -> int {
        if (!valid()) return NX_REQUEST_BAD_FRAME;
        auto const* key_ptr = static_cast<uint8_t const*>(nullptr);
        auto result = api_->read(input_bytes.data(), input_bytes.size(), &destination,
                                 &key_ptr, &used);
        if (!key_ptr || key_ptr < input_bytes.data() ||
            static_cast<size_t>(key_ptr - input_bytes.data()) > input_bytes.size()) {
            key = input{};
        } else {
            key = input_bytes.subspan(static_cast<size_t>(key_ptr - input_bytes.data()));
        }
        return result;
    }
};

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
        if (api && api->version == NX_CRYPTO_ABI &&
            api->size >= offsetof(nx_crypto_v1, destroy) + sizeof(api->destroy) &&
            api->create && api->destroy)
            return key(api->create(algorithm, secret.data(), secret.size()), api->destroy);
    }
    return key(nullptr, +[](nx_aead*) {});
}

[[nodiscard]] constexpr nx_protocol_v3 descriptor(uint32_t capabilities) noexcept {
    nx_protocol_v3 api{};
    api.version = NX_PROTOCOL_ABI;
    api.size = sizeof(api);
    api.capabilities = capabilities;
    return api;
}
}
