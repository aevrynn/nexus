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
        if (!valid() || !digest || key.size() < api_->key_bytes)
            return NX_REQUEST_BAD_KEY;
        return api_->derive(digest, password.data(), password.size(), key.data());
    }
    [[nodiscard]] auto write(input key, nx_destination const& destination, bytes output,
                             size_t& used) const noexcept -> int {
        used = 0;
        if (!valid() || key.size() != api_->key_bytes) return NX_REQUEST_BAD_KEY;
        size_t count = 0;
        int rc = api_->write(key.data(), &destination, output.data(), output.size(), &count);
        if (rc < 0) return rc;
        if (rc != NX_READY || count < api_->key_bytes || count > output.size() ||
            count > api_->max_header) return NX_REQUEST_BAD_FRAME;
        used = count;
        return NX_READY;
    }
    [[nodiscard]] auto read(input input_bytes, nx_destination& destination,
                            input& key, size_t& used) const noexcept -> int {
        key = {};
        used = 0;
        if (!valid()) return NX_REQUEST_BAD_FRAME;
        uint8_t const* ptr = nullptr;
        size_t count = 0;
        int rc = api_->read(input_bytes.data(), input_bytes.size(), &destination, &ptr, &count);
        if (rc < 0 || (rc == NX_READ && input_bytes.size() < api_->max_header)) return rc;
        if (rc != NX_READY || !ptr || count < api_->key_bytes ||
            count > input_bytes.size() || count > api_->max_header) return NX_REQUEST_BAD_FRAME;
        auto const start = reinterpret_cast<uintptr_t>(input_bytes.data());
        auto const address = reinterpret_cast<uintptr_t>(ptr);
        if (address < start || address - start > count - api_->key_bytes) return NX_REQUEST_BAD_FRAME;
        key = input_bytes.subspan(address - start, api_->key_bytes);
        used = count;
        return NX_READY;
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
        if (nx_crypto_v1_has_keys(api))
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
