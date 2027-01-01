module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_secure_stream.h>
export module plugin.shadowtls;
import std;
import plugin.shadowtls.config;
import plugin.shadowtls.hello;
import plugin.shadowtls.records;
import plugin.shadowtls.replay;
import plugin.shadowtls.session;

namespace shadowtls {
    namespace {
        auto prepare(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options,
                     void* listeners) noexcept -> void* try {
            auto* api = nx_host_keys(host);
            if (!api || !nx_options_valid(options) || (role != NX_OUTBOUND && role != NX_INBOUND)) return nullptr;
            if (role == NX_INBOUND && !listeners) return nullptr;
            auto config = std::make_unique<Configuration>(
                *api, static_cast<ReplayWindow::Registry*>(listeners), role == NX_OUTBOUND);
            auto result = config->parse(*options);
            if (!result) {
                auto field = result.error();
                nx_options_error_at(options, {field.data(), field.size()});
                return nullptr;
            }
            return config.release();
        } catch (...) { return nullptr; }

        auto session(void* ptr) noexcept -> Session& { return *static_cast<Session*>(ptr); }

        constexpr nx_resource_v1 resources{
            .version = NX_RESOURCE_ABI, .size = sizeof(nx_resource_v1), .scope = NX_RESOURCE_LISTENERS,
            .create = []() noexcept -> void* { try { return new ReplayWindow::Registry; } catch (...) { return nullptr; } },
            .destroy = [](void* group) noexcept { delete static_cast<ReplayWindow::Registry*>(group); }
        };

        constexpr nx_exchange_v1 exchange{
            .version = NX_EXCHANGE_ABI, .size = sizeof(nx_exchange_v1),
            .inbound_timeout_ms = 15000, .read_capacity = 16640,
            .prepare = prepare,
            .client_hello = [](void* state, Byte* data, std::size_t size, Byte* id, nx_exchange_frame* wire) noexcept {
                try { return session(state).client_hello({data, size}, {id, 32}, *wire); }
                catch (...) { return -1; }
            },
            .verified = [](void* state, Byte const* unread, std::size_t size) noexcept {
                try { return session(state).verified({unread, size}); }
                catch (...) { return -1; }
            },
            .probe = [](void* state, Byte const* bytes, std::size_t size, nx_exchange_plan* plan) noexcept {
                try { return session(state).probe({bytes, size}, *plan); }
                catch (...) { return -1; }
            },
            .allow = [](void const* state, nx_ip_address const* address) noexcept -> int {
                return static_cast<Session const*>(state)->allowed(*address);
            },
            .transfer = [](void* state, std::uint32_t sender, Byte const* bytes, std::size_t size,
                           std::size_t* used, nx_exchange_frame* out) noexcept {
                try { return session(state).transfer(sender, {bytes, size}, *used, *out); }
                catch (...) { return -1; }
            }
        };

        constexpr nx_stream_v1 stream{
            .version = NX_STREAM_ABI, .size = sizeof(nx_stream_v1),
            .headroom = overhead, .tailroom = alert_size - overhead,
            .encode_block = [](void* state, nx_buffer* block, int final) noexcept -> int {
                if (!nx_buffer_valid(block) || block->offset != overhead) return -1;
                Input data{block->base + block->offset, block->length};
                std::size_t written = 0;
                auto rc = session(state).encode(data, {block->base, block->capacity}, written, final != 0);
                if (rc != NX_READY) return rc;
                block->offset = 0;
                block->length = written;
                return NX_READY;
            },
            .encode_into = [](void* state, Byte const* input, std::size_t size, Byte* output,
                              std::size_t capacity, std::size_t* written, int final) noexcept {
                try { return session(state).encode({input, size}, {output, capacity}, *written, final != 0); }
                catch (...) { return -1; }
            }
        };
    }
}

NX_PLUGIN_ENTRY(shadowtls) {
    static constexpr nx_extension extension{NX_EXCHANGE_EXTENSION, &shadowtls::exchange};
    static constexpr nx_protocol_v4 protocol{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_KDL_OPTIONS,
        .release = [](void* state) noexcept { delete static_cast<shadowtls::Configuration*>(state); },
        .open = [](void const* config) noexcept -> void* {
            try { return new shadowtls::Session(*static_cast<shadowtls::Configuration const*>(config)); } catch (...) { return nullptr; }
        },
        .close = [](void* state) noexcept { delete static_cast<shadowtls::Session*>(state); },
        .decode = [](void* state, nx_io* io, int final) noexcept {
            try { return shadowtls::session(state).decode(*io, final != 0); }
            catch (...) { return -1; }
        },
        .principal = [](void* state, std::size_t* length) noexcept -> char const* {
            auto name = shadowtls::session(state).principal();
            *length = name.size();
            return name.data();
        },
        .handshake_capacity = shadowtls::prefix_limit,
        .stream = &shadowtls::stream,
        .resource = &shadowtls::resources,
        .extensions = &extension, .extension_count = 1, .name = "shadowtls"
    };
    return &protocol;
}
