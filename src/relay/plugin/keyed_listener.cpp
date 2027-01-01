module;
#include "../../../include/nexus/protocol_listener.h"
#include "../../../include/nexus/protocol_packet_stream.h"
module relay.keyed_listener;
import std;
import config;
import relay;
import relay.plugin;
import relay.module_loader;

namespace relay::plugin {
    auto ListenerBinding::load(config::PluginSpec const& spec) -> std::expected<ListenerBinding, std::string> {
        if (!spec.host || spec.host->key_files.size() != 1 || spec.structured_options || spec.options.empty() ||
            !spec.host->outbound.empty() || !spec.host->password_file.empty() || spec.host->tls ||
            spec.host->quic || spec.host->server)
            return std::unexpected("credential listener requires one host-key-file and scalar options");
        auto descriptor = plugin_descriptor(spec.library, spec.protocol, NX_INBOUND);
        if (!descriptor) return std::unexpected(std::move(descriptor.error()));
        auto const* keyed = nx_protocol_keyed(*descriptor);
        auto const* listener = nx_protocol_listener(*descriptor);
        if (!nx_keyed_valid(keyed) || !keyed->prepare || (listener && !nx_listener_valid(listener)))
            return std::unexpected("invalid credential listener ABI");
        if (spec.native_datagrams && (!(keyed->modes & NX_PACKET_NATIVE) || !listener || !listener->packets ||
                listener->packets->framing != NX_SOCKS_ADDRESS || !((*descriptor)->capabilities & NX_DATAGRAMS)))
            return std::unexpected("credential listener does not support native UDP");
        return ListenerBinding{*descriptor, listener, spec.options, keyed->modes};
    }

    auto ListenerBinding::prepare(std::span<std::uint8_t const> key,
        std::span<KeyedUser const> users, bool native) const -> std::expected<Handle, std::string> {
        if (native && (!listener || !listener->packets))
            return std::unexpected("listener does not support native datagrams");
        if (!users.empty() && (!listener || !api->principal))
            return std::unexpected("listener does not support credential directories");
        auto mode = native ? NX_PACKET_NATIVE : (modes & NX_PACKET_STREAM);
        nx_key_view credential{key.data(), key.size()};
        auto handle = bind_keyed(api, true, method, {&credential, 1}, mode);
        if (!handle) return std::unexpected(std::move(handle.error()));
        auto const& profile = **handle;
        if (profile.listener != listener) return std::unexpected("credential listener binding mismatch");
        if (profile.requirements & (NX_REQUIRE_TLS | NX_REQUIRE_TLS13 | NX_REQUIRE_DETACHABLE | NX_REQUIRE_TLS_OR_HTTP_CHANNEL))
            return std::unexpected("credential listener requires a secure carrier");
        if (listener && listener->key_bytes(profile.configuration) && !api->principal)
            return std::unexpected("credential directory requires a principal callback");
        if (!users.empty()) {
            std::vector<nx_listener_user> entries;
            entries.reserve(users.size());
            for (auto const& user : users)
                entries.push_back({user.name.data(), user.name.size(), {user.key.data(), user.key.size()},
                    native ? static_token(entries.size()) : 0});
            if (listener->users(profile.configuration, entries.data(), entries.size(), 0) != NX_READY)
                return std::unexpected("listener rejected static users");
        }
        return handle;
    }

    auto publish_users(Profile const& profile, std::span<std::shared_ptr<ListenerAccount> const> users,
        std::size_t width) -> bool {
        std::vector<nx_listener_user> entries;
        entries.reserve(users.size());
        for (auto const& entry : users) {
            if (entry->key_len != width || entry->removed.load(std::memory_order_acquire) ||
                !entry->enabled.load(std::memory_order_acquire)) continue;
            entries.push_back({entry->username.data(), entry->username.size(),
                {entry->key.data(), entry->key_len}, entry->token});
        }
        // An empty overlay still requires directory authentication. In
        // particular, removing the last user must never admit the main key.
        return profile.listener->users(profile.configuration, entries.data(), entries.size(), 1) == NX_READY;
    }

    auto prepare_listener(config::PluginSpec const& spec, config::KeyedInbound const& settings)
        -> std::expected<PreparedListener, std::string> {
        auto binding = ListenerBinding::load(spec);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto keys = std::make_unique<ListenerKeys>(settings.users.size());
        auto read = [&](std::size_t index, std::string_view path)
            -> std::expected<std::span<std::uint8_t const>, std::string> {
            auto& storage = keys->storage[index];
            auto size = read_key(path, storage);
            if (!size) return std::unexpected(std::move(size.error()));
            if (!*size || *size > storage.size()) return std::unexpected("invalid credential length");
            return std::span<std::uint8_t const>(storage).first(*size);
        };
        auto primary = read(0, spec.host->key_files.front());
        if (!primary) return std::unexpected("host-key-file: " + primary.error());
        keys->primary = *primary;
        for (auto const& user : settings.users) {
            auto key = read(keys->users.size() + 1, user.key_file);
            if (!key) return std::unexpected("authentication user key-file: " + key.error());
            keys->users.push_back({user.name, *key});
        }
        auto profile = binding->prepare(keys->primary, keys->users, false);
        if (!profile) return std::unexpected(std::move(profile.error()));
        if (settings.multiplex && settings.multiplex->enabled && ((*profile)->requirements & NX_REQUIRE_NO_MUX))
            return std::unexpected("credential listener does not support multiplex");
        return PreparedListener{std::move(*profile), std::move(keys)};
    }
}
