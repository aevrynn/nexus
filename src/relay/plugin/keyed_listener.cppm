module;
#include "../../../include/nexus/protocol_listener.h"
export module relay.keyed_listener;
import std;
import config;
import relay;
import relay.plugin;

export namespace relay::plugin {
    // One binding per listener, shared by all its credential owners. Descriptors
    // are resident for the process lifetime. No role lookup occurs on packet I/O.
    struct ListenerBinding {
        nx_protocol_v4 const* api;
        nx_listener_v1 const* listener;
        std::string method;
        std::uint32_t modes;

        [[nodiscard]] static auto load(config::PluginSpec const& spec) -> std::expected<ListenerBinding, std::string>;
        [[nodiscard]] auto prepare(std::span<std::uint8_t const> key,
            std::span<KeyedUser const> users, bool native) const -> std::expected<Handle, std::string>;
        [[nodiscard]] static constexpr auto static_token(std::size_t index) noexcept -> std::uint64_t {
            // Native directories need a distinct route for every static entry.
            // Dynamic tokens count upwards, static tokens downwards.
            return std::numeric_limits<std::uint64_t>::max() - index;
        }
    };

    struct PreparedListener {
        Handle profile;
        std::unique_ptr<ListenerKeys> keys;
    };
    [[nodiscard]] auto prepare_listener(config::PluginSpec const& spec, config::KeyedInbound const& settings)
        -> std::expected<PreparedListener, std::string>;

    // The owner must keep its input snapshot alive through the synchronous call.
    [[nodiscard]] auto publish_users(Profile const& profile,
        std::span<std::shared_ptr<ListenerAccount> const> users, std::size_t width) -> bool;
}
