module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
export module relay.quic_role_binding;
import std;
import config;
import relay.module_loader;
import relay.plugin;
import relay.plugin_options;

export namespace relay::quic_app {
    // Owns the immutable configuration for one role. The descriptor and
    // operation tables stay loaded through the last worker's release.
    struct RoleBinding {
        struct Release {
            void (*release)(void*) = nullptr;
            auto operator()(void* config) const noexcept -> void { release(config); }
        };

        nx_protocol_v4 const* descriptor = nullptr;
        nx_quic_application_v1 const* application = nullptr;
        nx_quic_profile_v1 const* factory = nullptr;
        nx_quic_tunnel_v1 const* tunnel = nullptr;
        nx_quic_settings settings{};
        std::unique_ptr<void, Release> configuration_{nullptr, Release{}};
        std::uint32_t role = 0;

        [[nodiscard]] auto configuration() const noexcept -> void const* { return configuration_.get(); }
        [[nodiscard]] auto has(unsigned flag) const noexcept -> bool { return settings.flags & flag; }

        [[nodiscard, gnu::cold]] static auto prepare(config::PluginSpec const& spec, std::uint32_t role)
            -> std::expected<RoleBinding, std::string> {
            auto loaded = relay::plugin_descriptor(spec.library, spec.protocol, role);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
            auto* api = *loaded;
            RoleBinding binding{.descriptor = api, .role = role};
            binding.application = static_cast<nx_quic_application_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_APPLICATION_EXTENSION, NX_QUIC_APPLICATION_ABI));
            binding.factory = static_cast<nx_quic_profile_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_PROFILE_EXTENSION, NX_QUIC_PROFILE_ABI));
            binding.tunnel = static_cast<nx_quic_tunnel_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_TUNNEL_EXTENSION, NX_QUIC_TUNNEL_ABI));
            if (!api->release || !nx_quic_application_valid(binding.application) ||
                !nx_quic_profile_valid(binding.factory, binding.tunnel))
                return std::unexpected("incompatible QUIC application descriptor");

            plugin::Options options;
            if (auto parsed = options.assign(spec); !parsed) return std::unexpected(std::move(parsed.error()));
            auto* context = binding.factory->prepare(plugin::host_services(), role, options.get(), &binding.settings);
            if (!context) {
                auto field = options.error();
                auto direction = role == NX_INBOUND ? "inbound" : role == NX_OUTBOUND ? "outbound" : "endpoint";
                return std::unexpected(std::format("{} {} configuration rejected ({})", api->name, direction,
                    field.empty() ? "options" : field));
            }
            binding.configuration_ = decltype(binding.configuration_)(context, Release{api->release});
            return binding;
        }
    };
}
