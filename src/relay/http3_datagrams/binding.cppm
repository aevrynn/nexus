module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
export module relay.http3_datagrams.binding;
import std;
import relay.module_loader;
import relay.plugin;
import relay.plugin_options;
import config;

export namespace relay::http3_datagrams {
    using Clock = std::chrono::steady_clock;
    using Bytes = std::span<std::uint8_t const>;
    enum class Role { inbound, outbound, client, server };
    inline auto now_ns() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
    }

    // Retain the module-owned configuration only after negotiated
    // callbacks and transport capabilities have been checked.
    class Binding {
        struct Release {
            void (*release)(void*) = nullptr;
            auto operator()(void* config) const noexcept -> void { release(config); }
        };
        std::unique_ptr<void, Release> config_{nullptr, Release{}};

        static auto bind(ModuleDescriptor descriptor, std::uint32_t role, bool listener, plugin::Options& options)
            -> std::expected<Binding, std::string> {
            if (!descriptor) return std::unexpected(std::move(descriptor.error()));
            auto* api = *descriptor;
            auto* profile = static_cast<nx_quic_profile_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_PROFILE_EXTENSION, NX_QUIC_PROFILE_ABI));
            Binding result;
            result.role = role;
            result.app = static_cast<nx_quic_application_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_APPLICATION_EXTENSION, NX_QUIC_APPLICATION_ABI));
            result.tunnel = static_cast<nx_quic_tunnel_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_TUNNEL_EXTENSION, NX_QUIC_TUNNEL_ABI));
            result.ip = static_cast<nx_quic_ip_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_IP_EXTENSION, NX_QUIC_IP_ABI));
            if (!api->release || !nx_quic_profile_valid(profile, result.tunnel) ||
                (!listener && !result.tunnel->open_outbound) ||
                !nx_quic_application_valid(result.app) || !result.app->headers)
                return std::unexpected("invalid HTTP/3 tunnel application");
            auto* config = profile->prepare(plugin::host_services(), role, options.get(), &result.settings);
            if (!config) {
                auto field = options.error();
                return std::unexpected(field.empty() ? std::string("HTTP/3 plugin rejected the configuration") :
                    std::string("invalid HTTP/3 plugin field: ") + field);
            }
            result.config_ = decltype(result.config_)(config, Release{api->release});
            auto const flags = result.settings.flags;
            auto const alpn = result.settings.alpn;
            constexpr auto supported = NX_QUIC_HTTP3 | NX_QUIC_DATAGRAMS | NX_QUIC_LINK |
                                       NX_QUIC_FIXED_UDP | NX_QUIC_POOL_UDP | NX_QUIC_LISTENER;
            if (!result.settings.max_streams || result.settings.max_streams > 65535 ||
                (flags & ~supported) || result.tunnel->pending ||
                (alpn.size && (!alpn.data || std::string_view(alpn.data, alpn.size) != "h3")) ||
                !(flags & NX_QUIC_HTTP3) || !(flags & NX_QUIC_DATAGRAMS) ||
                !(flags & (NX_QUIC_FIXED_UDP | NX_QUIC_LINK)) ||
                (!listener && (flags & NX_QUIC_FIXED_UDP) && (flags & NX_QUIC_LINK)) ||
                bool(flags & NX_QUIC_LISTENER) != listener ||
                (role == NX_ENDPOINT && !(flags & NX_QUIC_LINK)) ||
                ((flags & NX_QUIC_LINK) && !nx_quic_ip_valid(result.ip)) ||
                (listener && (flags & NX_QUIC_FIXED_UDP) &&
                    (!result.tunnel->allow_peer || !result.tunnel->upstream_ready)))
                return std::unexpected("unsupported HTTP/3 tunnel capabilities");
            return result;
        }

    public:
        std::uint32_t role = 0;
        nx_quic_settings settings{};
        nx_quic_application_v1 const* app = nullptr;
        nx_quic_tunnel_v1 const* tunnel = nullptr;
        nx_quic_ip_v1 const* ip = nullptr;
        [[nodiscard]] auto configuration(this Binding const& self) noexcept -> void const* {
            return self.config_.get();
        }
        [[nodiscard]] auto has_link(this Binding const& self) noexcept -> bool {
            return self.settings.flags & NX_QUIC_LINK;
        }
        [[nodiscard]] static auto load(config::Http3ListenerPlan const& listener)
            -> std::expected<Binding, std::string> {
            auto result = load(listener.application, Role::inbound);
            if (result && result->has_link() != !listener.interface_name.empty())
                return std::unexpected("HTTP/3 packet device mismatch");
            return result;
        }
        [[nodiscard]] static auto load(config::PluginSpec const& spec, Role requested)
            -> std::expected<Binding, std::string> {
            plugin::Options options;
            if (auto parsed = options.assign(spec); !parsed) return std::unexpected(std::move(parsed.error()));
            auto role = requested == Role::inbound ? NX_INBOUND : requested == Role::outbound ? NX_OUTBOUND : NX_ENDPOINT;
            bool listener = requested == Role::inbound || requested == Role::server;
            return bind(plugin_descriptor(spec.library, spec.protocol, role), role, listener, options);
        }
    };
}
