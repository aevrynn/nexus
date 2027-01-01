module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
export module relay.http3_datagrams.binding;
import std;
import relay.quic_role_binding;
import config;

export namespace relay::http3_datagrams {
    using Clock = std::chrono::steady_clock;
    using Bytes = std::span<std::uint8_t const>;
    enum class Role { inbound, outbound, client, server };
    inline auto now_ns() noexcept -> std::uint64_t {
        return static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now().time_since_epoch()).count());
    }

    class Binding : public quic_app::RoleBinding {
        explicit Binding(RoleBinding&& role) noexcept : RoleBinding(std::move(role)) {}

        static auto bind(config::PluginSpec const& spec, std::uint32_t role, bool listener)
            -> std::expected<Binding, std::string> {
            auto prepared = RoleBinding::prepare(spec, role);
            if (!prepared) return std::unexpected(std::move(prepared.error()));
            Binding result(std::move(*prepared));
            if (result.has(NX_QUIC_LINK)) {
                result.ip = static_cast<nx_quic_ip_v1 const*>(nx_protocol_extension(
                    result.descriptor, NX_QUIC_IP_EXTENSION, NX_QUIC_IP_ABI));
            }
            auto const flags = result.settings.flags;
            auto const alpn = result.settings.alpn;
            constexpr auto supported = NX_QUIC_HTTP3 | NX_QUIC_DATAGRAMS | NX_QUIC_LINK |
                                       NX_QUIC_FIXED_UDP | NX_QUIC_POOL_UDP | NX_QUIC_LISTENER;
            if (!result.settings.max_streams || result.settings.max_streams > 65535 ||
                (flags & ~supported) || !result.application->headers || result.tunnel->pending ||
                (!listener && !result.tunnel->open_outbound) ||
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
        nx_quic_ip_v1 const* ip = nullptr;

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
            auto role = requested == Role::inbound ? NX_INBOUND : requested == Role::outbound ? NX_OUTBOUND : NX_ENDPOINT;
            bool listener = requested == Role::inbound || requested == Role::server;
            return bind(spec, role, listener);
        }
    };
}
