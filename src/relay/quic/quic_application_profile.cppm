module;
#include "../../../include/nexus/protocol_quic_profile.h"
export module relay.quic_application_profile;
import std;
import config;
import crypto;
import net.finalmask_config;
import net.finalmask_udp;
import quic.transport_options;
import ngtcp2;
import relay.module_loader;
import relay.plugin;
import relay.plugin_options;
import rulefile;

export namespace relay::quic_app {
    using Clock = std::chrono::steady_clock;
    using Byte = std::uint8_t;
    using Bytes = std::span<Byte const>;
    using Flow = nx_quic_flow;
    using Destination = nx_destination;
    using Target = nx_quic_target;
    using Profile = quic::TransportProfile<0, 262144>;

    inline auto timestamp(Clock::time_point now = Clock::now()) noexcept -> std::uint64_t {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(now.time_since_epoch()).count();
    }

    // One immutable role binding per configured instance. Release after
    // all worker-local drivers, application objects and paths have drained.
    struct Binding {
        nx_protocol_v4 const* api{};
        nx_quic_application_v1 const* application{};
        nx_quic_profile_v1 const* factory{};
        nx_quic_tunnel_v1 const* tunnel{};
        void* configuration{};
        nx_quic_settings settings{};
        quic::TransportOptions transport;
        std::vector<net::finalmask::UdpMaskEntry> masks;
        std::size_t overhead{};
        bool server{};

        Binding() = default;
        Binding(Binding const&) = delete;
        auto operator=(Binding const&) -> Binding& = delete;
        ~Binding() {
            if (configuration) api->release(configuration);
            for (auto& mask : masks) {
                auto& key = mask.salamander.password;
                if (!key.empty()) crypto::cleanse({reinterpret_cast<Byte*>(key.data()), key.size()});
            }
        }

        [[nodiscard]] auto has(this Binding const& self, unsigned flag) noexcept -> bool {
            return self.settings.flags & flag;
        }
        [[nodiscard]] auto alpn(this Binding const& self) noexcept -> std::string_view {
            return {self.settings.alpn.data, self.settings.alpn.size};
        }
        [[nodiscard]] auto parameters(this Binding const& self) noexcept
            -> std::expected<ngtcp2::ngtcp2_transport_params, int> {
            auto parameters = Profile::parameters(self.transport, self.overhead);
            if (parameters && self.settings.initial.data) {
                auto const& w = self.settings.initial;
                parameters->initial_max_stream_data_bidi_remote = w.bidi_bytes;
                parameters->initial_max_stream_data_uni = w.uni_bytes;
                parameters->initial_max_data = w.data;
                parameters->initial_max_streams_bidi = w.bidi_streams;
                parameters->initial_max_streams_uni = w.uni_streams;
            }
            return parameters;
        }

        [[nodiscard]] static auto load(config::QuicAppInbound const& inbound)
            -> std::expected<std::unique_ptr<Binding>, std::string> {
            return load(inbound.plugin, true, inbound.finalmask ? &*inbound.finalmask : nullptr);
        }
        [[nodiscard]] static auto load(config::QuicAppOutbound const& outbound)
            -> std::expected<std::unique_ptr<Binding>, std::string> {
            return load(outbound.plugin, false, outbound.finalmask ? &*outbound.finalmask : nullptr);
        }
        [[nodiscard]] static auto load(config::PluginSpec const& spec, bool server,
                                       net::finalmask::Config const* mask)
            -> std::expected<std::unique_ptr<Binding>, std::string> {
            auto const role = server ? NX_INBOUND : NX_OUTBOUND;
            auto descriptor = relay::plugin_descriptor(spec.library, spec.protocol, role);
            if (!descriptor) return std::unexpected(descriptor.error());
            auto* api = *descriptor;
            auto* application = static_cast<nx_quic_application_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_APPLICATION_EXTENSION, NX_QUIC_APPLICATION_ABI));
            auto* factory = static_cast<nx_quic_profile_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_PROFILE_EXTENSION, NX_QUIC_PROFILE_ABI));
            auto* tunnel = static_cast<nx_quic_tunnel_v1 const*>(
                nx_protocol_extension(api, NX_QUIC_TUNNEL_EXTENSION, NX_QUIC_TUNNEL_ABI));
            if (!nx_quic_application_valid(application) || !nx_quic_profile_valid(factory, tunnel) ||
                !api->release || !(api->capabilities & NX_KDL_OPTIONS))
                return std::unexpected("incompatible QUIC application descriptor");
            auto binding = std::make_unique<Binding>();
            binding->api = api;
            binding->application = application;
            binding->factory = factory;
            binding->tunnel = tunnel;
            binding->server = server;
            plugin::Options options;
            if (auto parsed = options.assign(spec); !parsed) return std::unexpected(parsed.error());
            auto& s = binding->settings;
            binding->configuration = factory->prepare(plugin::host_services(), role, options.get(), &s);
            if (!binding->configuration) {
                auto field = options.error();
                return std::unexpected(std::format("{} {} configuration rejected ({})", api->name,
                    server ? "inbound" : "outbound", field.empty() ? "options" : field));
            }
            constexpr auto supported = NX_QUIC_HTTP3 | NX_QUIC_DATAGRAMS | NX_QUIC_STREAMS | NX_QUIC_ZERO_RTT |
                NX_QUIC_POOL_TCP | NX_QUIC_POOL_UDP | NX_QUIC_LISTENER | NX_QUIC_NO_PMTUD | NX_QUIC_DEFER_CREDIT;
            if ((s.flags & ~supported) || !binding->has(NX_QUIC_STREAMS) ||
                (server ? !tunnel->route_result : !tunnel->open_outbound) ||
                !s.alpn.data || !s.alpn.size || s.alpn.size > 255 ||
                binding->has(NX_QUIC_LISTENER) != server ||
                (binding->has(NX_QUIC_DATAGRAMS) && !(api->capabilities & NX_DATAGRAMS)) ||
                (binding->has(NX_QUIC_DEFER_CREDIT) && !server) ||
                (binding->has(NX_QUIC_HTTP3) && !application->headers) ||
                (s.path_selection && (server || !factory->next_port || !factory->contains_port)) ||
                (s.prefix && (!factory->transform || s.prefix > 300)) ||
                s.congestion > NX_QUIC_RENO || s.retry > NX_QUIC_RETRY_OFF ||
                (s.document_root.size && (!s.document_root.data || !tunnel->document)))
                return std::unexpected("unsupported QUIC application capabilities");
#ifndef NEXUS_QUIC_SERVER_RESUMPTION
            if (server && binding->has(NX_QUIC_ZERO_RTT))
                return std::unexpected("QUIC listener early data requires server session resumption support");
#endif
#ifndef NEXUS_QUIC_RESUMPTION
            if (!server && binding->has(NX_QUIC_ZERO_RTT))
                return std::unexpected("QUIC client early data requires session resumption support");
#endif
            auto& t = binding->transport;
            t.handshake_timeout = std::chrono::milliseconds(s.handshake_ms);
            t.idle_timeout = std::chrono::milliseconds(s.idle_ms);
            t.native_bytes = s.native_bytes;
            t.enable_datagrams = binding->has(NX_QUIC_DATAGRAMS);
            if (s.max_payload) t.max_udp_payload_size = s.max_payload;
            t.disable_path_mtu_discovery = binding->has(NX_QUIC_NO_PMTUD);
            t.cc = static_cast<quic::CongestionControl>(s.congestion);
            t.stateless_retry = static_cast<quic::StatelessRetry>(s.retry);
            t.receive_windows = {s.initial_stream, s.max_stream, s.initial_connection, s.max_connection};
            if (s.retry_burst) t.retry_burst = s.retry_burst;
            if (s.retry_rate != UINT32_MAX) t.retry_rate_per_second = s.retry_rate;
            if (s.max_sessions) t.max_sessions = s.max_sessions;
            binding->overhead = s.prefix;
            if (mask && mask->has_udp()) {
                binding->masks = mask->udp;
                for (auto& entry : binding->masks) {
                    auto& key = entry.salamander;
                    if (entry.kind != net::finalmask::UdpMaskKind::salamander || key.password_file.empty()) continue;
                    auto password = rulefile::read_password_file(key.password_file);
                    if (!password) return std::unexpected(password.error());
                    key.password = std::move(*password);
                }
                auto pipe = net::finalmask::UdpMaskPipeline::create(binding->masks);
                if (!pipe) return std::unexpected(pipe.error());
                binding->overhead += pipe->overhead_bytes();
            }
            if (binding->overhead > 300 || !t.valid(binding->overhead) ||
                !Profile::settings(t, binding->overhead))
                return std::unexpected("invalid QUIC transport settings or UDP overhead");
            return binding;
        }
    };
}
