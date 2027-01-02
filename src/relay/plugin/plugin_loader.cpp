module;
#include <stddef.h>
#include "../../../include/nexus/protocol_plugin.h"
#include "../../../include/nexus/protocol_admission.h"
#include "../../../include/nexus/protocol_control.h"
#include "../../../include/nexus/protocol_control_http.h"
#include "../../../include/nexus/protocol_endpoint.h"
#include "../../../include/nexus/protocol_services.h"
#include "../../../include/nexus/protocol_multiplex.h"
#include "../../../include/nexus/protocol_secure_stream.h"
#include "../../../include/nexus/protocol_listener.h"
#include "../../../include/nexus/protocol_packet_stream.h"
#include "../../../include/nexus/protocol_pool.h"
#include "../../../include/nexus/protocol_proxy_request.h"
module relay.plugin;
import std;
import platform.wall_clock;
import rulefile;
import rules;
import net.datagram_frame;
#ifdef NEXUS_PLUGIN_QUIC
import quic.transport_options;
#endif
#if defined(NEXUS_PLUGIN_TLS) || defined(NEXUS_PLUGIN_QUIC) || defined(MCPP_FEATURE_TLS_DIAL)
import tls.profiles;
import tls.server_credential;
import tls.fingerprint;
import net.stream_transform;
#endif
import crypto;
import relay.plugin_keys;
import relay.plugin_options;
import relay.module_loader;
import config;

namespace relay::plugin {
    extern "C" const nx_runtime_v1 nexus_host_runtime;
    static constexpr nx_host_v1 services = base_services(&nexus_host_runtime);
    auto host_services() noexcept -> nx_host_v1 const* { return &services; }

    auto load_proxy_request(std::string const& library, std::string_view selector)
        -> std::expected<ProxyRequest const*, std::string> {
        auto descriptor = plugin_descriptor(library, selector, NX_INBOUND);
        if (!descriptor) return std::unexpected(std::move(descriptor.error()));
        auto* request = nx_protocol_proxy_request(*descriptor);
        if (!request) return std::unexpected("plugin has no interactive proxy request role");
        return request;
    }

#if defined(NEXUS_PLUGIN_TLS) || defined(NEXUS_PLUGIN_QUIC) || defined(MCPP_FEATURE_TLS_DIAL)
    auto load_tls(TlsSettings const& tls_cfg, std::string_view default_alpn,
                  std::optional<std::uint16_t> limit, net::StreamTransformProfile transform)
        -> std::expected<tls::ShapedClientProfile, std::string> {

        std::vector<std::string_view> custom_protocols;
        custom_protocols.reserve(tls_cfg.alpn.size());
        for (auto const& proto : tls_cfg.alpn) custom_protocols.emplace_back(proto);
        auto protocols = !default_alpn.empty() && custom_protocols.empty()
            ? std::span<std::string_view const>(&default_alpn, 1)
            : std::span<std::string_view const>(custom_protocols);
        auto identity = tls::ClientProfile::load(tls_cfg.server_name, tls_cfg.ca_file,
            tls_cfg.key_exchange == config::TlsKeyExchange::x25519 ? std::uint16_t{0x001d} : std::uint16_t{0x11ec},
            tls_cfg.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only, protocols);
        if (!identity) return std::unexpected(identity.error());
        identity->certificate_pins = tls_cfg.certificate_sha256;
        identity->tls_fragment = {
            .enabled = tls_cfg.tls_fragment.enabled,
            .record_fragment = tls_cfg.tls_fragment.record_fragment,
            .min_bytes = tls_cfg.tls_fragment.min_bytes,
            .max_bytes = tls_cfg.tls_fragment.max_bytes,
            .fallback_delay_ms = tls_cfg.tls_fragment.fallback_delay_ms,
        };
        identity->transform = std::move(transform);
        return tls::ShapedClientProfile::create(std::move(*identity), tls_cfg.fingerprint, limit);
    }
#endif

#ifdef NEXUS_PLUGIN_QUIC
    static auto congestion(std::string_view name) noexcept -> quic::CongestionControl {
        using enum quic::CongestionControl;
        return name == "bbr" ? bbr : name == "reno" ? reno : cubic;
    }
#endif
    struct Credential {
        crypto::Bytes hash;
        static auto verify(void const* context, std::uint8_t const* data, std::size_t size) noexcept -> int {
            if (!context || !data || !size) return 0;
            try {
                auto digest = crypto::digest(crypto::Hash::sha256, {data, size});
                if (!digest) return 0;
                auto equal = crypto::constant_time_equal(*digest, static_cast<Credential const*>(context)->hash);
                crypto::cleanse(*digest);
                return equal;
            } catch (...) { return 0; }
        }
        nx_auth_v1 auth{NX_AUTH_ABI, sizeof(nx_auth_v1), this, verify};
        nx_host_v1 host = services;
        explicit Credential(crypto::Bytes value) : hash(std::move(value)) { host.auth = &auth; }
        Credential(Credential const&) = delete;
        ~Credential() { crypto::cleanse(hash); }
    };

    auto new_profile(Descriptor api) -> std::expected<std::shared_ptr<Profile>,std::string> {
        // Descriptors and capacities have already been checked at registration.
        // Some dedicated roles own their configuration through an extension.
        if (!api->release) return std::unexpected("plugin requires a different carrier");
        auto capacity = api->handshake_capacity ? api->handshake_capacity : 65536u;
        auto result = api->result_capacity ? api->result_capacity : 65536u;
        return std::make_shared<Profile>(api, nullptr, capacity, result);
    }

    static auto prepare_service(Profile& profile, nx_options_v1 const* options)
        -> std::expected<void,std::string> {
        auto* api = profile.api;
        if (auto* control = nx_protocol_control(api)) {
            void* configuration = nullptr;
            if (control->prepare(options, &configuration) != NX_READY || !configuration)
                return std::unexpected("plugin rejected control configuration");
            profile.configuration = configuration;
        } else if (auto* listener = nx_service_listener(api->service)) {
            profile.configuration = listener->prepare(host_services(), options);
            if (!profile.configuration) return std::unexpected("plugin rejected service listener options");
        } else return std::unexpected("missing service preparation factory");
        return {};
    }

    static auto reject_host_options(config::PluginSpec const& spec, bool password, bool keys) noexcept -> bool {
        if (!spec.host) return false;
        auto const& host = *spec.host;
        return !host.outbound.empty() || host.server || host.tls || host.quic ||
               (!password && !host.password_file.empty()) || (!keys && !host.key_files.empty());
    }

    [[gnu::cold]] static auto bind_role(Descriptor api, config::PluginSpec const& spec, std::uint32_t role, bool udp,
                          bool tls_carrier, std::string_view password_file,
                          config::TcpProxyTls const* tls_options = nullptr, ListenerResources* resources = nullptr,
                          ConfigurationBatch* batch = nullptr, config::TcpProxyOutbound const* server = nullptr,
                          std::shared_ptr<platform::WallClock> const& clock = {})
        -> std::expected<Handle, std::string> {
        if (!(api->capabilities & role) || (udp && !(api->capabilities & NX_DATAGRAMS)))
            return std::unexpected("unsupported plugin role or transport");
        if (role == NX_SERVICE && nx_protocol_control_http(api))
            return std::unexpected("control API service requires an explicit control-http mount");
        bool const connection = role == NX_OUTBOUND || role == NX_INBOUND;
        auto setup = role == NX_OUTBOUND ? nx_protocol_setup(api) : nullptr;
        auto* request = role == NX_INBOUND ? nx_protocol_proxy_request(api) : nullptr;
        if (request) {
            if (tls_carrier || spec.host || spec.structured_options || !spec.options.empty())
                return std::unexpected("interactive proxy request requires a plain listener without plugin options");
            auto profile = new_profile(api);
            if (!profile) return std::unexpected(std::move(profile.error()));
            (*profile)->request = request;
            return *profile;
        }
        auto keyed = connection ? nx_protocol_keyed(api) : nullptr;
        auto mux = connection ? nx_protocol_multiplex(api) : nullptr;
        auto exchange = connection ? nx_protocol_exchange(api) : nullptr;
        if (spec.native_datagrams && (!keyed || !udp || tls_carrier))
            return std::unexpected("native datagrams require a keyed datagram carrier");
        if (spec.host && !spec.host->key_files.empty() && !keyed)
            return std::unexpected("plugin cannot use host-key-file");
        auto candidate = new_profile(api);
        if (!candidate) return std::unexpected(std::move(candidate.error()));
        auto profile = std::move(*candidate);
        if (keyed || exchange) {
            if (reject_host_options(spec, false, keyed != nullptr))
                return std::unexpected("filter does not accept additional host operations");
            if (exchange && role == NX_OUTBOUND) {
#ifdef NEXUS_PLUGIN_TLS
                if (!tls_options || tls_options->fingerprint == config::TlsFingerprint::tls12 ||
                    tls_options->ech != config::QuicEchOptions{} || tls_options->authentication || tls_options->record_size_limit ||
                    tls_options->tls_fragment != config::OutboundTlsFragment{})
                    return std::unexpected("stream exchange requires a TLS 1.3 handshake");
                auto tls = load_tls(TlsSettings{*tls_options});
                if (!tls) return std::unexpected(std::move(tls.error()));
                tls->set_wall_clock(clock);
                profile->secure = std::make_unique<tls::ShapedClientProfile>(std::move(*tls));
#else
                return std::unexpected("stream exchange unavailable without TLS");
#endif
            }
            auto mode = spec.native_datagrams ? NX_PACKET_NATIVE :
                (udp || (keyed && role == NX_INBOUND && (keyed->modes & NX_PACKET_STREAM))) ? NX_PACKET_STREAM : 0u;
            if (keyed && clock) profile->key_clock = std::make_unique<KeyClock>(clock);
            auto ok = prepare_filter(*profile, role, mode, spec, resources, batch, server);
            if (!ok) return std::unexpected(std::move(ok.error()));
            if (role == NX_INBOUND && !tls_carrier &&
                (profile->requirements & (NX_REQUIRE_TLS | NX_REQUIRE_TLS13 |
                                          NX_REQUIRE_TLS_OR_HTTP_CHANNEL | NX_REQUIRE_DETACHABLE)))
                return std::unexpected("plugin requires a secure listener carrier");
            return profile;
        }
        if (mux || (role == NX_SERVICE && (nx_protocol_control(api) || nx_service_listener(api->service)))) {
            if (reject_host_options(spec, mux && (api->capabilities & NX_HOST_AUTH), false))
                return std::unexpected("unsupported host settings for this role");
#ifndef MCPP_FEATURE_MULTIPLEX_CLIENT
            if (mux && role == NX_OUTBOUND) return std::unexpected("multiplexing unavailable in this build");
#endif
            if (mux && role == NX_INBOUND) return std::unexpected("multiplex listener requires TLS and authentication");
            Options options;
            if (auto ok = options.assign(spec, server); !ok) return std::unexpected(std::move(ok.error()));
            if (!password_file.empty()) options.add_password(password_file);
            auto ready = mux ? prepare_multiplex(*profile, role, tls_carrier, options.get())
                             : prepare_service(*profile, options.get());
            if (!ready) {
                auto field = options.error();
                if (field.empty()) return std::unexpected(std::move(ready.error()));
                return std::unexpected(ready.error() + ": " + field);
            }
            return profile;
        }
        auto const* factory = setup ? nullptr : nx_protocol_configure(api);
        if (!setup && !nx_configure_valid(factory))
            return std::unexpected("plugin requires a different carrier");
        auto transport = !setup && connection ? api->transport : nullptr;
        bool const local_accept = transport && role == NX_INBOUND && transport->accept_local;
        auto* endpoint = role == NX_ENDPOINT ? nx_protocol_endpoint_control(api) : nullptr;
        if (role == NX_ENDPOINT && !endpoint)
            return std::unexpected("plugin requires an IP port carrier");
        if (setup) {
            if ((setup->requirements & NX_SETUP_TLS) && !tls_carrier)
                return std::unexpected("plugin requires authenticated TLS");
            if ((setup->requirements & NX_SETUP_PASSWORD) && password_file.empty())
                return std::unexpected("plugin requires host-password-file");
        } else if (local_accept) {
            if (udp) return std::unexpected("local stream factory cannot proxy datagrams");
        } else if (connection && !api->handshake) {
            return std::unexpected("plugin requires a different carrier");
        }
        auto lifecycle = api->lifecycle;
        std::shared_ptr<Credential const> credential;
        std::unique_ptr<rules::RouteProgram> carrier;
        bool const transport_role = connection || role == NX_ENDPOINT;
        if (spec.host && !spec.host->outbound.empty()) {
            if (!lifecycle || !(api->capabilities & NX_HOST_STREAM) || !spec.host->index ||
                !transport_role)
                return std::unexpected("plugin cannot use host-stream");
            auto index = *spec.host->index;
            auto policy = rules::RouteProgram::compile_policy({}, index, std::max<std::size_t>(2, index + 1));
            if (!policy) return std::unexpected("invalid host-stream route");
            carrier = std::make_unique<rules::RouteProgram>(std::move(*policy));
        }
#ifdef NEXUS_PLUGIN_TLS
        std::unique_ptr<tls::ShapedClientProfile const> secure;
#endif
#ifdef NEXUS_PLUGIN_QUIC
        std::unique_ptr<QuicClientIdentity const> quic_identity;
        std::unique_ptr<QuicServerIdentity const> quic_server;
#endif
        if (spec.host && spec.host->server) {
            if (!lifecycle || !(api->capabilities & NX_HOST_QUIC_SERVER) || (role != NX_INBOUND && role != NX_ENDPOINT))
                return std::unexpected("plugin cannot use host-quic-server");
#ifdef NEXUS_PLUGIN_QUIC
            auto const& settings = *spec.host->server;
            auto credential = tls::load_server_credential(settings.certificate, settings.key);
            if (!credential) return std::unexpected("host-quic-server: " + credential.error());
            quic_server = std::make_unique<QuicServerIdentity>(std::move(*credential), settings.alpn, congestion(settings.congestion));
#else
            return std::unexpected("host-quic-server is unavailable in this build");
#endif
        }
        if (spec.host && spec.host->quic) {
            if (!lifecycle || !(api->capabilities & NX_HOST_QUIC) || !transport_role)
                return std::unexpected("plugin cannot use host-quic");
#ifdef NEXUS_PLUGIN_QUIC
            auto profile = load_tls(TlsSettings{*spec.host->quic});
            if (profile) profile->set_wall_clock(clock);
            if (!profile) return std::unexpected("host-quic: " + profile.error());
            quic_identity = std::make_unique<QuicClientIdentity>(std::move(*profile), congestion(spec.host->congestion));
#else
            return std::unexpected("host-quic is unavailable in this build");
#endif
        }
        if (spec.host && spec.host->tls) {
            if (!carrier || !(api->capabilities & NX_HOST_TLS))
                return std::unexpected("host-tls requires host-stream and plugin TLS support");
#ifdef NEXUS_PLUGIN_TLS
            auto profile = load_tls(TlsSettings{*spec.host->tls});
            if (profile) profile->set_wall_clock(clock);
            if (!profile) return std::unexpected("host-tls: " + profile.error());
            secure = std::make_unique<tls::ShapedClientProfile>(std::move(*profile));
#else
            return std::unexpected("host-tls is unavailable in this build");
#endif
        }
        bool const passwords = setup && (setup->requirements & NX_SETUP_PASSWORD);
        if (!passwords && !password_file.empty()) {
            if (!(api->capabilities & NX_HOST_AUTH)) return std::unexpected("plugin cannot use host-password-file");
            auto password = rulefile::read_password_file(password_file);
            if (!password || password->empty()) return std::unexpected("cannot load plugin host-password-file");
            auto bytes = std::span(reinterpret_cast<std::uint8_t*>(password->data()), password->size());
            auto hash = crypto::digest(crypto::Hash::sha256, bytes);
            crypto::cleanse(bytes);
            if (!hash) return std::unexpected("cannot initialize plugin authentication");
            credential = std::make_shared<Credential>(std::move(*hash));
        }
        auto host = credential ? &credential->host : &services;
        Options options;
        if (auto ok = options.assign(spec, server); !ok) return std::unexpected(std::move(ok.error()));
        if (passwords) {
            if (options.get()->passwords) return std::unexpected("setup options cannot add password files");
            options.add_password(password_file);
        }
        profile->configuration = setup ? setup->prepare(host, options.get())
                                       : factory->configure(host, role, options.get());
        if (!profile->configuration) {
            if (auto field = options.error(); !field.empty()) return std::unexpected("invalid plugin option: " + field);
            return std::unexpected("plugin rejected configuration");
        }
        if (endpoint && NX_ENDPOINT_CONTROL_HAS(endpoint, stop))
            profile->stop_endpoint = endpoint->stop;
#ifdef NEXUS_PLUGIN_QUIC
        profile->quic_identity = std::move(quic_identity);
        profile->quic_server = std::move(quic_server);
#endif
        profile->credential = std::move(credential);
        profile->carrier = std::move(carrier);
#ifdef NEXUS_PLUGIN_TLS
        profile->secure = std::move(secure);
#endif
        profile->lifecycle = lifecycle;
        profile->transport = transport;
        profile->setup = setup;
        if (setup && udp) profile->datagram_socket = nx_protocol_datagram_socket(api);
        profile->local_accept = local_accept;
        if (connection) {
            profile->stream = api->stream;
            profile->records = api->records;
            if (nx_stream_has_encode_into(api->stream)) profile->encode_into = api->stream->encode_into;
        }
        return profile;
    }
    static auto load_role(config::PluginSpec const& spec, std::uint32_t role, bool udp, bool tls_carrier = false,
                          config::TcpProxyTls const* tls_options = nullptr, ListenerResources* resources = nullptr,
                          ConfigurationBatch* batch = nullptr, config::TcpProxyOutbound const* server = nullptr,
                          std::shared_ptr<platform::WallClock> const& clock = {})
        -> std::expected<Handle, std::string> {
        auto loaded = plugin_descriptor(spec.library, spec.protocol, role | (udp ? NX_DATAGRAMS : 0u));
        if (!loaded) return std::unexpected(std::move(loaded.error()));
        return bind_role(*loaded, spec, role, udp, tls_carrier,
                         spec.host ? std::string_view(spec.host->password_file) : std::string_view{},
                         tls_options, resources, batch, server, clock);
    }
    auto load(config::PluginSpec const& spec, bool inbound, bool udp, bool tls_carrier,
              config::TcpProxyTls const* tls_options, ListenerResources* resources, ConfigurationBatch* batch,
              config::TcpProxyOutbound const* server, std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<Handle, std::string> {
        return load_role(spec, inbound ? NX_INBOUND : NX_OUTBOUND, udp, tls_carrier, tls_options, resources,
                         batch, inbound ? nullptr : server, clock);
    }
    auto load_service(config::PluginSpec const& spec, bool clock_source) -> std::expected<Handle, std::string> {
        auto loaded = load_role(spec, NX_SERVICE, false);
        if (!loaded) return loaded;
        auto* active = nx_service_active((*loaded)->api->service);
        if (clock_source && !active) return std::unexpected("clock-source requires an active service");
        if (!clock_source && (nx_service_requirements(active) & NX_SERVICE_NEEDS_CLOCK_SOURCE))
            return std::unexpected("missing clock-source grant");
        return loaded;
    }
    auto load_endpoint(Descriptor api, config::PluginSpec const& spec) -> std::expected<Handle, std::string> {
        return bind_role(api, spec, NX_ENDPOINT, false, false,
                         spec.host ? std::string_view(spec.host->password_file) : std::string_view{});
    }

}
