module;
#include <stddef.h>
#ifdef NEXUS_PROTOCOL_WINDOWS
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#elif defined(NEXUS_PROTOCOL_PLUGINS)
#include <dlfcn.h>
#endif
#include "../../include/nexus/protocol_plugin.h"
module relay.plugin;
import std;
import rulefile;
import rules;
#ifdef NEXUS_PLUGIN_QUIC
import quic.transport_options;
#endif
#if defined(NEXUS_PLUGIN_TLS) || defined(NEXUS_PLUGIN_QUIC)
import tls.profiles;
import tls.server_credential;
import tls.fingerprint;
#endif
import crypto;
import crypto.aead_context;
import boringssl;
import containers.flat_hash_map;
import config;
import platform.linux_random;

namespace relay::plugin {
    namespace {
        auto create_key(std::uint32_t id, std::uint8_t const* key, std::size_t length) noexcept -> nx_aead* {
            crypto::Aead algorithm;
            switch (id) {
            case NX_AES_128_GCM: algorithm = crypto::Aead::aes_128_gcm; break;
            case NX_AES_256_GCM: algorithm = crypto::Aead::aes_256_gcm; break;
            case NX_CHACHA20_POLY1305: algorithm = crypto::Aead::chacha20_poly1305; break;
            case NX_XCHACHA20_POLY1305: algorithm = crypto::Aead::xchacha20_poly1305; break;
            default: return nullptr;
            }
            if (!key || length != (id == NX_AES_128_GCM ? 16u : 32u)) return nullptr;
            auto* ctx = new (std::nothrow) crypto::AeadContext;
            if (!ctx || !ctx->reset(algorithm, {key, length})) {
                delete ctx;
                return nullptr;
            }
            return reinterpret_cast<nx_aead*>(ctx);
        }

        template<bool seal>
        auto transform(nx_aead const* key, nx_buffer* block, std::uint8_t const* nonce, std::size_t nonce_size,
                       std::uint8_t const* aad, std::size_t aad_size) noexcept -> int {
            if (!key || !nx_buffer_valid(block) || !nonce || (nonce_size != 12 && nonce_size != 24) ||
                (!aad && aad_size) || aad_size > PTRDIFF_MAX) return -1;
            auto const* ctx = reinterpret_cast<crypto::AeadContext const*>(key);
            std::span output(block->base + block->offset, block->capacity - block->offset);
            auto input = output.first(block->length);
            auto result = seal ? ctx->seal_to(output, {nonce, nonce_size}, input, {aad, aad_size})
                               : ctx->open_to(output, {nonce, nonce_size}, input, {aad, aad_size});
            if (!result) return -1;
            block->length = *result;
            return 0;
        }

        auto derive(std::uint8_t* out, std::size_t length, std::uint8_t const* secret, std::size_t secret_size,
                    std::uint8_t const* salt, std::size_t salt_size, std::uint8_t const* info, std::size_t info_size) noexcept -> int {
            if (!out || !length || length > 255 * 32) return -1;
            auto disjoint = [=](std::uint8_t const* data, std::size_t size) {
                auto dst = reinterpret_cast<std::uintptr_t>(out), src = reinterpret_cast<std::uintptr_t>(data);
                return !size || (data && size <= PTRDIFF_MAX && (dst < src ? src - dst >= length : dst - src >= size));
            };
            if (!disjoint(secret, secret_size) || !disjoint(salt, salt_size) || !disjoint(info, info_size)) return -1;
            if (boringssl::HKDF(out, length, boringssl::EVP_sha256(), secret, secret_size,
                                salt, salt_size, info, info_size)) return 0;
            boringssl::ERR_clear_error();
            crypto::cleanse({out, length});
            return -1;
        }

        constexpr nx_crypto_v1 crypto_services{
            NX_CRYPTO_ABI, sizeof(nx_crypto_v1), create_key,
            [](nx_aead* ctx) noexcept { delete reinterpret_cast<crypto::AeadContext*>(ctx); },
            transform<true>, transform<false>, derive,
            [](std::uint8_t* data, std::size_t length) noexcept { if (data) crypto::cleanse({data, length}); }
        };
    }

    extern "C" const nx_runtime_v1 nexus_host_runtime;

    static constexpr nx_host_v1 services{
        NX_HOST_ABI, sizeof(nx_host_v1),
        []() noexcept -> std::uint64_t {
            using namespace std::chrono;
            return static_cast<std::uint64_t>(duration_cast<milliseconds>(steady_clock::now().time_since_epoch()).count());
        },
        [](std::uint8_t* out, std::size_t length) noexcept -> int {
            if (!length) return 0;
            if (!out) return -1;
            return platform::secure_random(std::as_writable_bytes(std::span(out, length))) ? 0 : -1;
        },
        &crypto_services, &nexus_host_runtime, nullptr, NX_RECORD_ABI,
    };

#if defined(NEXUS_PLUGIN_TLS) || defined(NEXUS_PLUGIN_QUIC)
    auto load_tls(config::TcpProxyTls const& tls_cfg, bool http_default)
        -> std::expected<tls::ShapedClientProfile, std::string> {
        constexpr std::array<std::string_view, 1> default_protocols{"http/1.1"};
        std::vector<std::string_view> custom_protocols;
        custom_protocols.reserve(tls_cfg.alpn.size());
        for (auto const& proto : tls_cfg.alpn) custom_protocols.emplace_back(proto);
        auto protocols = http_default && custom_protocols.empty()
            ? std::span<std::string_view const>(default_protocols)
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
        return tls::ShapedClientProfile::create(std::move(*identity), tls_cfg.fingerprint);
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
                return digest && crypto::constant_time_equal(*digest, static_cast<Credential const*>(context)->hash);
            } catch (...) { return 0; }
        }
        nx_auth_v1 auth{NX_AUTH_ABI, sizeof(nx_auth_v1), this, verify};
        nx_host_v1 host = services;
        explicit Credential(crypto::Bytes value) : hash(std::move(value)) { host.auth = &auth; }
        Credential(Credential const&) = delete;
        ~Credential() { crypto::cleanse(hash); }
    };

    // Native code can retain thread-local destructors beyond the last profile.
    // Keep one loader reference per path for the process lifetime. Initialization
    // is per path, so no registry lock spans a library constructor or callback.
    static auto resolve(std::string const& path) -> std::expected<nx_protocol_v3 const*, std::string> {
        (void)path;
        nx_protocol_entry entry{};
#ifdef NEXUS_PROTOCOL_WINDOWS
        auto library = LoadLibraryExW(std::filesystem::path(path).c_str(), nullptr,
                                      LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (!library) return std::unexpected("cannot load plugin: " + std::to_string(GetLastError()));
        entry = reinterpret_cast<nx_protocol_entry>(GetProcAddress(library, "nexus_protocol"));
#elif defined(NEXUS_PROTOCOL_PLUGINS)
        auto library = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
        if (!library) {
            auto* error = dlerror();
            return std::unexpected(error ? error : "cannot load plugin");
        }
        entry = reinterpret_cast<nx_protocol_entry>(dlsym(library, "nexus_protocol"));
#endif
        if (!entry) return std::unexpected("missing nexus_protocol export");
        return entry();
    }

    static auto descriptor(std::string const& path) -> std::expected<nx_protocol_v3 const*, std::string> {
        struct Slot {
            std::once_flag once;
            std::expected<nx_protocol_v3 const*, std::string> api;
        };
        static std::mutex mu;
        static containers::FlatStringMap<std::shared_ptr<Slot>> slots;
        auto slot = [&] {
            std::lock_guard lock(mu);
            auto& cached = slots[path];
            if (!cached) cached = std::make_shared<Slot>();
            return cached;
        }();
        std::call_once(slot->once, [&] { slot->api = resolve(path); });
        if (!slot->api) {
            // A temporarily missing file can be installed before the next reload.
            std::lock_guard lock(mu);
            auto it = slots.find(path);
            if (it != slots.end() && it->second == slot) slots.erase(it);
        }
        return slot->api;
    }

    struct Builtins {
        std::mutex mu;
        containers::FlatStringMap<nx_protocol_v3 const*> tables;
    };

    static auto builtins() -> Builtins& {
        static Builtins registry;
        return registry;
    }

    static auto valid_header(nx_protocol_v3 const* table) noexcept -> bool {
        return table && table->version == NX_PROTOCOL_ABI &&
               table->size >= offsetof(nx_protocol_v3, handshake_capacity);
    }

    auto register_builtin(std::string_view name, nx_protocol_v3 const* api) -> bool {
        if (!config::PluginSpec::valid_builtin(name) || !valid_header(api)) return false;
        auto& registry = builtins();
        std::lock_guard lock(registry.mu);
        return registry.tables.emplace(std::string(name), api).second;
    }

    static auto lookup(std::string const& library) -> std::expected<nx_protocol_v3 const*, std::string> {
        if (library.starts_with("builtin:")) {
            auto& registry = builtins();
            std::lock_guard lock(registry.mu);
            auto name = std::string_view(library).substr(8);
            auto it = registry.tables.find(name);
            if (it == registry.tables.end()) return std::unexpected("unknown built-in plugin: " + std::string(name));
            return it->second;
        }
        if constexpr (!config::plugins_supported) return std::unexpected("external protocol plugins unavailable on this target");
        if (library.contains('\0') || !std::filesystem::path(library).is_absolute())
            return std::unexpected("plugin needs an absolute path");
        return descriptor(library);
    }

    static auto load_role(config::PluginSpec const& spec, std::uint32_t role, bool udp) -> std::expected<Handle, std::string> {
        auto loaded = lookup(spec.library);
        if (!loaded) return std::unexpected(std::move(loaded.error()));
        auto api = *loaded;
        if (!valid_header(api)) return std::unexpected("invalid protocol plugin ABI");
        if (!spec.protocol.empty()) {
            if (!nx_protocol_v3_has(api, offsetof(nx_protocol_v3, select_protocol), sizeof(api->select_protocol)) || !api->select_protocol)
                return std::unexpected("plugin does not support named protocols");
            api = api->select_protocol(spec.protocol.data(), spec.protocol.size());
            if (!api) return std::unexpected("unknown plugin protocol: " + spec.protocol);
        }
        if (!valid_header(api) || !api->configure || !api->release)
            return std::unexpected("invalid protocol plugin ABI");
        if (spec.structured_options != bool(api->capabilities & NX_KDL_OPTIONS))
            return std::unexpected("plugin options format mismatch");
        auto transport = (role == NX_INBOUND || role == NX_OUTBOUND) &&
            nx_protocol_v3_has(api, offsetof(nx_protocol_v3, transport), sizeof(api->transport)) ? api->transport : nullptr;
        if (transport && !nx_transport_valid(transport, role))
            return std::unexpected("invalid transport factory ABI");
        bool local_accept = transport && role == NX_INBOUND && transport->accept_local;
        auto stream = nx_protocol_v3_has(api, offsetof(nx_protocol_v3, stream), sizeof(api->stream)) ? api->stream : nullptr;
        auto records = nx_protocol_v3_has(api, offsetof(nx_protocol_v3, records), sizeof(api->records)) ? api->records : nullptr;
        auto datagram = nx_protocol_v3_has(api, offsetof(nx_protocol_v3, datagram), sizeof(api->datagram)) ? api->datagram : nullptr;
        if (role == NX_SERVICE) {
            if (!nx_protocol_v3_has(api, offsetof(nx_protocol_v3, service), sizeof(api->service)) || !api->service ||
                api->service->version != NX_SERVICE_ABI || api->service->size < sizeof(nx_service_v1) ||
                !api->service->start || !api->service->stop)
                return std::unexpected("invalid service plugin ABI");
        } else if (role == NX_ENDPOINT) {
            if (datagram && (datagram->version != NX_DATAGRAM_ABI || datagram->size < sizeof(nx_datagram_v1) || !datagram->send_batch))
                return std::unexpected("invalid datagram plugin ABI");
            auto ep = api->endpoint;
            if (!ep || ep->version != NX_ENDPOINT_ABI || ep->size < offsetof(nx_endpoint_v2, receive_batch) + sizeof(ep->receive_batch) || !ep->network || !ep->failed || !ep->bind_worker || !ep->unbind_worker || !ep->send || !ep->receive_batch)
                return std::unexpected("invalid endpoint plugin ABI");
            if (ep->size >= command_size && (ep->actions & ~targeted) && !ep->command)
                return std::unexpected("missing endpoint command callback");
            if (ep->size >= command_size && (ep->actions & targeted) &&
                (ep->size < target_size || !ep->target_command))
                return std::unexpected("missing targeted endpoint callback");
        } else if (local_accept) {
            if (!(api->capabilities & NX_LOCAL_SERVICE) || udp || stream || records || api->decode || api->encode ||
                api->principal || api->result || api->handshake)
                return std::unexpected("invalid local stream factory");
        } else if (records && (!nx_record_valid(records) || api->decode ||
                              (api->capabilities & NX_DECODE_IN_PLACE))) {
            return std::unexpected("invalid record plugin ABI");
        } else if ((stream && !nx_stream_valid(stream)) || (!transport && (!api->open || !api->close)) || !api->handshake ||
                   ((api->capabilities & NX_DECODE_IN_PLACE) && !api->decode)) {
            return std::unexpected("invalid stream plugin ABI");
        }
        if (!(api->capabilities & role) || (udp && !(api->capabilities & NX_DATAGRAMS)))
            return std::unexpected("unsupported plugin role or transport");
        auto handshake = nx_protocol_v3_has(api, offsetof(nx_protocol_v3, handshake_capacity), sizeof(api->handshake_capacity)) ? api->handshake_capacity : 0u;
        auto result = nx_protocol_v3_has(api, offsetof(nx_protocol_v3, result_capacity), sizeof(api->result_capacity)) ? api->result_capacity : 0u;
        if (handshake > 65536 || result > 65536) return std::unexpected("invalid plugin buffer capacity");
        auto lifecycle = nx_protocol_v3_has(api, offsetof(nx_protocol_v3, lifecycle), sizeof(api->lifecycle)) ? api->lifecycle : nullptr;
        if (local_accept && !lifecycle) return std::unexpected("local stream factory requires lifecycle");
        if (lifecycle && (lifecycle->version != NX_RUNTIME_ABI || lifecycle->size < sizeof(nx_lifecycle_v1) ||
            !lifecycle->start || !lifecycle->network_changed || !lifecycle->stop || !lifecycle->drained))
            return std::unexpected("invalid plugin lifecycle ABI");
        std::shared_ptr<Credential const> credential;
        std::unique_ptr<rules::RouteProgram> carrier;
        bool transport_role = role == NX_INBOUND || role == NX_OUTBOUND || role == NX_ENDPOINT;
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
            auto profile = load_tls(*spec.host->quic, false);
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
            auto profile = load_tls(*spec.host->tls, false);
            if (!profile) return std::unexpected("host-tls: " + profile.error());
            secure = std::make_unique<tls::ShapedClientProfile>(std::move(*profile));
#else
            return std::unexpected("host-tls is unavailable in this build");
#endif
        }
        if (spec.host && !spec.host->password_file.empty()) {
            if (!(api->capabilities & NX_HOST_AUTH)) return std::unexpected("plugin cannot use host-password-file");
            auto password = rulefile::read_password_file(spec.host->password_file);
            if (!password || password->empty()) return std::unexpected("cannot load plugin host-password-file");
            auto bytes = std::span(reinterpret_cast<std::uint8_t*>(password->data()), password->size());
            auto hash = crypto::digest(crypto::Hash::sha256, bytes);
            crypto::cleanse(bytes);
            if (!hash) return std::unexpected("cannot initialize plugin authentication");
            credential = std::make_shared<Credential>(std::move(*hash));
        }
        auto cfg = api->configure(credential ? &credential->host : &services, role, spec.options.data(), spec.options.size());
        if (!cfg) return std::unexpected("plugin rejected configuration");
        std::unique_ptr<void, decltype(api->release)> guard(cfg, api->release);
        auto profile = std::make_shared<Profile>(api, cfg, handshake ? handshake : 65536u, result ? result : 65536u);
        if (role == NX_ENDPOINT && api->endpoint->size >= offsetof(nx_endpoint_v2, stop) + sizeof(api->endpoint->stop))
            profile->stop_endpoint = api->endpoint->stop;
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
        profile->local_accept = local_accept;
        if (role == NX_INBOUND || role == NX_OUTBOUND) {
            profile->stream = stream;
            profile->records = records;
            if (nx_stream_has_encode_into(stream)) profile->encode_into = stream->encode_into;
        }
        profile->datagram = role == NX_ENDPOINT ? datagram : nullptr;
        guard.release();
        return profile;
    }
    auto load(config::PluginSpec const& spec, bool inbound, bool udp) -> std::expected<Handle, std::string> {
        return load_role(spec, inbound ? NX_INBOUND : NX_OUTBOUND, udp);
    }
    auto load_service(config::PluginSpec const& spec) -> std::expected<Handle, std::string> {
        return load_role(spec, NX_SERVICE, false);
    }
    auto load_endpoint(config::PluginSpec const& spec) -> std::expected<Handle, std::string> {
        return load_role(spec, NX_ENDPOINT, false);
    }
}
