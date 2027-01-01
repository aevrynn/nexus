// Configuration-only code for connected filters. No callback here executes
// from a read or write loop. The configuration outlives every borrowed key.
module;
#include "../../../include/nexus/protocol_listener.h"
#include "../../../include/nexus/protocol_pool.h"
#include "../../../include/nexus/protocol_packet_stream.h"
#include "../../../include/nexus/protocol_multiplex.h"
#include "../../../include/nexus/protocol_secure_stream.h"
module relay.plugin;
import std;
import utility;
import encoding.base64;
import rulefile;
import config;
import relay.plugin_keys;
import relay.plugin_options;

namespace relay::plugin {
    static auto decode_key(std::string_view path, auto&& output)
        -> std::expected<std::size_t, std::string> {
        auto file = rulefile::read_private_file(path);
        if (!file) return std::unexpected("cannot read private key file");
        auto bytes = file->bytes();
        std::string_view value(bytes.data(), bytes.size());
        if (value.ends_with('\n')) {
            value.remove_suffix(1);
            if (value.ends_with('\r')) value.remove_suffix(1);
        }
        if constexpr (requires { output.resize(0); }) output.resize((value.size() / 4) * 3);
        auto count = encoding::decode_base64_strict(value, std::span<std::uint8_t>(output));
        if (!count || !*count) {
            utility::secure_zero(output.data(), output.size());
            return std::unexpected("invalid base64 key or key length");
        }
        return *count;
    }

    auto read_key(std::string_view path, std::span<std::uint8_t> output)
        -> std::expected<std::size_t, std::string> {
        return decode_key(path, output);
    }

    auto ConfigurationBatch::acquire(Descriptor api) -> std::expected<void*, std::string> {
        for (auto const& [descriptor, resource] : active_)
            if (api == descriptor) return resource.get();
        auto* ops = nx_protocol_resource(api, NX_RESOURCE_BATCH);
        if (!ops) return std::unexpected("invalid batch resource ABI");
        Entry value(ops->create(), ops->destroy);
        if (!value) return std::unexpected("cannot allocate plugin configuration resource");
        return active_.emplace_back(api, std::move(value)).second.get();
    }

    auto ListenerResources::acquire(Descriptor api) -> std::expected<std::shared_ptr<void>, std::string> {
        auto* ops = nx_protocol_resource(api, NX_RESOURCE_LISTENERS);
        if (!ops) return std::unexpected("invalid listener resource ABI");
        auto& slot = resources_[api];
        if (auto active = slot.lock()) return active;
        auto* raw = ops->create();
        if (!raw) return std::unexpected("cannot allocate shared listener resources");
        auto state = std::shared_ptr<void>(raw, ops->destroy);
        slot = state;
        return state;
    }

    namespace {
        auto configure_stream(Profile& profile, std::uint32_t role, std::uint32_t mode,
                              nx_keyed_v1 const* keyed) -> std::expected<void, std::string> {
            auto api = profile.api;
            auto cfg = profile.configuration;
            if (keyed) {
                if (keyed->first_record) {
                    profile.first_record = keyed->first_record(cfg);
                    if (profile.first_record && (!profile.records || !nx_record_valid(profile.first_record)))
                        return std::unexpected("invalid initial record description");
                }
                if (role == NX_INBOUND) {
                    profile.listener = nx_protocol_listener(api);
                } else if (mode == NX_PACKET_NATIVE) {
#ifdef MCPP_FEATURE_PACKET_FILTER
                    profile.filter = keyed->packets;
                    profile.split_families = keyed->modes & NX_PACKET_BY_FAMILY;
#else
                    return std::unexpected("native datagram filter unavailable in this build");
#endif
                }
                profile.uot_request = mode == NX_PACKET_STREAM && (keyed->modes & NX_PACKET_UOT);
            }
#ifndef MCPP_FEATURE_STREAM_DATAGRAMS
            if (role == NX_INBOUND && mode == NX_PACKET_STREAM)
                return std::unexpected("stream datagram listener unavailable in this build");
#endif
            if (auto* pool = nx_protocol_stream_pool(api)) {
                if (profile.filter) return std::unexpected("cannot reuse a native datagram carrier");
                profile.cache = pool->policy(cfg);
                if (profile.cache.write_capacity > 131072 ||
                    (profile.cache.idle_limit && !profile.cache.idle_ms) ||
                    (role == NX_INBOUND && (profile.cache.idle_limit || !profile.cache.idle_ms)))
                    return std::unexpected("invalid reusable stream policy");
#ifndef MCPP_FEATURE_STREAM_POOL
                if (profile.cache.idle_limit) return std::unexpected("stream pooling unavailable in this build");
#endif
                profile.pool = pool;
            }
            if (auto* packets = nx_protocol_packet_stream(api)) {
                if (profile.filter) return std::unexpected("packet stream cannot carry native datagrams");
#ifndef MCPP_FEATURE_PACKET_ROUTING
                if (role == NX_INBOUND) return std::unexpected("packet listener unavailable in this build");
#endif
                profile.packets = packets;
            }
            if (auto* limits = nx_protocol_constraints(api)) {
                profile.requirements = limits->requirements(cfg);
                if (limits->size >= offsetof(nx_stream_constraints_v1, handshake_capacity) +
                                    sizeof(limits->handshake_capacity) && limits->handshake_capacity) {
                    auto capacity = limits->handshake_capacity(cfg);
                    if (capacity > std::max(profile.handshake_capacity, api->handshake_limit))
                        return std::unexpected("invalid plugin handshake scratch size");
                    if (capacity) profile.handshake_capacity = capacity;
                }
                if (limits->size >= offsetof(nx_stream_constraints_v1, direct) + sizeof(limits->direct) &&
                    profile.transport && !profile.pool && !profile.records && !profile.stream)
                    profile.direct = limits->direct;
                constexpr auto known = NX_REQUIRE_TLS | NX_REQUIRE_TLS13 | NX_REQUIRE_DETACHABLE |
                    NX_REQUIRE_NO_GRPC | NX_REQUIRE_NO_HTTP_CHANNEL | NX_REQUIRE_NO_MUX |
                    NX_REQUIRE_NO_FINALMASK | NX_REQUIRE_NO_WEBSOCKET | NX_REQUIRE_TLS_OR_HTTP_CHANNEL;
                if (profile.requirements & ~known) return std::unexpected("unsupported stream carrier requirements");
            }
            return {};
        }

        auto load_keys(nx_keyed_v1 const& keyed, std::uint32_t role, std::uint32_t mode,
                       config::PluginSpec const& spec) -> std::expected<void*, std::string> {
            if (spec.structured_options || !keyed.prepare || !spec.host || spec.host->key_files.empty())
                return std::unexpected("this stream requires host-key-file and a method");
            auto const& files = spec.host->key_files;
            std::vector<std::vector<std::uint8_t>> storage(files.size());
            utility::scope_exit wipe{[&]() noexcept {
                for (auto& bytes : storage) utility::secure_zero(bytes.data(), bytes.size());
            }};
            std::vector<KeyView> keys;
            keys.reserve(files.size());
            for (std::size_t i = 0; i < files.size(); ++i) {
                auto size = decode_key(files[i], storage[i]);
                if (!size) return std::unexpected("host-key-file: " + size.error());
                keys.push_back({storage[i].data(), *size});
            }
            return keyed.prepare(key_services(), role, mode, spec.options.data(), spec.options.size(),
                                 keys.data(), keys.size());
        }
    }

    auto prepare_filter(Profile& profile, std::uint32_t role, std::uint32_t mode,
                        config::PluginSpec const& spec, ListenerResources* shared,
                        std::span<KeyView const> keys, ConfigurationBatch* batch) -> std::expected<void, std::string> {
        auto api = profile.api;
        if (!api || !(api->capabilities & role) || !api->release)
            return std::unexpected("unsupported filter role");
        auto* keyed = nx_protocol_keyed(api);
        auto* exchange = nx_protocol_exchange(api);
        bool const files = spec.host && !spec.host->key_files.empty();
        if (keyed && mode && ((mode != NX_PACKET_NATIVE && mode != NX_PACKET_STREAM) || !(keyed->modes & mode)))
            return std::unexpected("unsupported keyed stream packet mode");
        if (mode && !(api->capabilities & NX_DATAGRAMS))
            return std::unexpected("stream does not support datagrams");
        if (role == NX_INBOUND && nx_protocol_resource(api, NX_RESOURCE_LISTENERS)) {
            ListenerResources local;
            auto resource = (shared ? *shared : local).acquire(api);
            if (!resource) return std::unexpected(std::move(resource.error()));
            profile.resource = std::move(*resource);
        }
        if (exchange) {
            if (files) return std::unexpected("stream exchange cannot use host-key-file");
            profile.exchange = exchange;
        } else if (!keyed) {
            return std::unexpected("missing keyed stream factory");
        }
        profile.stream = api->stream;
        if (nx_stream_has_encode_into(api->stream)) profile.encode_into = api->stream->encode_into;
        profile.records = api->records;
        profile.transport = api->transport;
        if (!keys.empty()) {
            if (!keyed || !keyed->prepare || files) return std::unexpected("incompatible key source");
            profile.configuration = keyed->prepare(key_services(), role, mode, spec.options.data(), spec.options.size(),
                                                   keys.data(), keys.size());
        } else if (files || (keyed && !keyed->configure)) {
            auto value = load_keys(*keyed, role, mode, spec);
            if (!value) return std::unexpected(std::move(value.error()));
            profile.configuration = *value;
        } else {
            Options options;
            if (auto ok = options.assign(spec); !ok) return ok;
            ConfigurationBatch local;
            auto* resource = profile.resource.get();
            if (nx_protocol_resource(api, NX_RESOURCE_BATCH)) {
                auto prepared = (batch ? *batch : local).acquire(api);
                if (!prepared) return std::unexpected(std::move(prepared.error()));
                resource = *prepared;
            }
            profile.configuration = exchange
                ? exchange->prepare(host_services(), role, options.get(), resource)
                : keyed->configure(key_services(), role, mode, options.get(), resource);
            if (!profile.configuration)
                if (auto field = options.error(); !field.empty()) return std::unexpected("invalid plugin option: " + field);
        }
        if (!profile.configuration) return std::unexpected("plugin rejected configuration");
        return configure_stream(profile,role,mode,keyed);
    }

    auto bind_keyed(Descriptor api, bool inbound, std::string_view method, std::span<KeyView const> keys,
                    std::uint32_t mode) -> std::expected<Handle, std::string> {
        if (!api || keys.empty() || !nx_protocol_keyed(api)) return std::unexpected("missing keyed stream factory");
        auto profile = new_profile(api);
        if (!profile) return std::unexpected(std::move(profile.error()));
        config::PluginSpec spec{.options=std::string(method)};
        auto ok = prepare_filter(**profile, inbound ? NX_INBOUND : NX_OUTBOUND, mode, spec, nullptr, keys, nullptr);
        if (!ok) return std::unexpected(std::move(ok.error()));
        return std::move(*profile);
    }

    auto prepare_multiplex(Profile& profile, std::uint32_t role, bool secure, nx_options_v1 const* options)
        -> std::expected<void,std::string> {
        auto api = profile.api;
        auto* mux = nx_protocol_multiplex(api);
        if (!mux) return std::unexpected("missing multiplex stream factory");
        if (!secure && (mux->requirements & NX_MULTIPLEX_TLS))
            return std::unexpected("plugin requires authenticated TLS");
        profile.configuration = mux->prepare(host_services(), role, options, &profile.limits);
        if (!profile.configuration) return std::unexpected("plugin rejected multiplex configuration");
        if (!nx_multiplex_policy_valid(&profile.limits)) return std::unexpected("invalid multiplex policy");
        profile.multiplex = mux;
        profile.uot_request = mux->requirements & NX_MULTIPLEX_UOT;
        return {};
    }
}
