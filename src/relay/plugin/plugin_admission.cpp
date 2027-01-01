module;
#include "../../../include/nexus/protocol_admission.h"
#include "../../../include/nexus/protocol_listener.h"
#include "../../../include/nexus/protocol_multiplex.h"
module relay.plugin;
import std;
import config;
import containers.flat_hash_set;
import crypto;
import relay.module_loader;
import relay.plugin_options;

namespace relay::plugin {
    static auto wrap_filter(Handle owner, config::StreamInbound const& settings)
        -> std::expected<Admission,std::string> {
        Admission result;
        if (owner->multiplex) result.multiplex = std::move(owner);
        else result.filter = std::move(owner);
        result.owned_alpn = settings.alpn;
        result.preferences.reserve(result.owned_alpn.size());
        for (auto const& id : result.owned_alpn) result.preferences.push_back(id);
        if (result.preferences.empty()) {
            if (settings.grpc) result.required = "h2";
            else if (settings.transport) result.required = "http/1.1";
        }
        return result;
    }

    [[gnu::cold, clang::minsize]] auto load_admission(config::PluginSpec const& spec,
                        config::StreamInbound const& settings, ListenerResources* shared)
        -> std::expected<Admission, std::string> {
#ifndef MCPP_FEATURE_STREAM_ADMISSION
        return std::unexpected("TLS stream admission is unavailable in this build");
#else
        if (settings.transport && settings.grpc) return std::unexpected("choose one listener carrier");
        if (spec.host)
            return std::unexpected("TLS stream admission does not use worker host options");
        auto loaded = plugin_descriptor(spec.library, spec.protocol, NX_INBOUND);
        if (!loaded) return std::unexpected(std::move(loaded.error()));
        auto* root = *loaded;
        if (auto* keyed = nx_protocol_keyed(root)) {
            if (!settings.users.empty() || settings.fallback || !settings.fallback_for_alpn.empty())
                return std::unexpected("filter listener credentials belong in plugin options");
            auto bound = new_profile(root);
            if (!bound) return std::unexpected(std::move(bound.error()));
            auto mode = keyed->modes & NX_PACKET_STREAM;
            auto ok = prepare_filter(**bound, NX_INBOUND, mode, spec, shared, {}, nullptr);
            if (!ok) return std::unexpected(std::move(ok.error()));
            return wrap_filter(std::move(*bound), settings);
        }
        if (settings.users.empty()) return std::unexpected("missing stream listener credentials");
        Options options;
        if (auto ok = options.assign(spec); !ok) return std::unexpected(std::move(ok.error()));
        if (options.get()->passwords) return std::unexpected("listener options cannot add password files");
        containers::FlatHashSet<std::string_view> unique;
        if (settings.users.size() > 1) unique.reserve(settings.users.size());
        options.reserve_files(settings.users.size());
        for (auto const& user : settings.users) {
            if (user.name.empty() || user.name.size() > 255 || user.name.contains('\0') ||
                (settings.users.size() > 1 && !unique.insert(user.name).second))
                return std::unexpected("invalid or duplicate listener user name");
            options.add_password(user.password_file);
        }
        if (nx_protocol_multiplex(root)) {
            if (settings.fallback || !settings.fallback_for_alpn.empty() || (settings.multiplex && settings.multiplex->enabled))
                return std::unexpected("multiplex listener does not accept fallback or nested multiplexing");
            auto candidate = new_profile(root);
            if (!candidate) return std::unexpected(std::move(candidate.error()));
            auto ok = prepare_multiplex(**candidate, NX_INBOUND, true, options.get());
            if (!ok) return std::unexpected(std::move(ok.error()));
            return wrap_filter(std::move(*candidate), settings);
        }
        auto* api = nx_protocol_admission(root);
        if (!nx_admission_valid(api)) return std::unexpected("invalid TLS stream admission ABI");
        if (bool(spec.structured_options) != bool(root->capabilities & NX_KDL_OPTIONS))
            return std::unexpected("plugin options format mismatch");
        std::string storage;
        auto serialized = spec.option_text(storage);
        if (!serialized) return std::unexpected(std::move(serialized.error()));
        auto text = [](std::string_view v) -> nx_text_view { return {v.data(), v.size()}; };
        std::vector<nx_text_view> names, alpn;
        names.reserve(settings.users.size());
        for (auto const& user : settings.users) names.push_back(text(user.name));
        alpn.reserve(settings.alpn.size());
        for (auto const& id : settings.alpn) alpn.push_back(text(id));
        nx_backend_view fallback{};
        if (settings.fallback) fallback = {{}, settings.fallback->host.size(), settings.fallback->port};
        std::vector<nx_backend_view> overrides;
        overrides.reserve(settings.fallback_for_alpn.size());
        for (auto const& [protocol, target] : settings.fallback_for_alpn)
            overrides.emplace_back(text(protocol), target.host.size(), target.port);
        nx_admission_config cfg{
            NX_ADMISSION_ABI, sizeof(cfg),
            settings.grpc ? NX_CARRIER_GRPC : settings.transport ? NX_CARRIER_HTTP : NX_CARRIER_TLS,
            options.get()->passwords, names.data(), alpn.data(), alpn.size(),
            settings.fallback ? &fallback : nullptr, overrides.data(), overrides.size(),
            [](std::uint8_t const* a, std::uint8_t const* b, std::size_t n) noexcept -> int {
                return a && b && crypto::constant_time_equal({a, n}, {b, n});
            },
            text(*serialized)
        };
        void* state = nullptr;
        switch (api->prepare(host_services(), &cfg, &state)) {
        case NX_READY: break;
        case NX_INVALID_NAME: return std::unexpected("invalid or duplicate listener user name");
        case NX_DUPLICATE_KEY: return std::unexpected("duplicate listener password");
        case NX_INVALID_BACKEND: return std::unexpected("invalid fallback target");
        case NX_INVALID_ALPN: return std::unexpected("invalid listener ALPN or fallback");
        case NX_ADMISSION_MEMORY: return std::unexpected("cannot allocate stream listener");
        default: return std::unexpected("plugin rejected listener configuration");
        }
        if (!state) return std::unexpected("missing stream listener");
        Admission result;
        result.api = api;
        result.listener = decltype(result.listener)(state, api->destroy);
        result.datagrams = root->capabilities & NX_DATAGRAMS;
        result.framing = Profile::framing_for(root);
        std::size_t count = 0;
        int required = 0;
        auto* values = api->preferences(state, &count, &required);
        if ((count && !values) || (required && count != 1) || count > 32767)
            return std::unexpected("invalid listener ALPN preferences");
        if (!required) result.preferences.reserve(count);
        std::size_t wire = 0;
        for (std::size_t i = 0; i < count; ++i) {
            if (!values[i].data || !values[i].size || values[i].size > 255 ||
                (wire += 1 + values[i].size) > 65535)
                return std::unexpected("invalid listener ALPN");
            std::string_view name(values[i].data, values[i].size);
            if (required) result.required = name;
            else result.preferences.push_back(name);
        }
        return result;
#endif
    }
}
