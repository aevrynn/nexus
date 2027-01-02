module;
#include "../../../include/nexus/protocol_stream_transform.h"
export module relay.stream_transform;
import std;
import config;
import net.stream_transform;
import relay.module_loader;
import relay.plugin_keys;
import relay.plugin_options;

export namespace relay::stream_transform {
    inline auto load(config::TransformOptions const& binding) -> std::expected<net::StreamTransformProfile, std::string> {
        if (!binding.options) return net::StreamTransformProfile{};
        auto module = relay::plugin_descriptor(binding.library, {}, NX_TRANSPORT);
        if (!module) return std::unexpected(std::move(module.error()));
        auto* table = nx_protocol_stream_transform(*module);
        if (!nx_stream_transform_valid(table)) return std::unexpected("missing stream transform role");
        plugin::Options options;
        if (auto result = options.assign(binding.options); !result) return std::unexpected(std::move(result.error()));
        auto value = net::StreamTransformProfile::bind(*table, plugin::key_services(), options.get());
        if (!value) {
            auto field = options.error();
            return std::unexpected(field.empty() ? "stream transform rejected its options"
                                                 : "invalid stream transform field " + field);
        }
        return value;
    }
}
