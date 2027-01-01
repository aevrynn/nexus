#pragma once
#include "vless_fixture.hpp"

namespace vless_fixture {
    inline auto profile(bool server, bool vision = false, std::string_view encryption_spec = {},
                        std::string_view packet = {}) -> relay::plugin::Handle {
        auto* api = nx_builtin_vless();
        auto* rules = nx_protocol_constraints(api);
        if (!nx_stream_constraints_valid(rules)) return {};
        Credentials credentials;
        auto settings = config(credentials, server, vision, encryption_spec, packet);
        if (!settings) return {};
        auto capacity = rules->handshake_capacity(settings.get());
        auto result = std::make_shared<relay::plugin::Profile>(api, settings.get(), capacity, api->result_capacity);
        (void)settings.release();
        result->requirements = rules->requirements(result->configuration);
        result->transport = api->transport;
        result->packets = nx_protocol_packet_stream(api);
        result->direct = rules->direct;
        return result;
    }
}
