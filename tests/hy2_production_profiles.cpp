#include "../include/nexus/protocol_keyed.h"
#include "../include/nexus/protocol_quic_profile.h"
import std;
import config;
import platform.os_fs;
import plugin.hysteria2.auth;
import plugin.hysteria2.wire;
import plugin.hysteria2.profile;
import plugin.hysteria2.options;
import relay.plugin;
import relay.plugin_options;
import quic.transport_options;
#include "support/stream_credentials.hpp"

namespace h = hy2_plugin;
namespace {
    auto users(std::string_view first, std::string_view second) -> std::unique_ptr<h::Profile> {
        stream_test::Credential a(first), b(second);
        auto block = config::PluginSpec::parse_options(std::format(R"(authentication {{
                user "first" password-file="{}"
                user "second" password-file="{}"
            }}
)",a.path.generic_string(),b.path.generic_string()));
        if (!block) throw std::runtime_error(block.error());
        config::PluginSpec spec{.library="builtin:hysteria2",.structured_options=std::move(*block)};
        relay::plugin::Options options;
        if (!options.assign(spec)) return {};
        nx_quic_settings settings{};
        auto* profile = h::prepare(relay::plugin::host_services(),NX_INBOUND,options.get(),&settings);
        return std::unique_ptr<h::Profile>{static_cast<h::Profile*>(profile)};
    }
}

auto main() -> int {
    for (auto invalid : {""," bad","bad ","bad\nheader","bad\rheader","second-password"})
        if (users(invalid,"second-password")) return 1;
    std::string large(256,'x');
    if (users(large,"second-password")) return 2;
    large.pop_back();
    if (!users(large,"second-password")) return 3;
    auto profile = users("first-password\n","second-password");
    if (!profile || profile->users.size() != 2) return 4;
    if (profile->authenticate("first-password") != &profile->users[0] ||
        profile->authenticate("second-password") != &profile->users[1] ||
        profile->authenticate("first-passwore")) return 5;
    auto const& password = profile->users[1].password;
    std::array headers{h::field(":method","POST"),h::field(":scheme","https"),h::field(":authority","hysteria"),
        h::field(":path","/auth"),h::field("hysteria-auth",{reinterpret_cast<char const*>(password.data()),password.size()}),
        h::field("hysteria-cc-rx","0")};
    auto parsed = h::read_headers(headers,true);
    if (!parsed || profile->authenticate(parsed->secret) != &profile->users[1]) return 7;
    quic::TransportOptions options;
    options.enable_datagrams = true;
    using Profile = quic::TransportProfile<16,16384>;
    auto parameters = Profile::parameters(options);
    auto settings = Profile::settings(options);
    if (!parameters || !settings) return 8;
    if (parameters->initial_max_streams_bidi != 16 || parameters->initial_max_stream_data_bidi_remote != 16384 ||
        parameters->initial_max_streams_uni != 3 || parameters->max_datagram_frame_size != 65535) return 9;
    options.enable_datagrams = false;
    if (Profile::parameters(options)->max_datagram_frame_size) return 10;
    options.handshake_timeout = std::chrono::milliseconds(0);
    if (Profile::settings(options) || Profile::parameters(options)) return 11;
    options.handshake_timeout = std::chrono::seconds(10);
    options.native_bytes = 65535;
    if (Profile::settings(options)) return 12;
    std::println("Hy2 credential ownership, HTTP3 auth, windows, timeout, UDP and budget validation passed");
}
