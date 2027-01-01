#include "../include/nexus/protocol_control.h"
import std;
import config;
import platform.os_fs;
import relay.module_loader;
import relay.plugin;
import relay.plugin_options;
#include "support/stream_credentials.hpp"

extern "C" auto nx_builtin_tor() -> nx_protocol_v4 const*;

namespace {
    auto require(auto const& condition, std::source_location loc = std::source_location::current()) -> void {
        if (!static_cast<bool>(condition)) {
            std::println(std::cerr, "FAIL {}:{}", loc.file_name(), loc.line());
            std::exit(1);
        }
    }

    using Handle = std::unique_ptr<void, void (*)(void*)>;

    auto tor_spec(std::string_view fields = {}) -> config::PluginSpec {
        config::PluginSpec spec{.library = "module:tor"};
        if (!fields.empty()) spec.structured_options = config::PluginSpec::parse_options(fields).value();
        return spec;
    }

    auto socks(nx_protocol_v4 const* module) -> void {
        auto setup = nx_protocol_setup(module);
        require(nx_setup_role_valid(module, setup));
        require(setup->requirements == NX_SETUP_REMOTE_DOMAIN);
        config::TcpProxyOutbound server{.protocol = config::TcpProxyProtocol::plugin, .host = "127.0.0.1", .port = 9050};
        auto prepare = [&](config::PluginSpec const& spec) {
            relay::plugin::Options options;
            require(options.assign(spec, &server));
            return Handle{setup->prepare(nullptr, options.get()), module->release};
        };
        require(!prepare({.library = "module:tor", .options = "invalid"}));
        require(!prepare({.library = "module:tor", .options = "shared"}));
        auto isolated = prepare(tor_spec());
        auto shared = prepare(tor_spec("isolate-streams #false"));
        require(isolated && shared);

        constexpr std::string_view onion = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion";
        nx_destination target{.network = NX_TCP, .length = onion.size(), .port = 443};
        std::ranges::copy(onion, target.host);
        std::vector<std::uint8_t> bytes(module->handshake_capacity);
        std::vector<std::uint64_t> state(setup->words);
        std::size_t count{};
        auto step = [&](Handle const& config, std::size_t received) {
            return setup->step(config.get(), state.data(), &target, bytes.data(), bytes.size(), received, &count);
        };
        auto method = [&](Handle const& config, bool username) {
            std::ranges::fill(state, 0);
            require(step(config, 0) == NX_WRITE && bytes[0] == 5 && bytes[2] == 0);
            if (config == isolated) require(count == 4 && bytes[1] == 2 && bytes[3] == 2);
            else require(count == 3 && bytes[1] == 1);
            require(step(config, 0) == NX_READ && count == 2);
            bytes[0] = 5;
            bytes[1] = username ? 2 : 0;
        };
        auto connected = [&](Handle const& config, std::uint8_t family, std::size_t response_size) {
            require(step(config, 2) == NX_WRITE);
            require(bytes[0] == 5 && bytes[1] == 1 && bytes[2] == 0 && bytes[3] == 3 && bytes[4] == onion.size());
            require(std::ranges::equal(std::span(bytes).subspan(5, onion.size()), onion));
            require(count == onion.size() + 7 && bytes[count - 2] == 1 && bytes[count - 1] == 187);
            require(step(config, 0) == NX_READ && count == 4);
            bytes[0] = 5; bytes[1] = bytes[2] = 0; bytes[3] = family;
            require(step(config, 4) == NX_READ);
            if (family == 3) {
                require(count == 1);
                bytes[0] = static_cast<std::uint8_t>(response_size - 2);
                require(step(config, 1) == NX_READ);
            }
            require(count == response_size);
            std::fill_n(bytes.begin(), count, 0);
            require(step(config, response_size) == NX_READY && !count);
            require(step(config, 0) < 0);
        };
        method(shared, true);
        require(step(shared, 2) < 0);
        method(shared, false);
        connected(shared, 1, 6);
        method(isolated, false);
        connected(isolated, 4, 18);
        for (int attempt = 1; attempt <= 2; ++attempt) {
            method(isolated, true);
            require(step(isolated, 2) == NX_WRITE && bytes[0] == 1 && bytes[1] == 11);
            require(std::ranges::equal(std::span(bytes).subspan(2, 11), std::format("nexus-iso-{}", attempt)));
            require(bytes[13] && count == 14u + bytes[13]);
            require(step(isolated, 0) == NX_READ && count == 2);
            bytes[0] = 1; bytes[1] = 0;
            connected(isolated, 3, 257);
        }
        method(isolated, true);
        require(step(isolated, 1) < 0);
        method(isolated, true);
        require(step(isolated, 2) == NX_WRITE);
        require(step(isolated, 0) == NX_READ && count == 2);
        bytes[0] = 1; bytes[1] = 1;
        require(step(isolated, 2) < 0);
        std::ranges::fill(state, 0);
        target.network = NX_UDP;
        require(step(isolated, 0) < 0);
    }

    auto configuration() -> void {
        config::TcpProxyOutbound server{.protocol = config::TcpProxyProtocol::plugin, .host = "localhost", .port = 9050};
        auto outbound = [&](config::PluginSpec const& spec) {
            return relay::plugin::load(spec, false, false, false, nullptr, nullptr, nullptr, &server);
        };
        require(outbound(tor_spec()));
        server.host = "192.0.2.10";
        auto denied = outbound(tor_spec());
        require(!denied && denied.error().contains("allow-remote-socks"));
        auto allowed = tor_spec("allow-remote-socks #true\nisolate-streams #false");
        auto out = outbound(allowed);
        require(out && (*out)->setup && (*out)->setup->requirements == NX_SETUP_REMOTE_DOMAIN);
        require(!outbound(tor_spec("allow-remote-socks #true\nisolate-streams \"shared\"")));
        require(!outbound(tor_spec("allow-remote-socks #true\nallow-remote-socks #false")));

        for (auto length : {1, 3, 31, 33}) {
            stream_test::Credential cookie(std::string(length, 'c'));
            auto wrong = tor_spec(std::format("control-cookie-file \"{}\"", cookie.path.generic_string()));
            auto rejected = relay::plugin::load_service(wrong);
            require(!rejected && rejected.error().contains("control-cookie-file"));
        }
        stream_test::Credential injected("bad\r\nSIGNAL SHUTDOWN");
        auto bad = tor_spec(std::format("control-password-file \"{}\"", injected.path.generic_string()));
        require(!relay::plugin::load_service(bad));
        require(outbound(allowed));
        for (auto option : {"control-port 0", "control-port 65536", "control-port \"9051\"",
                            "unknown #true", "control-host \"a\"\ncontrol-host \"b\"",
                            "control-password \"inline\"", "cookie-hex \"deadbeef0102\""}) {
            require(!relay::plugin::load_service(tor_spec(option)));
        }
    }

    auto control(nx_protocol_v4 const* module) -> void {
        auto table = nx_protocol_control(module);
        require(nx_control_valid(table));
        require(table->max_reply == 16384 &&
                table->actions == (NX_CONTROL_QUERY_STATUS | NX_CONTROL_REFRESH_IDENTITY));
        require(module->service && module->service->start && module->service->stop);
        auto execute = [&](config::PluginSpec const& spec, std::string_view expected_login) {
            auto profile = relay::plugin::load_service(spec);
            require(profile);
            auto state = (*profile)->configuration;
            nx_control_stream stream{};
            auto open = [&](std::uint32_t action, std::string_view key = {}) {
                return table->open(state, action, {key.data(), key.size()}, &stream);
            };
            require(open(NX_CONTROL_QUERY_STATUS) && !stream.session);
            require(module->service->start(state, nullptr, nullptr) == NX_READY);
            require(module->service->start(state, nullptr, nullptr) < 0);
            require(open(NX_CONTROL_QUERY_STATUS, "bad\r\nSIGNAL SHUTDOWN") && !stream.session);
            require(open(NX_CONTROL_REFRESH_IDENTITY, "unused") && !stream.session);
            auto request = [&](std::uint32_t action, std::string_view key, std::string_view command,
                               std::string_view reply, int expected, bool eof = false) {
                require(!open(action, key) && stream.session);
                Handle session{stream.session, table->close};
                require(stream.port == 9051 && std::string_view(stream.host.data, stream.host.size) == "127.0.0.1");
                nx_control_result result{};
                auto step = [&](std::string_view prefix, bool final = false) {
                    return table->step(session.get(), {prefix.data(), prefix.size()}, final, &result);
                };
                auto output = [&] { return std::string_view(result.output.data, result.output.size); };
                require(step({}) == NX_WRITE && output() == expected_login);
                require(step({}) == NX_READ_PREFIX && step("250 O") == NX_READ_PREFIX);
                require(step("250 OK\r\n") == NX_WRITE && output() == command);
                require(step({}) == NX_READ_PREFIX);
                if (expected == NX_READY) {
                    for (std::size_t split = 1; split < reply.size(); ++split)
                        require(step(reply.substr(0, split)) == NX_READ_PREFIX);
                }
                require(step(reply, eof) == expected);
                if (expected == NX_READY) {
                    require(result.code == 250 && !result.error);
                    if (action == NX_CONTROL_QUERY_STATUS) require((result.flags & NX_CONTROL_PROGRESS) && result.progress == 100);
                    require(step({}) < 0);
                } else require(result.error);
            };

            request(NX_CONTROL_QUERY_STATUS, {}, "GETINFO status/bootstrap-phase\r\n",
                "250+data=\r\n500 ignore\r\n.\r\n250-status/bootstrap-phase=NOTICE BOOTSTRAP PROGRESS=100 TAG=done\r\n250 OK\r\n",
                NX_READY);
            request(NX_CONTROL_QUERY_STATUS, "version", "GETINFO version\r\n", "551 unknown\r\n", -1);
            request(NX_CONTROL_REFRESH_IDENTITY, {}, "SIGNAL NEWNYM\r\n", "250-continue\r\n", -1, true);
            request(NX_CONTROL_REFRESH_IDENTITY, {}, "SIGNAL NEWNYM\r\n", {}, -1, true);
            request(NX_CONTROL_QUERY_STATUS, {}, "GETINFO status/bootstrap-phase\r\n",
                    "250-" + std::string(table->max_reply - 4, 'x'), -1);
            request(NX_CONTROL_REFRESH_IDENTITY, {}, "SIGNAL NEWNYM\r\n", "malformed\r\n", -1);
            request(NX_CONTROL_REFRESH_IDENTITY, {}, "SIGNAL NEWNYM\r\n", "250 OK\r\n", NX_READY);
            require(!open(NX_CONTROL_QUERY_STATUS));
            Handle aborted{stream.session, table->close};
            nx_control_result error{};
            require(table->step(aborted.get(), {}, 0, &error) == NX_WRITE);
            require(table->step(aborted.get(), {"515 failure\r\n", 13}, 0, &error) < 0 &&
                    error.code == 515 && error.error);
            aborted.reset();
            module->service->stop(state);
            require(open(NX_CONTROL_QUERY_STATUS) && !stream.session);
            require(module->service->start(state, nullptr, nullptr) == NX_READY);
            module->service->stop(state);
        };
        execute(tor_spec(), "AUTHENTICATE\r\n");
        stream_test::Credential password("a\"b\\c\r\n");
        auto password_field = std::format("control-password-file \"{}\"", password.path.generic_string());
        execute(tor_spec(password_field), "AUTHENTICATE \"a\\\"b\\\\c\"\r\n");
        std::array<char, 32> raw{};
        std::iota(raw.begin(), raw.end(), 0);
        stream_test::Credential cookie(std::string_view{raw.data(), raw.size()});
        auto cookie_field = std::format("control-cookie-file \"{}\"", cookie.path.generic_string());
        execute(tor_spec(cookie_field), "AUTHENTICATE 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\r\n");
        require(!relay::plugin::load_service(tor_spec(password_field + "\n" + cookie_field)));
    }
}

auto main() -> int {
    auto module = relay::module_descriptor("tor", NX_OUTBOUND | NX_SERVICE);
    require(module && *module == nx_builtin_tor());
    auto alias = relay::plugin_descriptor("module:tor", {}, NX_SERVICE);
    require(alias && *alias == *module);
    configuration();
    socks(*module);
    control(*module);
    std::println("Tor setup, per-stream isolation, domain forwarding, ControlPort lifecycle and replies passed");
}
