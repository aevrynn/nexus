#include "../include/nexus/protocol_wireguard.h"
#include "../include/nexus/protocol_mesh.h"
#include <cstdio>

import std;
import corosio;
import cli.tailscale_http;
import plugin.tailscale.config;
import plugin.tailscale.control;
import plugin.tailscale.control_messages;
import plugin.tailscale.derp;
import plugin.tailscale.derp_messages;
import plugin.tailscale.map_session;
import plugin.tailscale.paths;
import plugin.tailscale.snapshot;
import plugin.tailscale.device;
import plugin.tailscale.http;
import plugin.tailscale.relay;
import plugin.tailscale.services;
import relay.plugin_keys;
import relay.module_loader;

#include "support/tailscale_fixture.hpp"
#include "support/tailscale_device.hpp"

namespace {
    namespace d = tailscale::derp;

    auto require(bool condition, std::source_location loc = std::source_location::current()) -> void {
        if (!condition) {
            std::println(stderr, "DERP check failed at {}:{}", loc.file_name(), loc.line());
            std::exit(1);
        }
    }

    auto exercise_decoder() -> void {
        std::array<std::uint8_t, 8> payload{1,2,3,4,5,6,7,8};
        auto ping = d::encode_ping(d::Type::ping, payload).value();
        auto wire = ping;
        wire.append_range(ping);
        // Only a split frame requires a retained copy. Reuse the original
        // fragment immediately after returning from the receive callback.
        for (std::size_t split = 0; split < ping.size(); ++split) {
            d::Decoder decoder(payload.size());
            unsigned count = 0;
            auto accept = [&](d::Frame frame) {
                require(frame.type == d::Type::ping && std::ranges::equal(frame.payload, payload));
                if (!split || count == 1)
                    require(frame.payload.data() == wire.data() + count * ping.size() + d::header_size);
                ++count;
                return true;
            };
            auto first = std::vector<std::uint8_t>(wire.begin(), wire.begin() + split);
            require(decoder.receive(first, accept) && !count);
            std::ranges::fill(first, 0);
            require(decoder.receive(std::span(wire).subspan(split), accept));
            require(count == 2 && decoder.at_boundary() && !decoder.retained_bytes() && decoder.finish());
        }
        auto unexpected = [](d::Frame) { require(false); return false; };
        for (auto split : {0u, 3u}) {
            d::Decoder decoder(payload.size() - 1);
            require(decoder.receive(std::span(wire).first(split), unexpected));
            require(!decoder.receive(std::span(wire).subspan(split), unexpected));
            require(decoder.finish() == std::unexpected(d::Error::too_large));
        }
        d::Decoder truncated;
        require(truncated.receive(std::span(ping).first(ping.size() - 1), unexpected));
        require(truncated.finish() == std::unexpected(d::Error::truncated));
    }

    // The mesh host owns sockets now. Count real parser releases on the
    // public HTTP table, and close the transport once when signaled.
    struct Probe {
        corosio::tcp_socket socket;
        unsigned cancels{};
        static inline unsigned allocated{}, released{};

        explicit Probe(corosio::io_context& io) : socket(io) {}
        static auto parser(std::size_t maximum) -> nx_mesh_reply* {
            ++allocated;
            return cli::tailscale_endpoint::http_client::api.reply(maximum);
        }
        static auto discard(nx_mesh_reply* reply) -> void {
            ++released;
            cli::tailscale_endpoint::http_client::api.discard(reply);
        }
        static auto cancel(void* context, std::size_t slot) -> void {
            auto& self = *static_cast<Probe*>(context);
            require(slot == 1 && self.socket.is_open());
            ++self.cancels;
            self.socket.close();
        }
    };

    enum class Failure { timeout, early_eof, short_write, rejected_upgrade, bad_pin };

    auto exercise(Failure failure) -> void {
        auto context = corosio::make_io_context(false);
        Probe probe(context);
        require(!probe.socket.open());
        nx_ip_host_v1 ip{.version = NX_IP_HOST_ABI, .size = sizeof(nx_ip_host_v1), .context = &probe};
        auto http = cli::tailscale_endpoint::http_client::api;
        http.reply = Probe::parser;
        http.discard = Probe::discard;
        nx_mesh_host_v1 mesh{
            .version = NX_MESH_HOST_ABI, .size = sizeof(nx_mesh_host_v1),
            .local = {.ip = {4, {127, 0, 0, 1}}, .port = 10000},
            .http = &http, .signal = Probe::cancel
        };

        auto const& keys = mesh_fixture::keys();
        tailscale::Services services{keys, mesh_fixture::port()};
        tailscale::Config config(services, 0);
        tailscale::Key machine{}, secret{};
        std::iota(machine.begin(), machine.end(), 1);
        std::iota(secret.begin(), secret.end(), 33);
        require(config.identify({.device = {machine.data(), machine.size()}, .node = {secret.data(), secret.size()},
                                 .platform = {"test", 4}}));
        require(config.identity.has_value());
        auto device = std::make_unique<tailscale::Device>(services, ip, mesh, 1, config.device, secret);
        tailscale::Channel channel{ip, mesh, 1};
        constexpr std::uint64_t now = 1'000'000, deadline = 2'000'000;
        channel.start(deadline);
        auto before = Probe::released;
        {
            auto pin = config.identity->device.public_key();
            require(bool(pin));
            tailscale::RelayConnection connection(*device, channel, *config.identity, "localhost", *pin, now);
            require(Probe::allocated == before + 1);
            std::array<std::uint8_t, 256> output;
            nx_mesh_event event{.slot = 1, .generation = channel.generation, .now_ns = now,
                .kind = NX_MESH_WRITE, .output = output.data(), .capacity = output.size()};
            if (failure == Failure::timeout) event.now_ns = deadline;
            if (failure == Failure::short_write) event.capacity = 1;
            auto result = connection.event(event);
            if (failure != Failure::timeout && failure != Failure::short_write) {
                require(result == NX_MESH_TRANSFER && event.written > 0);
                auto upgrade = std::string_view(reinterpret_cast<char const*>(output.data()), event.written);
                require(upgrade.starts_with("GET /derp HTTP/1.1\r\n") && upgrade.contains("Upgrade: DERP\r\n"));
                event.kind = NX_MESH_SENT;
                require(connection.event(event) == NX_MESH_IDLE);
                event.kind = NX_MESH_WRITE;
                event.written = 0;
                require(connection.event(event) == NX_MESH_IDLE && !event.written);
                if (failure == Failure::early_eof) {
                    event.kind = NX_MESH_EOF;
                    result = connection.event(event);
                } else {
                    std::string reply = failure == Failure::rejected_upgrade ?
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n" :
                        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: DERP\r\nConnection: Upgrade\r\n\r\n";
                    if (failure == Failure::bad_pin) {
                        auto other = *pin;
                        other[0] ^= 1;
                        auto wire = d::encode_server_key(other);
                        require(bool(wire));
                        reply.append(reinterpret_cast<char const*>(wire->data()), wire->size());
                    }
                    event.kind = NX_MESH_INPUT;
                    event.input = reinterpret_cast<std::uint8_t const*>(reply.data());
                    event.length = 6;
                    require(connection.event(event) == NX_MESH_IDLE);
                    event.input += event.length;
                    event.length = reply.size() - event.length;
                    result = connection.event(event);
                }
            }
            require(result == NX_MESH_CLOSE && !connection.ready());
            channel.cancel();
            channel.cancel();
            require(!channel.active && !probe.socket.is_open());
        }
        require(probe.cancels == 1);
        require(Probe::released == before + 1 && Probe::allocated == Probe::released);
    }
}

#include "tailscale_relay_flow.hpp"

auto main() -> int {
    tailscale::ParseScope scope(mesh_fixture::keys());
    exercise_decoder();
    exercise_relay_flow();
    std::array<std::uint8_t, 8> token{0, 1, 2, 3, 4, 5, 6, 255};
    auto reference = d::encode_ping(d::Type::pong, token);
    require(reference && std::ranges::equal(*reference, d::encode_pong(token)));
    for (auto failure : {Failure::timeout, Failure::early_eof, Failure::short_write, Failure::rejected_upgrade,
                         Failure::bad_pin}) exercise(failure);
    std::println("DERP startup, recovery, fragmented reads, coalesced wakes and paced queue passed");
}
