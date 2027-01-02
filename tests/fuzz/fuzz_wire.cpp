// Keep the six wire selectors stable for existing libFuzzer corpora.
#include "../../include/nexus/protocol_quic_profile.h"
#include <cstring>
import std;
import config;
import crypto;
import dns.message;
import plugin.hysteria2.wire;
import plugin.openvpn.wire;
import plugin.shadowsocks.wire;
import plugin.tailscale.derp_messages;
import plugin.tuic.profile;
import plugin.tuic.wire;
import relay.module_loader;
import relay.plugin;
import relay.plugin_options;
import relay.quic_application_profile;
import relay.quic_role_binding;
import tls.schedule;
#include "../support/tuic_port.hpp"

namespace {
    using Bytes = std::span<std::uint8_t const>;
    namespace hy2 = hy2_plugin;
    namespace derp = tailscale::derp;
    namespace qa = relay::quic_app;

    // Make inline parser outcomes observable under optimization.
    auto observe(bool accepted) noexcept -> void {
        static volatile bool result;
        result = accepted;
    }

    auto fuzz_hysteria2(Bytes payload) -> void {
        std::size_t step = 1 + payload.front() % 23;
        for (bool request : {true,false}) {
            hy2::Header parser;
            auto input = payload;
            while (!input.empty()) {
                auto chunk = input.first(std::min(step,input.size()));
                input = input.subspan(chunk.size());
                auto status = parser.feed(chunk,request,true,input.empty());
                if (status != hy2::Parse::more) {
                    observe(status != hy2::Parse::malformed);
                    break;
                }
            }
        }
        observe(hy2::parse(payload).has_value());
    }

    // TUIC parses UUIDs in prepare() and stream commands in the application
    // table. Reuse immutable settings across inputs, never connection state.
    struct Tuic {
        relay::plugin::Options client_options;
        qa::Binding server;
        std::vector<std::uint8_t> authenticate;

        static auto prepare(qa::Binding& binding,relay::plugin::Options const& options,Bytes uuid) -> void {
            auto* api = binding.descriptor;
            auto view = *options.get();
            // Substitute only the fixed fixture's file indices. Corpus bytes
            // are never used as paths or passed to a filesystem operation.
            view.context = &uuid;
            view.invalid_field = nullptr;
            view.open_counter = nullptr;
            view.read_file = [](void* context,std::size_t index,nx_option_text* out) -> int {
                auto id = *static_cast<Bytes const*>(context);
                if (index > 1) return -1;
                *out = index == 0 ? nx_option_text{reinterpret_cast<char const*>(id.data()),id.size()}
                                  : nx_option_text{"fixture",7};
                return 0;
            };
            auto* context = binding.factory->prepare(relay::plugin::host_services(), binding.role, &view, &binding.settings);
            binding.configuration_ = decltype(binding.configuration_)(context, qa::RoleBinding::Release{api->release});
            if (!binding.configuration() && binding.server) throw std::runtime_error(api->name);
        }

        Tuic() {
            auto descriptor = relay::module_descriptor("tuic",NX_INBOUND | NX_OUTBOUND);
            if (!descriptor) throw std::runtime_error(descriptor.error());
            auto* api = server.descriptor = *descriptor;
            server.role = NX_INBOUND;
            server.server = true;
            server.application = static_cast<nx_quic_application_v1 const*>(
                nx_protocol_extension(api,NX_QUIC_APPLICATION_EXTENSION,NX_QUIC_APPLICATION_ABI));
            server.tunnel = static_cast<nx_quic_tunnel_v1 const*>(
                nx_protocol_extension(api,NX_QUIC_TUNNEL_EXTENSION,NX_QUIC_TUNNEL_ABI));
            server.factory = static_cast<nx_quic_profile_v1 const*>(
                nx_protocol_extension(api,NX_QUIC_PROFILE_EXTENSION,NX_QUIC_PROFILE_ABI));
            if (!api->release || !nx_quic_application_valid(server.application) ||
                !nx_quic_profile_valid(server.factory,server.tunnel))
                throw std::runtime_error("incompatible TUIC fixture");

            relay::plugin::Options listener;
            config::PluginSpec spec{.library="module:tuic"};
            spec.structured_options = config::PluginSpec::parse_options(
                R"(authentication { user "u" uuid-file="/uuid" password-file="/pass"; })").value();
            if (!listener.assign(spec)) throw std::runtime_error("invalid TUIC inbound fixture");
            spec.structured_options = config::PluginSpec::parse_options(
                R"(authentication { uuid-file "/uuid"; password-file "/pass"; })").value();
            if (!client_options.assign(spec)) throw std::runtime_error("invalid TUIC outbound fixture");
            constexpr std::string_view fixture = "11111111-1111-1111-1111-111111111111";
            Bytes uuid{reinterpret_cast<std::uint8_t const*>(fixture.data()),fixture.size()};
            prepare(server,listener,uuid);
            qa::Binding client;
            prepare_client(client,uuid);
            if (!client.configuration()) throw std::runtime_error("TUIC client fixture rejected");
            tuic_test::Port port(client);
            if (port.signal() || port.writes.size() != 1) throw std::runtime_error("TUIC fixture handshake failed");
            authenticate = std::move(port.writes.front());
        }

        auto prepare_client(qa::Binding& client,Bytes uuid) const -> void {
            client.descriptor = server.descriptor;
            client.role = NX_OUTBOUND;
            client.application = server.application;
            client.tunnel = server.tunnel;
            client.factory = server.factory;
            prepare(client,client_options,uuid);
        }

        auto parse(Bytes payload) const -> void {
            observe(tuic_plugin::read_target(payload,NX_UDP).has_value());
            observe(tuic_plugin::read_target(payload,NX_TCP).has_value());
            observe(tuic_plugin::decode_packet(payload).has_value());
            // Include the optional trailing newline accepted by the host.
            if (payload.size() >= 36 && payload.size() <= 38) {
                qa::Binding client;
                prepare_client(client,payload);
                observe(client.configuration() != nullptr);
            }

            tuic_test::Port pending(server);
            if (pending.signal()) std::abort();
            observe(pending.command(payload) == NX_QUIC_OK);

            tuic_test::Port established(server);
            if (established.signal() || established.command(authenticate)) std::abort();
            // A CONNECT uses a bidirectional stream. Dissociate and packet
            // commands use unidirectional streams, with independent offsets.
            auto split = std::min<std::size_t>(1 + payload.back() % 32,payload.size());
            for (bool uni : {false,true}) {
                nx_quic_stream stream{uni ? 6 : 0,nullptr};
                unsigned flags = uni ? NX_QUIC_UNIDIRECTIONAL : 0;
                auto rc = established.data(stream,payload.first(split),flags);
                if (!rc) rc = established.data(stream,payload.subspan(split),flags | NX_QUIC_END,split);
                observe(rc == NX_QUIC_OK);
                (void)established.event(stream,NX_QUIC_STREAM_DESTROY);
            }
            observe(established.datagram(payload) == NX_QUIC_OK);
        }
    };

    auto fuzz_ss2022(Bytes payload) -> void {
        observe(ss2022::read_request(payload).has_value());
        for (auto binding : {0u,16u,32u}) observe(ss2022::read_prefix(payload,1700000000ull,binding).has_value());
    }

    auto fuzz_openvpn(Bytes payload) -> void {
        observe(ovpn::decode_control_packet(payload).has_value());
        observe(ovpn::decode_tcp_frame(payload).has_value());
        std::size_t consumed{};
        observe(ovpn::decode_key_method2_client(payload,consumed).has_value());
        if (consumed > payload.size()) std::abort();
        consumed = 0;
        observe(ovpn::decode_key_method2_server(payload,&consumed).has_value());
        if (consumed > payload.size()) std::abort();
    }

    auto derp_frame(derp::Frame frame) noexcept -> void {
        observe(derp::parse_server_key(frame).has_value());
        observe(derp::parse_sealed_info(frame.payload).has_value());
        observe(derp::parse_client_info(frame).has_value());
        observe(derp::parse_server_info(frame).has_value());
        observe(derp::parse_packet(frame).has_value());
        observe(derp::parse_packet(frame,derp::Type::send_packet).has_value());
        observe(derp::parse_forwarded_packet(frame).has_value());
        observe(derp::parse_peer_gone(frame).has_value());
    }

    auto fuzz_derp(Bytes payload) noexcept -> void {
        // Retain the original type + body input and also exercise complete
        // DERP frames with their four-byte payload length.
        derp_frame({static_cast<derp::Type>(payload.front()),payload.subspan(1)});
        auto header = derp::parse_header(payload);
        if (header && header->length <= payload.size() - derp::header_size)
            derp_frame({header->type,payload.subspan(derp::header_size,header->length)});
    }
}

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data,std::size_t size) {
    if (size < 2 || size > 65536) return 0;
    auto payload = Bytes(data + 1,size - 1);
    switch (data[0] % 6) {
        case 0: {
            observe(dns::parse_query(payload).has_value());
            dns::Question const expected{"example.com",1,1};
            std::uint16_t const id = payload.size() >= 2
                ? static_cast<std::uint16_t>((std::uint16_t{payload[0]} << 8) | payload[1])
                : 0x1234;
            observe(dns::parse_response(payload,id,expected).has_value());
            break;
        }
        case 1: fuzz_hysteria2(payload); break;
        case 2: {
            static Tuic const fixture;
            fixture.parse(payload);
            break;
        }
        case 3: fuzz_ss2022(payload); break;
        case 4: fuzz_openvpn(payload); break;
        case 5: fuzz_derp(payload); break;
    }
    return 0;
}

#ifndef NEXUS_LIBFUZZER
auto main(int argc, char** argv) -> int {
    std::array<std::uint8_t, 6> const smoke{0, 0x12, 0x34, 0x01, 0x00, 0x00};
    for (std::uint8_t s = 0; s < 6; ++s) {
        auto copy = smoke;
        copy[0] = s;
        LLVMFuzzerTestOneInput(copy.data(), copy.size());
    }
    for (int i = 1; i < argc; ++i) {
        std::ifstream fh(argv[i], std::ios::binary);
        if (!fh) continue;
        std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(fh)), {});
        LLVMFuzzerTestOneInput(bytes.data(), bytes.size());
    }
    return 0;
}
#endif
