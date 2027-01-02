module;
#include <nexus/protocol_tls_auth.h>
export module plugin.reality;
import std;
import plugin.reality.profile;
import plugin.sdk.bytes;

namespace {
    using namespace nexus::reality;
    constexpr std::size_t session_id_offset = 39, session_id_size = 32;

    struct Session {
        Profile const& profile;
        Key auth{};
        explicit Session(Profile const& p) noexcept : profile(p) {}
        ~Session() { nexus::bytes::cleanse(auth); }

        auto derive(Input shared, Input random) noexcept -> bool {
            constexpr std::array<Byte, 7> label{'R', 'E', 'A', 'L', 'I', 'T', 'Y'};
            return !profile.services.keys->host->crypto->hkdf_sha256(auth.data(), auth.size(), shared.data(), shared.size(),
                random.data(), 20, label.data(), label.size());
        }

        auto mac(Input public_key, std::span<Byte, 64> output) const noexcept -> bool {
            auto const& keys = *profile.services.keys;
            return !keys.hmac(NX_SHA512, view(auth), view(public_key), {}, output.data(), output.size());
        }

        auto transcript_mac(Input public_key, nx_key_view client_hello, nx_key_view server_hello,
                            std::span<Byte, 64> output) const noexcept -> bool {
            if (!client_hello.size || !server_hello.size) return false;
            std::array parts{view(public_key), client_hello, server_hello};
            return !profile.services.hmac_parts(NX_SHA512, view(auth), parts.data(), parts.size(), output.data(), output.size());
        }
    };

    auto valid_hello(Input wire) noexcept -> bool {
        return wire.size() >= session_id_offset + session_id_size && wire[0] == 1 && wire[4] == 3 && wire[5] == 3 &&
            wire[38] == session_id_size &&
            ((std::size_t{wire[1]} << 16) | (std::size_t{wire[2]} << 8) | wire[3]) == wire.size() - 4;
    }

    auto client_start(void const* config, nx_key_view hello, std::uint64_t time, void const* ephemeral,
                      nx_tls_auth_agree agree, Byte* id, std::size_t size) noexcept -> void* {
        if (!config || !hello.data || !ephemeral || !agree || !id || size != session_id_size || time > 0xffffffffu)
            return nullptr;
        auto wire = bytes(hello);
        if (!valid_hello(wire) ||
            !std::ranges::all_of(wire.subspan(session_id_offset, session_id_size), [](Byte n) { return !n; }))
            return nullptr;
        try {
            auto const& profile = *static_cast<Profile const*>(config);
            if (profile.server) return nullptr;
            auto session = std::make_unique<Session>(profile);
            Key shared{};
            nexus::bytes::Wipe wipe{shared};
            auto random = wire.subspan(6, 32);
            if (agree(ephemeral, profile.key.data(), shared.data()) || !session->derive(shared, random)) return nullptr;
            auto const& keys = *profile.services.keys;
            auto const& crypto = *keys.host->crypto;
            std::unique_ptr<nx_aead, decltype(crypto.destroy)> key(crypto.create(NX_AES_256_GCM, session->auth.data(),
                session->auth.size()), crypto.destroy);
            if (!key) return nullptr;
            std::array<Byte, 16> payload{26, 11, 9};
            nexus::bytes::Wipe wipe_payload{payload};
            for (unsigned i = 0; i < 4; ++i) payload[4 + i] = static_cast<Byte>(time >> (24 - i * 8));
            std::ranges::copy(profile.short_id, payload.begin() + 8);
            if (keys.seal_to(key.get(), view(random.last(12)), view(payload), hello, id, size)) return nullptr;
            return session.release();
        } catch (...) { return nullptr; }
    }

    auto verify_leaf(void const* raw, nx_key_view cert, nx_key_view client_hello, nx_key_view server_hello) noexcept -> int {
        if (!raw || !cert.data || !cert.size) return -1;
        auto const& session = *static_cast<Session const*>(raw);
        auto const& profile = session.profile;
        std::array<Byte, 64> received{}, mac{};
        nexus::bytes::Wipe wipe{mac};
        std::array<Byte, proof_size> proof;
        Key public_key{};
        auto extended = profile.proof_key != nullptr;
        if (profile.services.inspect_ed25519(cert, public_key.data(), received.data(), extended ? proof_oid : nullptr,
                                            proof.data(), extended ? proof.size() : 0) ||
            !session.mac(public_key, mac) || !profile.services.keys->equal(mac.data(), received.data(), mac.size()))
            return NX_TLS_AUTH_COVER;
        if (extended && (!session.transcript_mac(public_key, client_hello, server_hello, mac) ||
            profile.services.verify_mldsa65(profile.proof_key, view(mac), view(proof)))) return NX_TLS_AUTH_COVER;
        return NX_READY;
    }

    auto matching_name(std::string_view offered, std::span<std::string const> names) noexcept -> bool {
        auto lower = [](unsigned char ch) { return ch >= 'A' && ch <= 'Z' ? ch + 32 : ch; };
        return std::ranges::any_of(names, [&](std::string const& name) {
            return std::ranges::equal(offered, name, std::equal_to{}, lower, lower);
        });
    }

    auto accept_hello(void* config, nx_tls_peer_hello const* input, std::uint64_t time, void** output) noexcept -> int {
        if (!output) return -1;
        *output = nullptr;
        if (!config || !input || !input->wire.data || !input->server_name.data ||
            !input->x25519_public.data || input->x25519_public.size != 32 || !input->session_id.data ||
            input->session_id.size != session_id_size || !valid_hello(bytes(input->wire))) return NX_TLS_AUTH_COVER;
        try {
            auto& profile = *static_cast<Profile*>(config);
            auto const& keys = *profile.services.keys;
            auto const& crypto = *keys.host->crypto;
            if (!profile.server || !profile.server->signature_offset) return -1;
            auto& server = *profile.server;
            if (!matching_name({input->server_name.data, input->server_name.size}, server.names)) return NX_TLS_AUTH_COVER;
            Key shared{};
            nexus::bytes::Wipe wipe{shared};
            auto hello = bytes(input->wire);
            auto random = hello.subspan(6, 32);
            if (keys.x25519(profile.key.data(), input->x25519_public.data, shared.data())) return NX_TLS_AUTH_COVER;
            auto session = std::make_unique<Session>(profile);
            if (!session->derive(shared, random)) return NX_TLS_AUTH_COVER;
            std::unique_ptr<nx_aead, decltype(crypto.destroy)> key(crypto.create(NX_AES_256_GCM, session->auth.data(),
                session->auth.size()), crypto.destroy);
            if (!key) return NX_TLS_AUTH_COVER;
            std::vector<Byte> aad(hello.begin(), hello.end());
            std::fill_n(aad.begin() + session_id_offset, session_id_size, 0);
            std::array<Byte, 16> payload{};
            nexus::bytes::Wipe wipe_payload{payload};
            if (keys.open_to(key.get(), view(random.last(12)), input->session_id, view(aad), payload.data(), payload.size()) ||
                payload[3]) return NX_TLS_AUTH_COVER;
            std::uint64_t timestamp = 0;
            for (unsigned i = 0; i < 4; ++i) timestamp = (timestamp << 8) | payload[4 + i];
            auto skew = time >= timestamp ? time - timestamp : timestamp - time;
            if (server.skew && skew > server.skew) return NX_TLS_AUTH_COVER;
            bool matched = false;
            for (auto const& id : server.ids) matched |= keys.equal(id.data(), payload.data() + 8, id.size());
            if (!matched || !server.replay.admit(bytes(input->session_id), time, std::max<std::uint64_t>(120, 2 * server.skew)))
                return NX_TLS_AUTH_COVER;
            *output = session.release();
            return NX_READY;
        } catch (...) { return -1; }
    }

    auto write_leaf(void const* raw, Byte* der, std::size_t size, nx_key_view ch, nx_key_view sh) noexcept -> int {
        if (!raw || !der) return -1;
        auto const& session = *static_cast<Session const*>(raw);
        auto const& profile = session.profile;
        if (!profile.server) return -1;
        auto const& server = *profile.server;
        if (!server.signature_offset || size != server.signature_offset + 64) return -1;
        std::array<Byte, 64> mac{};
        nexus::bytes::Wipe wipe{mac};
        if (profile.proof_key) {
            if (!session.transcript_mac(server.certificate_key, ch, sh, mac) ||
                profile.services.sign_mldsa65(profile.proof_key, view(mac), der + server.proof_offset, proof_size)) return -1;
        }
        if (!session.mac(server.certificate_key, mac)) return -1;
        std::ranges::copy(mac, der + server.signature_offset);
        return NX_READY;
    }

    auto close(void* session) noexcept -> void { delete static_cast<Session*>(session); }

    auto cover_request(void const*, nx_option_text authority, nx_option_text alpn,
                       Byte* output, std::size_t capacity) noexcept -> std::size_t {
        if (!output || !authority.data || !authority.size || authority.size > 253 ||
            (alpn.data && std::string_view(alpn.data, alpn.size) == "h2")) return 0;
        constexpr std::string_view head = "GET / HTTP/1.1\r\nHost: ";
        constexpr std::string_view tail = "\r\nConnection: close\r\n\r\n";
        auto size = head.size() + authority.size + tail.size();
        if (size > capacity) return 0;
        auto out = std::ranges::copy(head, output).out;
        out = std::copy_n(authority.data, authority.size, out);
        std::ranges::copy(tail, out);
        return size;
    }

    constexpr nx_tls_auth_v1 auth{NX_TLS_AUTH_ABI, sizeof(nx_tls_auth_v1), configure, release,
                                  bind_certificate, close, client_start, verify_leaf, accept_hello, write_leaf, cover_request};
    constexpr nx_extension extensions[]{{NX_TLS_AUTH_EXTENSION, &auth}};
    constexpr nx_protocol_v4 descriptor{.version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_TRANSPORT, .extensions = extensions, .extension_count = std::size(extensions),
        .name = "reality"};
}

NX_PLUGIN_ENTRY(reality) { return &descriptor; }
