module;
#include <nexus/protocol_admission.h>
export module fixture.setup;
import std;

namespace fixture {
    using Byte = std::uint8_t;
    // Deliberately different from the installed wire format and UDP framing.
    // Magic, network, family, length, port, SHA-256 credential, address.
    constexpr std::size_t fixed = 6 + 32;
    constexpr std::size_t maximum = fixed + 255;

    struct Profile {
        std::array<Byte, 32> secret{};
        decltype(nx_admission_config::equal) equal{};

        ~Profile() {
            for (auto& byte : std::span<volatile Byte>{secret.data(), secret.size()}) byte = 0;
        }
    };

    auto prepare(nx_passwords_v1 const* source) -> std::unique_ptr<Profile> {
        if (!nx_passwords_valid(source) || source->count != 1) return {};
        auto result = std::make_unique<Profile>();
        if (source->digest(source->context, 0, NX_SHA256, result->secret.data(), result->secret.size())) return {};
        return result;
    }

    auto outbound(nx_host_v1 const*, nx_options_v1 const* options) noexcept -> void* {
        if (!nx_options_valid(options) || options->count) return nullptr;
        return prepare(options->passwords).release();
    }

    auto send(void const* state, std::uint64_t* progress, nx_destination const* peer,
              Byte* output, std::size_t capacity, std::size_t received, std::size_t* count) noexcept -> int {
        if (!state || !peer || !progress || !output || !count || received || capacity < fixed + peer->length)
            return -1;
        *count = 0;
        auto phase = std::exchange(*progress, 2);
        if (phase == 1) return NX_READY;
        if (phase || (peer->network != NX_TCP && peer->network != NX_UDP)) return -1;
        auto const& profile = *static_cast<Profile const*>(state);
        output[0] = 0xa5;
        output[1] = peer->network;
        output[2] = peer->family;
        output[3] = peer->length;
        output[4] = static_cast<Byte>(peer->port >> 8);
        output[5] = static_cast<Byte>(peer->port);
        std::ranges::copy(profile.secret, output + 6);
        std::copy_n(peer->host, peer->length, output + fixed);
        *count = fixed + peer->length;
        *progress = 1;
        return NX_WRITE;
    }

    auto inbound(nx_host_v1 const*, nx_admission_config const* settings, void** result) noexcept -> int {
        if (!result || !settings || settings->version != NX_ADMISSION_ABI || settings->size < sizeof(*settings) ||
            !settings->equal || !nx_options_valid(settings->options) || settings->options->count ||
            settings->carrier != NX_CARRIER_TLS) return NX_INVALID_USERS;
        auto profile = prepare(settings->options->passwords);
        if (!profile) return NX_INVALID_USERS;
        profile->equal = settings->equal;
        *result = profile.release();
        return NX_READY;
    }

    auto preferences(void const*, std::size_t* count, int* required) noexcept -> nx_text_view const* {
        *count = 0;
        *required = 0;
        return nullptr;
    }

    auto receive(void const* state, std::uint64_t*, Byte const* prefix, std::size_t capacity,
                 std::size_t received, int eof, nx_text_view, nx_admission_result* result) noexcept -> int {
        if (!state || !prefix || !result || received > capacity) return NX_ADMISSION_REJECT;
        result->fallback = result->principal = NX_NO_INDEX;
        result->consumed = result->count = 0;
        if (received < fixed || received < fixed + prefix[3]) {
            if (eof || received == capacity) return NX_ADMISSION_REJECT;
            result->count = capacity;
            return NX_READ_PREFIX;
        }
        auto const& profile = *static_cast<Profile const*>(state);
        if (prefix[0] != 0xa5 || (prefix[1] != NX_TCP && prefix[1] != NX_UDP) ||
            !profile.equal(profile.secret.data(), prefix + 6, profile.secret.size()))
            return NX_ADMISSION_REJECT;
        auto& peer = result->target;
        peer.network = prefix[1];
        peer.family = prefix[2];
        peer.length = prefix[3];
        peer.port = static_cast<std::uint16_t>((prefix[4] << 8) | prefix[5]);
        if (!peer.length && peer.network == NX_UDP && !peer.family && !peer.port) {
            peer.family = peer.length = 4;
            std::fill_n(peer.host, 4, 0);
        } else {
            if ((peer.network == NX_TCP && !peer.port) ||
                !(peer.family == 4 ? peer.length == 4 : peer.family == 6 ? peer.length == 16 :
                  !peer.family && peer.length)) return NX_ADMISSION_REJECT;
            std::copy_n(prefix + fixed, peer.length, peer.host);
        }
        result->principal = 0;
        result->consumed = fixed + prefix[3];
        return NX_READY;
    }

    auto release(void* state) noexcept -> void { delete static_cast<Profile*>(state); }

    constexpr nx_setup_v2 setup{
        NX_SETUP_ABI,
#ifdef SHORT_SETUP
        offsetof(nx_setup_v2, step),
#else
        sizeof(nx_setup_v2),
#endif
        1, NX_SETUP_TLS | NX_SETUP_PASSWORD, outbound, send
    };
    constexpr nx_admission_v2 admission{
        NX_ADMISSION_ABI,
#ifdef SHORT_ADMISSION
        offsetof(nx_admission_v2, step),
#else
        sizeof(nx_admission_v2),
#endif
        0, maximum, inbound, release, preferences, receive
    };
    constexpr std::array extensions{
        nx_extension{NX_SETUP_EXTENSION, &setup},
        nx_extension{NX_ADMISSION_EXTENSION, &admission}
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS,
        .release = release, .handshake_capacity = maximum,
        .extensions = extensions.data(), .extension_count = extensions.size(), .name = "trojan"
    };
}

NX_PLUGIN_ENTRY(trojan) { return &fixture::descriptor; }
