module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_admission.h>
export module plugin.trojan;
import std;
import plugin.trojan.wire;
import plugin.trojan.listener;

namespace trojan {
    auto prepare(nx_host_v1 const*, nx_options_v1 const* options) noexcept -> void* try {
        if (!nx_options_valid(options)) return nullptr;
        if (options->count) {
            nx_options_error(options, "options");
            return nullptr;
        }
        auto const* source = options->passwords;
        if (!source || source->count != 1) return nullptr;
        auto key = std::make_unique_for_overwrite<Key>();
        if (!derive(*source, 0, *key)) {
            nx_options_error(options, "host-password-file");
            return nullptr;
        }
        return key.release();
    } catch (...) { return nullptr; }

    enum class Phase : std::uint64_t { initial, written, done };

    // Every carrier retry supplies fresh scratch and the original UDP peer, if known.
    auto setup_step(void const* config, std::uint64_t* phase, nx_destination const* target,
                    Byte* buffer, std::size_t capacity, std::size_t received, std::size_t* count) noexcept -> int {
        if (!config || !phase || !target || !buffer || received || !count)
            return std::to_underlying(Error::frame);
        *count = 0;
        auto previous = std::exchange(*phase, std::to_underlying(Phase::done));
        if (previous == std::to_underlying(Phase::written)) return NX_READY;
        if (previous != std::to_underlying(Phase::initial)) return std::to_underlying(Error::frame);
        if (target->network != NX_TCP && target->network != NX_UDP) return std::to_underlying(Error::command);

        Request request{target->network == NX_TCP ? Command::connect : Command::associate,
                        static_cast<Family>(target->family), {target->host, target->length}, target->port};
        if (request.command == Command::associate && request.host.empty()) {
            if (target->port || target->family) return std::to_underlying(Error::address);
            static constexpr std::array<Byte, 4> unspecified{};
            request.family = Family::ipv4;
            request.host = unspecified;
        }
        auto written = request.write(*static_cast<Key const*>(config), {buffer, capacity});
        if (!written) return std::to_underlying(written.error());
        *count = *written;
        *phase = std::to_underlying(Phase::written);
        return NX_WRITE;
    }

    auto prepare_listener(nx_host_v1 const* host, nx_admission_config const* settings, void** output) noexcept -> int try {
        if (!output) return NX_INVALID_USERS;
        *output = nullptr;
        if (!host || host->version != NX_HOST_ABI ||
            host->size < offsetof(nx_host_v1, secure_random) + sizeof(host->secure_random) ||
            !host->secure_random || !settings || settings->version != NX_ADMISSION_ABI ||
            settings->size < sizeof(*settings) || !settings->equal ||
            !nx_options_valid(settings->options) || !settings->options->passwords) return NX_INVALID_USERS;
        if (settings->options->count) {
            nx_options_error(settings->options, "options");
            return NX_INVALID_USERS;
        }
        auto listener = Listener::create(*host, *settings);
        if (!listener) return std::to_underlying(listener.error());
        *output = listener->release();
        return NX_READY;
    } catch (...) { return NX_ADMISSION_MEMORY; }

    auto preferences(void const* state, std::size_t* count, int* required) noexcept -> nx_text_view const* {
        if (!state || !count || !required) return nullptr;
        auto const& listener = *static_cast<Listener const*>(state);
        auto values = listener.preferences();
        *count = values.size();
        *required = listener.required();
        return values.data();
    }

    auto admit(void const* state, std::uint64_t* checked, Byte const* buffer, std::size_t capacity,
               std::size_t received, int eof, nx_text_view alpn, nx_admission_result* result) noexcept -> int {
        if (!state || !checked || !buffer || received > capacity || !result || *checked > key_size ||
            *checked > received || alpn.size > 255 || (alpn.size && !alpn.data)) return NX_ADMISSION_REJECT;
        auto const& listener = *static_cast<Listener const*>(state);
        result->principal = result->fallback = NX_NO_INDEX;
        result->count = result->consumed = 0;
        Input prefix{buffer, received};
        auto request = parse(prefix, static_cast<std::size_t>(*checked));
        if (request && !*request && !eof) {
            if (received >= capacity || received >= max_header) return NX_ADMISSION_REJECT;
            *checked = std::min(received, key_size);
            result->count = capacity;
            return NX_READ_PREFIX;
        }

        *checked = UINT64_MAX;
        if (request && *request) {
            if (auto user = listener.authenticate(prefix.first<key_size>())) {
                auto const& value = **request;
                result->principal = *user;
                result->consumed = value.size();
                result->target.network = value.command == Command::connect ? NX_TCP : NX_UDP;
                result->target.family = std::to_underlying(value.family);
                result->target.port = value.port;
                result->target.length = static_cast<Byte>(value.host.size());
                std::ranges::copy(value.host, result->target.host);
                return NX_READY;
            }
        }
        if (!received) return NX_ADMISSION_REJECT;
        result->fallback = listener.fallback(alpn.size ? std::string_view{alpn.data, alpn.size} : std::string_view{});
        return result->fallback == NX_NO_INDEX ? NX_ADMISSION_REJECT : NX_ADMISSION_FALLBACK;
    }

    constexpr nx_admission_v2 admission{
        NX_ADMISSION_ABI, sizeof(nx_admission_v2), 1, max_header, prepare_listener,
        [](void* state) noexcept { delete static_cast<Listener*>(state); }, preferences, admit
    };
    constexpr nx_setup_v2 setup{
        NX_SETUP_ABI, sizeof(nx_setup_v2), 1, NX_SETUP_TLS | NX_SETUP_PASSWORD, prepare, setup_step
    };
    constexpr std::array extensions{
        nx_extension{NX_ADMISSION_EXTENSION, &admission},
        nx_extension{NX_SETUP_EXTENSION, &setup}
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_SOCKS_ADDRESS | NX_TRAILING_CRLF,
        .release = [](void* config) noexcept { delete static_cast<Key*>(config); },
        .handshake_capacity = max_header,
        .extensions = extensions.data(), .extension_count = extensions.size(),
        .name = "trojan"
    };
}

NX_PLUGIN_ENTRY(trojan) { return &trojan::descriptor; }
