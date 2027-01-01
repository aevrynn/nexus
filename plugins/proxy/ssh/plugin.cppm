module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_multiplex.h>
#include <nexus/protocol_keyed.h>
export module plugin.ssh;
import std;
import plugin.ssh.wire;
import plugin.ssh.cipher;
import plugin.ssh.keys;
import plugin.ssh.session;

namespace ssh {
    namespace {
        auto text(nx_option_text value) noexcept -> std::string_view {
            return {value.data, value.size};
        }

        auto number(nx_option_value const& value) noexcept -> std::optional<std::uint64_t> {
            if (value.kind == NX_OPTION_UINT) return value.u64;
            if (value.kind == NX_OPTION_INT && value.i64 >= 0) return static_cast<std::uint64_t>(value.i64);
            return {};
        }

        auto parse(nx_options_v1 const& options, Configuration& config, nx_multiplex_policy& policy)
            -> std::expected<void, std::string_view> {
            auto& auth = config.auth;
            std::optional<std::string_view> pem, passphrase;
            bool keepalive = false, sessions = false, cipher = false;
            for (auto const& node : std::span(options.nodes, options.count)) {
                auto name = text(node.name);
                auto invalid = std::unexpected(name);
                if (node.tag.data || node.child_count || node.property_count ||
                    !node.argument_count || !node.arguments) return invalid;
                if (name == "host-key-sha256") {
                    for (auto const& arg : std::span(node.arguments, node.argument_count)) {
                        if (arg.tag.data || arg.kind != NX_OPTION_STRING) return invalid;
                        auto pin = parse_pin(text(arg.text));
                        if (!pin) return invalid;
                        auth.host_key_sha256.push_back(*pin);
                    }
                    continue;
                }
                auto const& arg = *node.arguments;
                if (node.argument_count != 1 || arg.tag.data) return invalid;
                if (name == "keepalive-interval-ms" || name == "max-sessions") {
                    auto value = number(arg);
                    if (!value) return invalid;
                    if (name == "keepalive-interval-ms") {
                        if (std::exchange(keepalive, true) || *value > 3600000) return invalid;
                        auth.keepalive_interval_ms = static_cast<std::uint32_t>(*value);
                    } else {
                        if (std::exchange(sessions, true) || *value > std::numeric_limits<std::size_t>::max())
                            return invalid;
                        policy.max_sessions = static_cast<std::size_t>(*value);
                    }
                    continue;
                }
                if (arg.kind != NX_OPTION_STRING) return invalid;
                auto value = text(arg.text);
                if (name == "user") {
                    if (!auth.user.empty() || value.empty() || value.size() > 128 ||
                        std::ranges::any_of(value, [](unsigned char c) { return c < 33 || c > 126; })) return invalid;
                    auth.user = value;
                } else if (name == "cipher") {
                    if (std::exchange(cipher, true) || !parse_cipher_kind(value)) return invalid;
                    auto offset = config.ciphers.find(value);
                    if (offset == config.ciphers.npos) return invalid;
                    // Retain a slice of the static offer, never option storage.
                    config.ciphers = config.ciphers.substr(offset, value.size());
                } else if (name == "client-version") {
                    if (!auth.client_version.empty() || !value.starts_with("SSH-2.0-") || value.size() > 128 ||
                        std::ranges::any_of(value, [](unsigned char c) { return c < 32 || c > 126; })) return invalid;
                    auth.client_version = value;
                } else if (name == "password-file" || name == "private-key-file" ||
                           name == "private-key-passphrase-file") {
                    nx_option_text contents{};
                    if (nx_options_file(&options, &arg, &contents) || !contents.data) return invalid;
                    auto file = text(contents);
                    if (name == "private-key-file") {
                        if (pem || file.empty()) return invalid;
                        pem = file;
                        continue;
                    }
                    while (file.ends_with('\r') || file.ends_with('\n')) file.remove_suffix(1);
                    if (file.size() > 4096) return invalid;
                    if (name == "password-file") {
                        if (!auth.password.empty() || file.empty()) return invalid;
                        auth.password.assign_range(bytes_of(file));
                    } else {
                        if (passphrase) return invalid;
                        passphrase = file;
                    }
                } else return invalid;
            }
            if (auth.user.empty()) return std::unexpected("user");
            if (auth.host_key_sha256.empty()) return std::unexpected("host-key-sha256");
            if (passphrase && !pem) return std::unexpected("private-key-passphrase-file");
            if (!pem && auth.password.empty()) return std::unexpected("password-file");
            if (pem) {
                auto key = PrivateKey::parse(*config.host.keys, *pem, passphrase.value_or(std::string_view{}));
                if (!key) return std::unexpected("private-key-file");
                auth.private_key.emplace(std::move(*key));
            }
            return {};
        }

        auto prepare(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options,
                     nx_multiplex_policy* policy) noexcept -> void* try {
            auto* keys = nx_host_keys(host);
            if (role != NX_OUTBOUND || !nx_key_signing(keys) ||
                !host->monotonic_ms || !nx_options_valid(options) || !policy) return nullptr;
            auto config = std::make_unique<Configuration>(*host);
            *policy = {.max_streams = max_channels, .idle_timeout_ms = 120000, .check_interval_ms = 30000,
                       .open_timeout_ms = 3600000, .write_timeout_ms = 300000, .channel_timeout_ms = 300000};
            auto result = parse(*options, *config, *policy);
            if (!result) {
                auto field = result.error();
                nx_options_error_at(options, {field.data(), field.size()});
                return nullptr;
            }
            return config.release();
        } catch (...) { return nullptr; }

        auto session(void* ptr) noexcept -> Session& { return *static_cast<Session*>(ptr); }

        constexpr nx_multiplex_v1 multiplex{
            .version = NX_MULTIPLEX_ABI, .size = sizeof(nx_multiplex_v1),
            .requirements = NX_MULTIPLEX_SERIAL_DIAL,
            .prepare = prepare,
            .worker = [](void const* profile) noexcept -> void* {
                return new (std::nothrow) Worker(*static_cast<Configuration const*>(profile));
            },
            .destroy_worker = [](void* worker) noexcept { delete static_cast<Worker*>(worker); },
            .create = [](void* worker) noexcept -> void* {
                try { return new Session(*static_cast<Worker*>(worker)); }
                catch (...) { return nullptr; }
            },
            .destroy = [](void* state) noexcept { delete static_cast<Session*>(state); },
            .poll = [](void* state, std::uint64_t now, nx_multiplex_state* out) noexcept {
                try { return session(state).poll(now, *out); }
                catch (...) { return -1; }
            },
            .feed = [](void* state, Byte* data, std::size_t size, std::size_t* used) noexcept {
                try { return session(state).feed({data, size}, *used); }
                catch (...) { return -1; }
            },
            .commit = [](void* state) noexcept { return session(state).commit(); },
            .open = [](void* state, nx_destination const* destination, std::uint64_t deadline,
                       std::uint64_t* id, std::uint64_t* ticket) noexcept {
                try { return session(state).open(*destination, deadline, *id, *ticket); }
                catch (...) { return session(state).fail(); }
            },
            .read = [](void* state, std::uint64_t id, Byte* data, std::size_t size, std::size_t* count) noexcept {
                return session(state).read(id, {data, size}, *count);
            },
            .write = [](void* state, std::uint64_t id, Byte const* data, std::size_t size,
                        std::size_t* used, std::uint64_t* ticket) noexcept {
                try { return session(state).write(id, {data, size}, *used, *ticket); }
                catch (...) { return session(state).fail(); }
            },
            .finish = [](void* state, std::uint64_t id, std::uint64_t* ticket) noexcept {
                try { return session(state).finish(id, *ticket); }
                catch (...) { return session(state).fail(); }
            },
            .cancel = [](void* state, std::uint64_t id) noexcept { session(state).release(id); },
            .release = [](void* state, std::uint64_t id) noexcept { session(state).release(id); },
            .closed = [](void const* state, std::uint64_t id) noexcept -> int {
                return static_cast<Session const*>(state)->closed(id);
            },
            .attach = [](void* state, std::uint64_t id, nx_multiplex_reader* reader) noexcept {
                return session(state).attach(id, reader);
            },
            .retry = [](void const*, nx_multiplex_attempt const* attempt) noexcept -> int {
                return !attempt->retry && attempt->reused && !attempt->usable ? NX_MULTIPLEX_RETIRE : 0;
            }
        };
    }
}

NX_PLUGIN_ENTRY(ssh) {
    static constexpr nx_extension extension{NX_MULTIPLEX_EXTENSION, &ssh::multiplex};
    static constexpr nx_protocol_v4 protocol{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_OUTBOUND,
        .release = [](void* profile) noexcept { delete static_cast<ssh::Configuration*>(profile); },
        .extensions = &extension, .extension_count = 1, .name = "ssh"
    };
    return &protocol;
}
