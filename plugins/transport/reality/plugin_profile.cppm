module;
#include <nexus/protocol_tls_auth.h>
export module plugin.reality.profile;
import std;
import plugin.sdk.bytes;

export namespace nexus::reality {
    using Byte = std::uint8_t;
    using Input = std::span<Byte const>;
    using Key = std::array<Byte, 32>;
    using ShortId = std::array<Byte, 8>;
    inline constexpr char proof_oid[] = "0.0";
    inline constexpr std::size_t proof_size = 3309;

    inline auto view(Input input) noexcept -> nx_key_view { return {input.data(), input.size()}; }
    inline auto bytes(nx_key_view input) noexcept -> Input { return {input.data, input.size}; }

    class Replay {
        struct Hash {
            auto operator()(Key const& key) const noexcept -> std::size_t {
                return std::hash<std::string_view>{}({reinterpret_cast<char const*>(key.data()), key.size()});
            }
        };
        static constexpr std::size_t capacity = 65536;
        std::mutex mutex_;
        std::pmr::unsynchronized_pool_resource nodes_;
        std::pmr::unordered_map<Key, std::uint64_t, Hash> expiry_{&nodes_};
        std::deque<Key> order_;
    public:
        auto admit(Input input, std::uint64_t now, std::uint64_t lifetime) -> bool {
            if (input.size() != 32) return false;
            Key key;
            std::ranges::copy(input, key.begin());
            std::lock_guard lock(mutex_);
            while (!order_.empty()) {
                auto first = expiry_.find(order_.front());
                if (first->second > now) break;
                expiry_.erase(first);
                order_.pop_front();
            }
            if (expiry_.contains(key)) return false;
            if (order_.size() == capacity) {
                expiry_.erase(order_.front());
                order_.pop_front();
            }
            order_.push_back(key);
            try {
                expiry_.try_emplace(key, now + std::min(lifetime, std::numeric_limits<std::uint64_t>::max() - now));
            } catch (...) {
                order_.pop_back();
                throw;
            }
            return true;
        }
    };

    struct Server {
        std::vector<std::string> names;
        std::vector<ShortId> ids;
        std::uint64_t skew = 0;
        Replay replay;
        std::size_t proof_offset = 0, signature_offset = 0;
        Key certificate_key{};
    };

    struct Profile {
        nx_tls_auth_services_v1 const& services;
        Key key{};
        ShortId short_id{};
        void* proof_key = nullptr;
        std::unique_ptr<Server> server;

        explicit Profile(nx_tls_auth_services_v1 const& host) noexcept : services(host) {}
        ~Profile() {
            if (proof_key) {
                if (server) services.release_signer(proof_key);
                else services.release_verifier(proof_key);
            }
            nexus::bytes::cleanse(key);
        }
    };

    auto configure(nx_tls_auth_services_v1 const*, nx_options_v1 const*, int, nx_tls_auth_plan*) noexcept -> void*;
    auto release(void*) noexcept -> void;
    auto bind_certificate(void*, nx_key_view) noexcept -> int;
}

module :private;

namespace nexus::reality {
    namespace {
        auto text(nx_option_text value) noexcept -> std::string_view {
            return value.data ? std::string_view(value.data, value.size) : std::string_view{};
        }

        auto uint64(nx_option_value const& value) noexcept -> std::optional<std::uint64_t> {
            if (value.tag.data) return {};
            if (value.kind == NX_OPTION_UINT) return value.u64;
            if (value.kind == NX_OPTION_INT && value.i64 >= 0) return static_cast<std::uint64_t>(value.i64);
            return {};
        }

        auto short_id(std::string_view input, ShortId& out) noexcept -> bool {
            if (input.size() > 2 * out.size() || input.size() % 2) return false;
            return input.empty() || nexus::bytes::decode_hex_exact(input, std::span(out).first(input.size() / 2));
        }

        auto base64url(std::string_view input, std::span<Byte> output) -> bool {
            if (input.size() < output.size() || input.size() > 4 * ((output.size() + 2) / 3)) return false;
            std::string normalized(input);
            auto const count = 4 * ((output.size() + 2) / 3);
            normalized.resize(count, '=');
            nexus::bytes::Wipe wipe{{reinterpret_cast<Byte*>(normalized.data()), normalized.size()}};
            for (auto& ch : normalized) {
                if (ch == '-') ch = '+';
                else if (ch == '_') ch = '/';
            }
            return nexus::bytes::decode_base64_exact(normalized, output);
        }

        auto raw_key(std::string_view input, Key& output) -> bool {
            if (input.size() == 64) return nexus::bytes::decode_hex_exact(input, output);
            return base64url(input, output);
        }

        auto file_key(nx_options_v1 const& options, nx_option_value const& value, Key& key) -> bool {
            nx_option_text content{};
            if (nx_options_file(&options, &value, &content) || !content.data) return false;
            auto str = text(content);
            auto last = str.find_last_not_of("\r\n");
            return last != str.npos && raw_key(str.substr(0, last + 1), key);
        }

        auto parse_client(Profile& profile, nx_options_v1 const& options) -> bool {
            bool public_seen = false, short_seen = false;
            for (auto const& item : std::span(options.nodes, options.count)) {
                if (item.tag.data || item.property_count || item.child_count || item.argument_count != 1 ||
                    !item.arguments || item.arguments->tag.data || item.arguments->kind != NX_OPTION_STRING)
                    return nx_options_error_at(&options, item.name), false;
                auto name = text(item.name);
                auto value = text(item.arguments->text);
                if (name == "public-key" && !std::exchange(public_seen, true) && raw_key(value, profile.key)) continue;
                if (name == "short-id" && !std::exchange(short_seen, true) && short_id(value, profile.short_id)) continue;
                if (name == "mldsa65-verify" && !profile.proof_key) {
                    std::array<Byte, 1952> key{};
                    if (base64url(value, key)) {
                        profile.proof_key = profile.services.mldsa65_verifier(view(key));
                        if (profile.proof_key) continue;
                    }
                }
                return nx_options_error_at(&options, item.name), false;
            }
            if (!public_seen) return false;
            Key local{}, scratch{};
            nexus::bytes::Wipe wipe_local{local}, wipe_shared{scratch};
            auto const& keys = *profile.services.keys;
            return !keys.host->secure_random(local.data(), local.size()) &&
                   !keys.x25519(local.data(), profile.key.data(), scratch.data());
        }

        auto parse_server(Profile& profile, nx_options_v1 const& options) -> bool {
            auto& server = *profile.server;
            bool secret_seen = false, skew_seen = false;
            for (auto const& item : std::span(options.nodes, options.count)) {
                if (item.tag.data || item.property_count || item.child_count || item.argument_count != 1 ||
                    !item.arguments || item.arguments->tag.data)
                    return nx_options_error_at(&options, item.name), false;
                auto name = text(item.name);
                auto const& value = *item.arguments;
                if (name == "max-time-difference" && !std::exchange(skew_seen, true)) {
                    if (auto skew = uint64(value); skew && *skew <= 0xffffffffu) { server.skew = *skew; continue; }
                } else if (value.kind == NX_OPTION_STRING) {
                    auto str = text(value.text);
                    if (name == "private-key-file" && !std::exchange(secret_seen, true) && file_key(options, value, profile.key))
                        continue;
                    if (name == "mldsa65-seed-file" && !profile.proof_key) {
                        Key seed{};
                        nexus::bytes::Wipe wipe{seed};
                        if (file_key(options, value, seed)) {
                            profile.proof_key = profile.services.mldsa65_signer(seed.data());
                            if (profile.proof_key) continue;
                        }
                    }
                    if (name == "server-name" && !str.empty() && str.size() <= 253 && str.find('\0') == str.npos &&
                        !std::ranges::contains(server.names, str)) {
                        server.names.emplace_back(str);
                        continue;
                    }
                    if (name == "short-id") {
                        ShortId id{};
                        if (short_id(str, id) && !std::ranges::contains(server.ids, id)) {
                            server.ids.push_back(id);
                            continue;
                        }
                    }
                }
                return nx_options_error_at(&options, item.name), false;
            }
            if (!secret_seen || server.names.empty()) return false;
            if (server.ids.empty()) server.ids.emplace_back();
            Key key{};
            return !profile.services.keys->x25519_public(profile.key.data(), key.data());
        }

        auto services_valid(nx_tls_auth_services_v1 const* s) noexcept -> bool {
            return s && s->version == NX_TLS_AUTH_ABI && s->size >= sizeof(*s) && nx_key_services_valid(s->keys) &&
                   s->hmac_parts && s->inspect_ed25519 && s->mldsa65_signer && s->mldsa65_verifier &&
                   s->release_signer && s->release_verifier && s->sign_mldsa65 && s->verify_mldsa65;
        }
    }

    auto configure(nx_tls_auth_services_v1 const* services, nx_options_v1 const* options, int client, nx_tls_auth_plan* plan)
        noexcept -> void* {
        if (!services_valid(services) || !nx_options_valid(options) || !options->count || options->count > 4096 || !plan)
            return nullptr;
        try {
            auto profile = std::make_unique<Profile>(*services);
            if (!client) profile->server = std::make_unique<Server>();
            if (!(client ? parse_client(*profile, *options) : parse_server(*profile, *options))) return nullptr;
            *plan = {};
            plan->session_id_size = 32;
            plan->signature_scheme = 0x0807;
            if (profile->proof_key) plan->flags = NX_TLS_AUTH_TRANSCRIPT;
            if (profile->server && profile->proof_key) {
                plan->certificate_extension_size = proof_size;
                plan->certificate_extension_oid_size = sizeof(proof_oid) - 1;
                std::ranges::copy(proof_oid, plan->certificate_extension_oid);
            }
            return profile.release();
        } catch (...) { return nullptr; }
    }

    auto release(void* profile) noexcept -> void { delete static_cast<Profile*>(profile); }

    auto bind_certificate(void* config, nx_key_view cert) noexcept -> int {
        if (!config || !cert.data || cert.size < 67) return -1;
        auto& profile = *static_cast<Profile*>(config);
        if (!profile.server) return -1;
        auto& server = *profile.server;
        auto der = bytes(cert);
        std::array<Byte, 64> signature{};
        std::array<Byte, proof_size> proof;
        auto offset = der.size() - signature.size();
        if (profile.services.inspect_ed25519(cert, server.certificate_key.data(), signature.data(),
            profile.proof_key ? proof_oid : nullptr, proof.data(), profile.proof_key ? proof.size() : 0)) return -1;
        if (der[offset - 3] != 3 || der[offset - 2] != 65 || der[offset - 1] || !std::ranges::equal(der.last(64), signature))
            return -1;
        if (profile.proof_key) {
            constexpr std::array<Byte, 7> marker{0x06, 0x01, 0x00, 0x04, 0x82, 0x0c, 0xed};
            auto found = std::ranges::search(der.first(offset - 3), marker);
            auto start = static_cast<std::size_t>(found.end() - der.begin());
            if (found.empty() || start + proof.size() > offset - 3 ||
                !std::ranges::equal(der.subspan(start, proof.size()), proof)) return -1;
            server.proof_offset = start;
        }
        server.signature_offset = offset;
        return NX_READY;
    }
}
