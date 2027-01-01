module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_services.h>
export module plugin.derp.auth;
import std;
import plugin.sdk.box;
export import plugin.derp.options;

export namespace derp {
    namespace box = nexus::box;
    inline constexpr std::string_view reply = R"({"version":2})";
    struct Login {
        Key client;
        std::array<std::uint8_t, box::nonce_size> nonce;
        std::array<std::uint8_t, reply.size() + box::tag_size> sealed;
    };

    enum class AuthError { invalid_key, random, open, malformed, seal };

    struct ServerKey {
        nx_key_services_v1 const& keys;
        Key secret{}, pub{};
        static constexpr std::string_view prefix = R"({"privateKey":"privkey:)";
        static constexpr std::string_view suffix = "\"}\n";
        std::array<char, prefix.size() + 64 + suffix.size()> initial{};

        explicit ServerKey(nx_key_services_v1 const& api) noexcept : keys(api) {}
        ServerKey(ServerKey const&) = delete;
        auto operator=(ServerKey const&) -> ServerKey& = delete;
        ~ServerKey() { clear(); }

        auto erase_initial(this ServerKey& self) noexcept -> void {
            self.keys.host->crypto->cleanse(reinterpret_cast<std::uint8_t*>(self.initial.data()), self.initial.size());
        }

        auto clear(this ServerKey& self) noexcept -> void {
            self.erase_initial();
            self.keys.host->crypto->cleanse(self.secret.data(), self.secret.size());
        }

        [[nodiscard]] auto load(this ServerKey& self, Channel channel, nx_option_text file,
                                bool persistent, nx_service_identity& output) noexcept -> bool {
            if (file.data) {
                auto value = view(file);
                auto last = value.find_last_not_of("\r\n \t");
                if (last == value.npos) return false;
                value = value.substr(0, last + 1);
                if (value.starts_with('{')) {
                    // Go's derper writes PrivateKey. The two names are
                    // mutually exclusive, so a single wiped buffer suffices.
                    nx_buffer storage{reinterpret_cast<std::uint8_t*>(self.initial.data()), self.initial.size()};
                    nx_service_scalar fields[]{
                        {.name = text("privateKey"), .kind = NX_OPTION_STRING, .text = storage},
                        {.name = text("PrivateKey"), .kind = NX_OPTION_STRING, .text = storage}
                    };
                    if (channel.host.json(text(value), fields, std::size(fields)) ||
                        fields[0].present == fields[1].present) return false;
                    auto const& key = fields[0].present ? fields[0] : fields[1];
                    value = {self.initial.data(), key.text.length};
                }
                if (value.starts_with("privkey:")) value.remove_prefix(8);
                if (!decode_hex_exact(value, self.secret)) return false;
            } else {
                if (self.keys.host->secure_random(self.secret.data(), self.secret.size())) return false;
                if (persistent) {
                    auto out = std::span(self.initial);
                    std::ranges::copy(prefix, out.begin());
                    encode_hex(self.secret, out.subspan<prefix.size(), 64>());
                    std::ranges::copy(suffix, out.last<suffix.size()>().begin());
                    output.initial_state = {out.data(), out.size()};
                }
            }
            if (self.keys.x25519_public(self.secret.data(), self.pub.data())) return false;
            output.public_key = self.pub.data();
            output.key_size = self.pub.size();
            return true;
        }

        [[nodiscard]] auto authenticate(this ServerKey const& self, Channel channel,
                                        Key const& client, Bytes data) noexcept -> std::expected<Login, AuthError> {
            Login login{.client = client};
            auto shared = box::SharedKey::derive(self.keys, self.secret, login.client);
            if (!shared) return std::unexpected(AuthError::invalid_key);
            {
                // The decoder bounds the envelope. Never retain a decrypted
                // client greeting while waiting for an external verifier.
                std::array<std::uint8_t, info_limit> plain;
                auto output = std::span(plain).first(data.size() - envelope_size);
                struct Wipe {
                    nx_crypto_v1 const& crypto;
                    std::span<std::uint8_t> storage;
                    ~Wipe() { crypto.cleanse(storage.data(), storage.size()); }
                } wipe{*self.keys.host->crypto, output};
                auto opened = shared->open_to(output, data.subspan(32, 24), data.subspan(56));
                if (!opened) return std::unexpected(AuthError::open);
                nx_option_text document{reinterpret_cast<char const*>(plain.data()), *opened};
                if (view(document) != reply) {
                    nx_service_scalar version{.name = text("version"), .kind = NX_OPTION_INT};
                    if (channel.host.json(document, &version, 1) || !version.present || version.number != 2)
                        return std::unexpected(AuthError::malformed);
                }
            }
            if (self.keys.host->secure_random(login.nonce.data(), login.nonce.size()))
                return std::unexpected(AuthError::random);
            if (!shared->seal_to(login.sealed, login.nonce, bytes(reply)))
                return std::unexpected(AuthError::seal);
            return login;
        }
    };

    [[nodiscard]] inline auto permitted(Options const& options, Channel channel, Key const& client) noexcept -> bool {
        if (options.allowed.empty() && options.endpoints.empty() && options.urls.empty()) return true;
        if (std::ranges::contains(options.allowed, client)) return true;
        for (auto const& endpoint : options.endpoints)
            if (channel.host.known_peer(channel.host.context, text(endpoint), client.data(), client.size()) == 1)
                return true;
        return false;
    }

    struct Verification {
        static constexpr std::string_view prefix = R"({"nodePublic":"nodekey:)";
        static constexpr std::string_view suffix = "\"}";
        Login login;
        std::array<char, prefix.size() + 64 + suffix.size()> body;
        std::size_t index{};

        explicit Verification(Login const& info) noexcept : login(info) {
            auto out = std::span(body);
            std::ranges::copy(prefix, out.begin());
            encode_hex(login.client, out.subspan<prefix.size(), 64>());
            std::ranges::copy(suffix, out.last<suffix.size()>().begin());
        }

        [[nodiscard]] auto next(this Verification& self, Options const& options, nx_service_request& request)
            noexcept -> int {
            if (self.index == options.urls.size()) return -1;
            request = {
                .destination = self.index++, .content_type = text("application/json"),
                .body = {self.body.data(), self.body.size()}, .timeout_ms = 5000, .max_response = 8192
            };
            return NX_WAIT;
        }

        [[nodiscard]] static auto accepts(Channel channel, nx_http_message const& response) noexcept -> bool {
            if (response.status != 200) return false;
            nx_option_text body{response.body.data, response.body.size};
            if (view(body).find_first_not_of(" \t\n\r") == std::string_view::npos) return true;
            nx_service_scalar fields[]{
                {.name = text("allow"), .kind = NX_OPTION_BOOL},
                {.name = text("Allow"), .kind = NX_OPTION_BOOL}
            };
            if (channel.host.json(body, fields, std::size(fields))) return false;
            for (auto const& field : fields)
                if (field.present && !field.number) return false;
            return fields[0].present || fields[1].present;
        }
    };
}
