module;
#include <nexus/protocol_ip.h>
export module plugin.openvpn.profile;
import std;
export import plugin.openvpn.pool;
export import plugin.openvpn.control;
export import plugin.openvpn.session;
export import plugin.openvpn.tls_crypt;

export namespace ovpn {
    enum class Protection { none, tls_auth, tls_crypt, tls_crypt_v2 };

    struct Remote {
        nx_destination target{};
        std::optional<Transport> transport;
    };

    struct ClientOptions {
        std::vector<Remote> remotes;
        std::vector<nx_ip_prefix> local;
        std::vector<PullFilter> filters;
        std::string username, password;
        std::uint32_t timeout_ms{10000};
        std::uint8_t exit_count{};
        bool random_order{}, route_no_pull{}, restrict_cipher{};
        std::atomic<std::size_t> cursor{};
        std::optional<TlsCryptV2ClientKey> v2;
        ~ClientOptions() { cleanse(password); }
    };

    struct User {
        std::array<std::uint8_t, 32> username, password;
        ~User() { cleanse(username); cleanse(password); }

        [[nodiscard]] auto set(this User& self, Services const& api, std::string_view name,
                               std::string_view pass) noexcept -> bool {
            return !api.digest(NX_SHA256, view(bytes(name)), {}, self.username.data(), self.username.size())
                && !api.digest(NX_SHA256, view(bytes(pass)), {}, self.password.data(), self.password.size());
        }
    };

    struct ServerOptions {
        PoolConfig pool;
        std::vector<nx_ip_prefix> gateways;
        std::vector<User> users;
        PushConfig push;
        bool issue_token{true};
        std::optional<TlsCryptV2ServerKey> v2;

        [[nodiscard]] auto accepts(this ServerOptions const& self, Services const& api,
                                   std::string_view username, std::string_view password) noexcept -> bool {
            if (self.users.empty()) return true;
            User candidate;
            if (!candidate.set(api, username, password)) return false;
            unsigned matched{};
            for (auto const& user : self.users) {
                auto name = equal(api, candidate.username, user.username);
                auto pass = equal(api, candidate.password, user.password);
                matched |= static_cast<unsigned>(name) & static_cast<unsigned>(pass);
            }
            return matched != 0;
        }
    };

    struct Profile {
        Services const& api;
        ServerHandshakeConfig handshake;
        RenegotiationPolicy rekey;
        std::uint16_t mss_cap{}, ping_s{10};
        std::uint32_t restart_s{60};
        Protection protection{};
        KeyDirection direction{KeyDirection::bidirectional};
        bool sha1{};
        std::optional<std::array<std::uint8_t, 256>> static_key;
        std::unique_ptr<ClientOptions> client;
        std::unique_ptr<ServerOptions> server;

        explicit Profile(Services const& services) : api(services) {}
        ~Profile() { if (static_key) cleanse(*static_key); }
    };

    [[nodiscard]] auto configure(Services const& api, nx_options_v1 const& options, std::uint32_t flags)
        -> std::unique_ptr<Profile>;
}
