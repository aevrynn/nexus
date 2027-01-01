export module plugin.openvpn.types;
import std;
export import plugin.openvpn.bytes;

export namespace ovpn {
    enum class Opcode : std::uint8_t {
        control_soft_reset_v1 = 3,
        control_v1 = 4,
        ack_v1 = 5,
        data_v1 = 6,
        control_hard_reset_client_v2 = 7,
        control_hard_reset_server_v2 = 8,
        data_v2 = 9,
        control_hard_reset_client_v3 = 10,
        control_wkc_v1 = 11,
    };

    enum class Cipher {
        aes_256_gcm,
        aes_128_gcm,
        chacha20_poly1305,
    };

    [[nodiscard]] constexpr auto cipher_name(Cipher c) noexcept -> std::string_view {
        switch (c) {
        case Cipher::aes_256_gcm: return "AES-256-GCM";
        case Cipher::aes_128_gcm: return "AES-128-GCM";
        case Cipher::chacha20_poly1305: return "CHACHA20-POLY1305";
        }
        return "AES-256-GCM";
    }

    [[nodiscard]] constexpr auto cipher_key_size(Cipher c) noexcept -> std::size_t {
        return c == Cipher::aes_128_gcm ? 16u : 32u;
    }

    [[nodiscard]] constexpr auto cipher_key_bits(Cipher c) noexcept -> std::uint16_t {
        return c == Cipher::aes_128_gcm ? 128u : 256u;
    }

    [[nodiscard]] inline auto parse_cipher(std::string_view name) noexcept -> std::optional<Cipher> {
        while (!name.empty() && (name.front() == ' ' || name.front() == '\t' || name.front() == '\r' || name.front() == '\n'))
            name.remove_prefix(1);
        while (!name.empty() && (name.back() == ' ' || name.back() == '\t' || name.back() == '\r' || name.back() == '\n'))
            name.remove_suffix(1);
        auto eq_icase = [](std::string_view a, std::string_view b) noexcept {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                unsigned char ca = static_cast<unsigned char>(a[i]), cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                if (ca != cb) return false;
            }
            return true;
        };
        if (eq_icase(name, "AES-256-GCM")) return Cipher::aes_256_gcm;
        if (eq_icase(name, "AES-128-GCM")) return Cipher::aes_128_gcm;
        if (eq_icase(name, "CHACHA20-POLY1305")) return Cipher::chacha20_poly1305;
        return std::nullopt;
    }

    [[nodiscard]] inline auto default_data_ciphers() -> std::vector<Cipher> {
        return {Cipher::aes_256_gcm, Cipher::aes_128_gcm, Cipher::chacha20_poly1305};
    }

    // OpenVPN P_KEY_ID_MASK wraps renegotiated key IDs through 1..7 (0 is initial hard reset).
    [[nodiscard]] constexpr auto next_key_id(std::uint8_t current) noexcept -> std::uint8_t {
        return (current >= 7u) ? 1u : static_cast<std::uint8_t>(current + 1u);
    }

    enum class Transport : std::uint8_t { udp, tcp };

    enum class KeyDirection : std::int8_t {
        bidirectional = -1,
        client_0 = 0,
        client_1 = 1,
    };

    enum class PullFilterAction : std::uint8_t {
        accept,
        ignore,
        reject,
    };

    struct PullFilter {
        PullFilterAction action = PullFilterAction::accept;
        std::string prefix;
        auto operator==(PullFilter const&) const -> bool = default;
    };

    struct PushedDnsServer {
        std::uint8_t priority = 0;
        std::vector<std::string> addresses;
        std::vector<std::string> resolve_domains;
        std::string dnssec;
        std::string transport;
        std::string sni;
        auto operator==(PushedDnsServer const&) const -> bool = default;
    };

    enum class ControlMessageKind : std::uint8_t {
        unknown,
        push_request,
        push_reply,
        auth_failed,
        auth_pending,
        restart,
        halt,
        exit_notify,
    };

    struct AuthFailedInfo {
        bool temporary = false;
        std::uint32_t backoff_s = 0;
        std::string advance;
        std::string reason;
        auto operator==(AuthFailedInfo const&) const -> bool = default;
    };

    struct AuthPendingInfo {
        std::optional<std::uint32_t> timeout_s;
        std::string raw_params;
        auto operator==(AuthPendingInfo const&) const -> bool = default;
    };

    struct RouteV4 {
        std::array<std::uint8_t, 4> network{};
        std::array<std::uint8_t, 4> netmask{255, 255, 255, 255};
        std::optional<std::array<std::uint8_t, 4>> gateway;
        auto operator==(RouteV4 const&) const -> bool = default;
    };

    struct RouteV6 {
        std::array<std::uint8_t, 16> network{};
        std::uint8_t prefix_len = 128;
        std::optional<std::array<std::uint8_t, 16>> gateway;
        auto operator==(RouteV6 const&) const -> bool = default;
    };

    inline constexpr std::array<std::uint8_t, 16> ping_magic{
        0x2a, 0x18, 0x7b, 0xf3, 0x64, 0x1e, 0xb4, 0xcb,
        0x07, 0xed, 0x2d, 0x0a, 0x98, 0x1f, 0xc7, 0x48,
    };

    inline constexpr std::array<std::uint8_t, 16> occ_magic{
        0x28, 0x7f, 0x34, 0x6b, 0xd4, 0xef, 0x7a, 0x81,
        0x2d, 0x56, 0xb8, 0xd3, 0xaf, 0xc5, 0x45, 0x9c,
    };

    struct KeyMethod2Client {
        std::array<std::uint8_t, 48> pre_master{};
        std::array<std::uint8_t, 32> random1{}, random2{};
        std::string options, username, password, peer_info;
        KeyMethod2Client() = default;
        KeyMethod2Client(KeyMethod2Client const& o)
            : options(o.options), username(o.username), password(o.password), peer_info(o.peer_info) {
            std::ranges::copy(o.pre_master, pre_master.begin());
            std::ranges::copy(o.random1, random1.begin());
            std::ranges::copy(o.random2, random2.begin());
        }
        KeyMethod2Client(KeyMethod2Client&& o) noexcept
            : options(std::move(o.options)), username(std::move(o.username)),
              password(std::move(o.password)), peer_info(std::move(o.peer_info)) {
            std::ranges::copy(o.pre_master, pre_master.begin());
            std::ranges::copy(o.random1, random1.begin());
            std::ranges::copy(o.random2, random2.begin());
            cleanse(o.pre_master);
        }
        auto operator=(KeyMethod2Client const& o) -> KeyMethod2Client& {
            if (this != &o) {
                std::ranges::copy(o.pre_master, pre_master.begin());
                std::ranges::copy(o.random1, random1.begin());
                std::ranges::copy(o.random2, random2.begin());
                options = o.options; username = o.username; password = o.password; peer_info = o.peer_info;
            }
            return *this;
        }
        auto operator=(KeyMethod2Client&& o) noexcept -> KeyMethod2Client& {
            if (this != &o) {
                std::ranges::copy(o.pre_master, pre_master.begin());
                std::ranges::copy(o.random1, random1.begin());
                std::ranges::copy(o.random2, random2.begin());
                options = std::move(o.options); username = std::move(o.username);
                password = std::move(o.password); peer_info = std::move(o.peer_info);
                cleanse(o.pre_master);
            }
            return *this;
        }
        ~KeyMethod2Client() {
            cleanse(pre_master);
            if (!password.empty())
                cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(password.data()), password.size()));
        }
    };

    struct KeyMethod2Server {
        std::array<std::uint8_t, 32> random1{}, random2{};
        std::string options;
        std::string peer_info;
    };

    enum class CompressionFraming : std::uint8_t { none, stub_v1_fa, stub_v2 };

    struct PushConfig {
        std::optional<std::array<std::uint8_t, 4>> local_v4;
        std::optional<std::array<std::uint8_t, 16>> local_v6;
        std::optional<std::uint32_t> peer_id;
        std::optional<Cipher> cipher;
        std::optional<std::uint16_t> mtu;
        std::optional<std::uint16_t> ping_s;
        std::optional<std::uint32_t> ping_restart_s;
        std::optional<std::array<std::uint8_t, 4>> netmask_v4;
        std::uint8_t prefix_v6 = 64;
        std::optional<std::array<std::uint8_t, 4>> gateway_v4;
        std::optional<std::array<std::uint8_t, 16>> gateway_v6;
        std::vector<RouteV4> routes_v4;
        std::vector<RouteV6> routes_v6;
        std::vector<std::string> dns_servers;
        std::vector<std::string> search_domains;
        bool redirect_gateway = false;
        bool redirect_gateway_v6 = false;
        bool topology_subnet = false;
        std::optional<std::string> auth_token;
        std::optional<std::string> auth_token_user;
        bool auth_nocache = false;
        bool block_outside_dns = false;
        std::vector<PushedDnsServer> dns_servers_v2;
        std::vector<std::string> dns_search_domains_v2;
        std::optional<std::uint16_t> explicit_exit_notify;
        std::optional<std::uint8_t> push_continuation;
        CompressionFraming compression = CompressionFraming::none;

        PushConfig() = default;
        PushConfig(PushConfig const&) = default;
        PushConfig(PushConfig&&) noexcept = default;
        auto operator=(PushConfig const&) -> PushConfig& = default;
        auto operator=(PushConfig&&) noexcept -> PushConfig& = default;
        ~PushConfig() {
            if (auth_token && !auth_token->empty()) {
                cleanse(std::span<std::uint8_t>(
                    reinterpret_cast<std::uint8_t*>(auth_token->data()), auth_token->size()));
            }
        }

        [[nodiscard]] auto effective_dns_servers(this PushConfig const& self) -> std::vector<std::string> {
            if (!self.dns_servers_v2.empty()) {
                std::vector<std::string> out;
                for (auto const& srv : self.dns_servers_v2) {
                    for (auto const& addr : srv.addresses) out.push_back(addr);
                }
                if (!out.empty()) return out;
            }
            return self.dns_servers;
        }

        [[nodiscard]] auto effective_search_domains(this PushConfig const& self) -> std::vector<std::string> {
            if (!self.dns_search_domains_v2.empty()) return self.dns_search_domains_v2;
            return self.search_domains;
        }
    };

    inline auto apply_push_keepalive(std::uint16_t& ping_s, std::uint32_t& ping_restart_s,
                                     PushConfig const& pushed) noexcept -> void {
        if (pushed.ping_s) ping_s = *pushed.ping_s;
        if (pushed.ping_restart_s) ping_restart_s = *pushed.ping_restart_s;
    }

    struct ControlPacket {
        Opcode opcode = Opcode::control_v1;
        std::uint8_t key_id = 0;
        std::uint64_t session_id = 0;
        std::vector<std::uint32_t> acks;
        std::uint64_t remote_session_id = 0;
        std::optional<std::uint32_t> packet_id;
        std::vector<std::uint8_t> payload;
    };
}
