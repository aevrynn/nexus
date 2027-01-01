export module plugin.tailscale.control_key_fetch;
import std;
import plugin.tailscale.services;
import plugin.tailscale.control;

export namespace tailscale::control_key_fetch {
    using Clock = std::chrono::steady_clock;

    inline constexpr std::string_view default_control_url = "https://controlplane.tailscale.com";
    inline constexpr std::uint16_t default_capability_version = 148;
    inline constexpr std::size_t max_key_response_bytes = 64 << 10;
    inline constexpr std::size_t max_url_bytes = 2048;

    enum class Error : std::uint8_t {
        invalid_url,
        insecure_scheme,
        invalid_version,
        connect,
        timeout,
        transport,
        http_header,
        http_status,
        http_body,
        size,
        truncated,
        json,
        schema,
        duplicate,
        invalid_key,
        zero_key,
    };

    struct Failure {
        Error error;
        unsigned status = 0;
        auto operator==(Failure const&) const -> bool = default;
    };

    struct ParsedControlUrl {
        bool use_tls = true;
        bool is_ip = false;
        std::string scheme;
        std::string host;
        std::uint16_t port = 443;
        std::string authority;
        std::string base_path;

        [[nodiscard]] auto key_path(std::uint16_t capability_version = default_capability_version) const -> std::string;
        [[nodiscard]] auto ts2021_path() const -> std::string;
        auto operator==(ParsedControlUrl const&) const -> bool = default;
    };

    struct ControlPublicKeys {
        control::ControlPublic public_key;
        std::optional<control::ControlPublic> legacy_public_key;
        auto operator==(ControlPublicKeys const&) const -> bool = default;
    };

    // Returns default_control_url when url is empty, otherwise url unchanged.
    [[nodiscard]] auto normalize_control_url(std::string_view url) noexcept -> std::string_view;

    // Parses a Tailscale or Headscale control URL (empty -> default_control_url).
    // Supports custom ports, IPv4/IPv6 literals, and optional base path prefixes.
    // Plain http:// is rejected unless allow_insecure_http is explicitly true.
    [[nodiscard]] auto parse_control_url(std::string_view url = {}, bool allow_insecure_http = false) noexcept
        -> std::expected<ParsedControlUrl, Failure>;

    // Strictly parses a non-zero Tailscale machine public key ("mkey:<64-hex>").
    [[nodiscard]] auto parse_machine_public_key(std::string_view text) noexcept
        -> std::expected<control::ControlPublic, Failure>;

    // Formats a ControlPublic key as lowercase "mkey:<64-hex>".
    [[nodiscard]] auto format_machine_public_key(control::ControlPublic const& key) -> std::string;

    // Encodes an HTTP/1.1 GET /key?v=<capver> request targeting a parsed control URL.
    [[nodiscard]] auto encode_key_request(ParsedControlUrl const& target,
                                          std::uint16_t capability_version = default_capability_version) noexcept
        -> std::expected<std::string, Failure>;

    // Parses OverTLSPublicKeyResponse JSON body from GET /key?v=<capver>.
    // Enforces strict key format, rejects zero publicKey, duplicate keys, and oversized payloads.
    [[nodiscard]] auto parse_key_response_json(std::span<std::uint8_t const> body) noexcept
        -> std::expected<ControlPublicKeys, Failure>;
    [[nodiscard]] auto parse_key_response_json(std::string_view body) noexcept
        -> std::expected<ControlPublicKeys, Failure>;

}
