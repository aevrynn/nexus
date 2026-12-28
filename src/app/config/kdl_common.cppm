export module config.kdl_common;
import std;
import glaze;

export namespace config::kdl {
    namespace g = ::glaze;
    using Node = g::KdlNode;
    using Value = g::KdlValue;
    [[gnu::cold, gnu::noinline]] auto error(char const* text) -> std::unexpected<std::string>;
    auto error(std::string text) -> std::unexpected<std::string>;
    auto string(Value const& value) -> std::string const*;
    auto argument(Node const& node) -> std::string const*;
    auto property(Node const& node, std::string_view name) -> Value const*;
    auto text_property(Node const& node, std::string_view name) -> std::string const*;
    auto scalar(Node const& node) -> std::string const*;
    auto integer(Value const& value) -> std::optional<std::uint64_t>;
    auto connect_timeout(Node const& node) -> std::optional<std::uint32_t>;
    auto valid_name(std::string_view name) -> bool;
    auto is_windows_absolute_path(std::string_view path) noexcept -> bool;
    auto is_posix_absolute_path(std::string_view path) noexcept -> bool;
    auto absolute_path(std::string_view path) noexcept -> bool;
    auto endpoint_name(std::string_view name) -> bool;
    auto value(Node const& node) -> Value const*;
    auto integer(Node const& node) -> std::optional<std::uint64_t>;
    auto boolean(Node const& node) -> std::optional<bool>;
    auto read_document(std::string_view input, std::size_t limit = 0) -> std::expected<glaze::KdlDocument, std::string>;
    auto parse_certificate_sha256(Node const& field, std::vector<std::array<std::uint8_t, 32>>& out)
        -> std::expected<void, std::string>;
    auto parse_alpn_list(Node const& node, std::vector<std::string>& out) -> std::expected<void, std::string>;
    auto parse_shared_inbound_tls_field(Node const& field, std::string& provider, std::string& ech_key,
        std::vector<std::string>* alpn, bool& cert_hot_reload, bool& reload_seen) -> std::expected<bool, std::string>;
    auto parse_inbound_tls(Node const& node, std::string& cert, std::string& key, std::string& provider,
        std::string& ech_key, bool& cert_hot_reload, std::vector<std::string>* alpn) -> std::expected<void, std::string>;
    inline auto parse_inbound_tls(Node const& node, auto& cfg, std::vector<std::string>* alpn = nullptr)
        -> std::expected<void, std::string> {
        return parse_inbound_tls(node, cfg.certificate_file, cfg.private_key_file, cfg.certificate_provider,
                                 cfg.ech_key_file, cfg.cert_hot_reload, alpn);
    }
    auto parse_host_port_endpoint(std::string_view spec) -> std::optional<std::pair<std::string, std::uint16_t>>;
    auto parse_hex_bytes(std::string_view text, std::span<std::uint8_t> out) -> std::optional<std::size_t>;
    auto parse_duration_ms(std::string_view text) -> std::optional<std::uint32_t>;
    auto parse_port_list(std::string_view text) -> std::optional<std::vector<std::uint16_t>>;
    // Bind the names after the server and rule-set declarations have
    // been parsed. Both strings belong to the immutable KDL document.
    struct DnsRuleNames {
        std::string const* server;
        std::string const* rule_set;
        bool ip_source;
    };
    struct RulesBlockOptions {
        std::uint32_t timeout = 300;
        bool skip = true;
        bool udp = true;
        std::uint32_t max_packets = 16;
        std::uint32_t max_bytes = 65535;
        std::uint32_t max_flows = 0;
        std::optional<std::vector<std::uint16_t>> skip_ports{};
    };
    auto parse_rules_block_options(Node const& child) -> std::expected<RulesBlockOptions, std::string>;
}
