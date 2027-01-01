export module config.kdl_common;
import std;
import glaze;

export namespace config::kdl {
    namespace g = ::glaze;
    using Node = g::KdlNode;
    using Value = g::KdlValue;
    inline constexpr auto valid_quic_cc(std::string_view name) noexcept -> bool {
        return name == "cubic" || name == "reno" || name == "bbr";
    }
    // Literal diagnostics construct the final expected in place. Share the cold
    // constructor per result type, regardless of literal length or call site.
    struct LiteralError {
        char const* text;
        template<class T>
        [[gnu::cold, gnu::noinline, clang::minsize]] operator std::expected<T, std::string>() const {
            return std::expected<T, std::string>(std::unexpect, text);
        }
    };
    inline auto error(char const* text) noexcept -> LiteralError { return {text}; }
    [[gnu::cold, gnu::noinline]] auto error(std::string text) -> std::unexpected<std::string>;
    [[gnu::cold, gnu::noinline]] auto error(std::string_view first, std::string_view second)
        -> std::unexpected<std::string>;
    [[gnu::cold, gnu::noinline]] auto error(std::string_view first, std::string_view second, std::string_view third)
        -> std::unexpected<std::string>;
    [[gnu::cold, gnu::noinline]] auto error(std::initializer_list<std::string_view> parts)
        -> std::unexpected<std::string>;
    auto string(Value const& value) -> std::string const*;
    // Share KDL validation across protocol parsers even under Full LTO.
    [[gnu::noinline]] auto argument(Node const& node) -> std::string const*;
    [[gnu::noinline]] auto property(Node const& node, std::string_view name) -> Value const*;
    [[gnu::noinline]] auto text_property(Node const& node, std::string_view name) -> std::string const*;
    auto optional_text(Value const* value, bool& valid) noexcept -> std::string const*;
    struct ParsedSubnet {
        std::array<std::uint8_t, 16> address;
        std::uint8_t size, bits;
    };
    enum class SubnetError { address, prefix };
    enum class SubnetMode { network, match };
    auto parse_subnet(std::string_view text, SubnetMode mode) -> std::expected<ParsedSubnet, SubnetError>;

    // Wide schemas share the same lookup loop. A zero slot denotes an empty bucket.
    struct PropertyIndex {
        static constexpr std::size_t capacity = 128;
        std::span<std::string_view const> keys;
        std::array<std::uint8_t, capacity> slots{};
        std::size_t longest = 0;

        static constexpr auto bucket(std::string_view key) noexcept -> std::size_t {
            std::uint32_t hash = 0;
            for (char c : key) hash = hash * 31u + static_cast<unsigned char>(c);
            return hash % capacity;
        }
        consteval explicit PropertyIndex(std::span<std::string_view const> names) : keys(names) {
            if (names.size() >= slots.size()) throw "too many KDL properties";
            for (std::size_t i = 0; i < names.size(); ++i) {
                longest = std::max(longest, names[i].size());
                auto pos = bucket(names[i]);
                while (slots[pos]) {
                    if (names[slots[pos] - 1] == names[i]) throw "duplicate KDL property in schema";
                    pos = (pos + 1) % slots.size();
                }
                slots[pos] = static_cast<std::uint8_t>(i + 1);
            }
        }
        consteval auto operator[](std::string_view name) const -> std::size_t {
            for (std::size_t i = 0; i < keys.size(); ++i)
                if (keys[i] == name) return i;
            throw "unknown KDL property in schema";
        }
        // Collect the first value even on failure, preserving field-specific diagnostics.
        [[nodiscard]] auto collect(Node const& node, std::span<Value const*> values) const noexcept -> bool;
    };

    [[gnu::noinline]] auto scalar(Node const& node) -> std::string const*;
    auto integer(Value const& value) -> std::optional<std::uint64_t>;
    auto connect_timeout(Node const& node) -> std::optional<std::uint32_t>;
    auto valid_name(std::string_view name) -> bool;
    auto is_windows_absolute_path(std::string_view path) noexcept -> bool;
    auto is_posix_absolute_path(std::string_view path) noexcept -> bool;
    auto absolute_path(std::string_view path) noexcept -> bool;
    auto parse_endpoint_node(Node const& child, std::string& host, std::uint16_t& port,
                             std::string_view label) -> std::expected<void, std::string>;
    auto endpoint_name(std::string_view name) -> bool;
    [[gnu::noinline]] auto value(Node const& node) -> Value const*;
    [[gnu::noinline]] auto integer(Node const& node) -> std::optional<std::uint64_t>;
    [[gnu::noinline]] auto boolean(Node const& node) -> std::optional<bool>;
    auto read_document(std::string_view input, std::size_t limit = 0) -> std::expected<glaze::KdlDocument, std::string>;
    constexpr auto plugin_file_field(std::string_view name) noexcept -> bool { return name.ends_with("-file"); }
    // Keep an immutable option subtree separate from its owning configuration.
    // The projected fields can be shared by copies of a candidate generation.
    class OptionBlock {
        struct Data;
        std::shared_ptr<Data const> data_;
    public:
        struct Layout {
            std::size_t nodes{}, arguments{}, properties{};
            bool too_deep{};
        };
        OptionBlock() = default;
        OptionBlock(glaze::KdlDocument nodes);
        [[nodiscard]] static auto parse(std::string_view input) -> std::expected<OptionBlock, std::string>;
        [[nodiscard]] explicit operator bool() const noexcept { return bool(data_); }
        [[nodiscard]] auto nodes() const noexcept -> std::span<Node const>;
        [[nodiscard]] auto layout() const noexcept -> Layout;
        [[nodiscard]] auto files() const noexcept -> std::span<std::string_view const>;
        [[nodiscard]] auto encode() const -> std::expected<std::string, std::string>;
        [[nodiscard]] auto operator==(OptionBlock const&) const noexcept -> bool;
    };
    auto plugin_files(OptionBlock const& input, std::vector<std::string_view>& files) -> std::expected<void, std::string>;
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
