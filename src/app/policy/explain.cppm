export module policy.explain;
import std;
export import policy.explain_query;

export namespace diagnostics {
    [[nodiscard]] auto explain(std::string_view kdl, std::string_view path, std::string_view inbound,
        Query query, std::ostream* trace = nullptr) -> std::expected<ExplainOutcome, std::string>;
    [[nodiscard]] auto explain_text(std::string_view kdl, std::string_view path, std::string_view inbound,
        std::string_view network, std::string_view target, std::span<std::string_view const> metadata = {})
        -> std::expected<ExplainOutcome, std::string>;
    [[nodiscard]] auto explain_file(std::string_view path, std::string_view inbound, std::string_view network,
        std::string_view target, std::span<std::string_view const> metadata = {}) -> std::expected<ExplainOutcome, std::string>;
}
