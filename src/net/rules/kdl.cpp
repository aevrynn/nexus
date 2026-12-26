module rules;
import std;
import glaze;
import rules.kdl_predicate;

namespace rules {
    namespace g = ::glaze;
    auto normalize_set(RuleSet set) -> std::expected<RuleSet, Error>;

    namespace {
        auto schema_error(std::string message) -> std::unexpected<Error> {
            return std::unexpected(Error{ErrorCode::schema, std::move(message)});
        }

        auto scalar_string(g::KdlValue const& value) -> std::string const* {
            if (value.tag) return nullptr;
            return std::get_if<std::string>(&value.data);
        }

        auto single_string(g::KdlNode const& node) -> std::string const* {
            if (node.tag || !node.properties.empty() || !node.children.empty() || node.arguments.size() != 1) return nullptr;
            return scalar_string(node.arguments.front());
        }

        auto version(g::KdlNode const& node) -> std::optional<unsigned> {
            if (node.tag || !node.properties.empty() || !node.children.empty() || node.arguments.size() != 1) return {};
            auto const& value = node.arguments.front();
            if (value.tag) return {};
            if (auto p = std::get_if<std::int64_t>(&value.data); p && *p==2) return static_cast<unsigned>(*p);
            if (auto p = std::get_if<std::uint64_t>(&value.data); p && *p==2) return static_cast<unsigned>(*p);
            return {};
        }

        auto skip_hws(std::string_view& s) noexcept -> std::size_t {
            std::size_t n = 0;
            while (n < s.size() && (s[n] == ' ' || s[n] == '\t')) ++n;
            s.remove_prefix(n);
            return n;
        }

        auto consume_ident(std::string_view& s) noexcept -> std::string_view {
            if (s.empty()) return {};
            unsigned char c0 = static_cast<unsigned char>(s[0]);
            if (!((c0 >= 'A' && c0 <= 'Z') || (c0 >= 'a' && c0 <= 'z') || c0 == '_')) return {};
            std::size_t n = 1;
            while (n < s.size()) {
                unsigned char c = static_cast<unsigned char>(s[n]);
                if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') ++n;
                else break;
            }
            auto out = s.substr(0, n);
            s.remove_prefix(n);
            return out;
        }

        auto consume_quoted(std::string_view& s) noexcept -> std::optional<std::string_view> {
            if (s.size() < 2 || s[0] != '"') return std::nullopt;
            if (s.size() >= 3 && s[1] == '"' && s[2] == '"') return std::nullopt;
            std::size_t i = 1;
            while (i < s.size()) {
                unsigned char c = static_cast<unsigned char>(s[i]);
                if (c == '"') {
                    auto out = s.substr(1, i - 1);
                    s.remove_prefix(i + 1);
                    return out;
                }
                if (c == '\\' || c < 0x20 || c > 0x7e) return std::nullopt;
                ++i;
            }
            return std::nullopt;
        }

        auto at_line_end(std::string_view s) noexcept -> bool {
            skip_hws(s);
            if (!s.empty() && s[0] == ';') { s.remove_prefix(1); skip_hws(s); }
            return s.empty() || s.starts_with("//");
        }

        auto is_logical_or_reserved(std::string_view name) noexcept -> bool {
            return name == "and" || name == "or" || name == "not" || name == "all" || name == "any" ||
                   name == "true" || name == "false" || name == "null" || name == "inf" || name == "nan";
        }

        // Fast zero-DOM single-pass parser for flat predicate KDL rulesets.
        // Returns std::nullopt on any complex/nested/escaped/malformed input so
        // parse_kdl falls back seamlessly to glaze::read_kdl for full KDL compliance.
        auto try_fast_parse_kdl(std::string_view input) -> std::optional<RuleSet> {
            if (input.size() >= 3 && static_cast<unsigned char>(input[0]) == 0xef &&
                static_cast<unsigned char>(input[1]) == 0xbb && static_cast<unsigned char>(input[2]) == 0xbf)
                return std::nullopt;
            RuleSet result;
            std::size_t const est_lines = static_cast<std::size_t>(std::ranges::count(input, '\n')) + 1u;
            result.rules.reserve(std::min<std::size_t>(est_lines, std::min<std::size_t>(max_rules, 262144u)));
            bool version_seen = false, kind_seen = false;
            std::size_t count = 0;
            std::size_t pos = 0;
            while (pos < input.size()) {
                auto const nl = input.find('\n', pos);
                auto line = nl == std::string_view::npos ? input.substr(pos) : input.substr(pos, nl - pos);
                pos = nl == std::string_view::npos ? input.size() : nl + 1;
                if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
                skip_hws(line);
                if (line.empty() || line.starts_with("//")) continue;
                if (line.find_first_of("\\{}()#") != std::string_view::npos ||
                    line.find("/*") != std::string_view::npos || line.find("/-") != std::string_view::npos)
                    return std::nullopt;
                auto name = consume_ident(line);
                if (name.empty()) return std::nullopt;
                if (skip_hws(line) == 0) return std::nullopt;
                if (name == "schema-version") {
                    if (version_seen || !line.starts_with("2")) return std::nullopt;
                    line.remove_prefix(1);
                    if (!line.empty() && line[0] != ' ' && line[0] != '\t' && line[0] != ';' && line[0] != '/')
                        return std::nullopt;
                    if (!at_line_end(line)) return std::nullopt;
                    result.version = 2;
                    version_seen = true;
                } else if (name == "kind") {
                    auto val = consume_quoted(line);
                    if (kind_seen || !val || *val != "predicate" || !at_line_end(line)) return std::nullopt;
                    kind_seen = true;
                } else if (name == "rule") {
                    std::optional<std::string_view> rtype, rval;
                    for (int p = 0; p < 2; ++p) {
                        if (p > 0 && skip_hws(line) == 0) return std::nullopt;
                        auto key = consume_ident(line);
                        if (key.empty() || line.empty() || line[0] != '=') return std::nullopt;
                        line.remove_prefix(1);
                        auto val = consume_quoted(line);
                        if (!val) return std::nullopt;
                        if (key == "type" && !rtype) rtype = *val;
                        else if (key == "value" && !rval) rval = *val;
                        else return std::nullopt;
                    }
                    if (!rtype || rtype->empty() || !rval || is_logical_or_reserved(*rtype) || !at_line_end(line))
                        return std::nullopt;
                    if (++count > max_rules) return std::nullopt;
                    result.rules.push_back(Rule{std::string(*rtype), std::string(*rval), {}});
                } else {
                    if (is_logical_or_reserved(name)) return std::nullopt;
                    auto val = consume_quoted(line);
                    if (!val || !at_line_end(line)) return std::nullopt;
                    if (++count > max_rules) return std::nullopt;
                    result.rules.push_back(Rule{std::string(name), std::string(*val), {}});
                }
            }
            if (!version_seen || !kind_seen) return std::nullopt;
            return result;
        }
    }

    auto parse_kdl(std::string_view input) -> std::expected<RuleSet, Error> {
        if (input.size() > max_input_bytes) return std::unexpected(Error{ErrorCode::limit, "KDL input exceeds 256 MiB"});
        if (auto fast = try_fast_parse_kdl(input)) return normalize_set(std::move(*fast));
        RuleSet result;
        {
            auto document = g::read_kdl<g::KdlDocument>(input);
            if (!document) return std::unexpected(Error{ErrorCode::syntax, g::format_error(document.error(), input)});
            bool version_seen = false, kind_seen = false;
            std::size_t count = 0;
            result.rules.reserve(document->size());
            for (auto const& node : *document) {
                if (node.name == "schema-version") {
                    auto value = version(node);
                    if (version_seen || !value) return schema_error("expected one supported schema-version");
                    result.version = *value;
                    version_seen = true;
                } else if (node.name == "kind") {
                    auto value = single_string(node);
                    if (kind_seen || !value || *value != "predicate") return schema_error("expected one kind predicate");
                    kind_seen = true;
                } else {
                    auto rule = decode_kdl_predicate(node, 1, count);
                    if (!rule) return std::unexpected(std::move(rule.error()));
                    result.rules.push_back(std::move(*rule));
                }
            }
            if (!version_seen || !kind_seen) return schema_error("schema-version and kind are required");
        }
        return normalize_set(std::move(result));
    }

    auto write_kdl(RuleSet const& set) -> std::expected<std::string, Error> {
        if (set.rules.size() > max_rules)
            return std::unexpected(Error{ErrorCode::limit, "rule nesting or count exceeds limit"});
        std::size_t min_bytes = 32;
        auto estimate = [&](auto&& self, Rule const& r, unsigned depth) -> bool {
            if (depth > max_rule_depth) return true;
            std::size_t add = 12u + r.type.size() + r.value.size();
            if (add > max_input_bytes - min_bytes) return false;
            min_bytes += add;
            for (auto const& c : r.children) if (!self(self, c, depth + 1)) return false;
            return true;
        };
        for (auto const& r : set.rules)
            if (!estimate(estimate, r, 1))
                return std::unexpected(Error{ErrorCode::limit, "KDL output exceeds 256 MiB"});
        auto normalized=normalize_set(set);
        if (!normalized) return std::unexpected(std::move(normalized.error()));
        g::KdlDocument document;
        g::KdlNode version; version.name = "schema-version";
        version.arguments.push_back({static_cast<std::uint64_t>(normalized->version), {}});
        document.push_back(std::move(version));
        g::KdlNode kind; kind.name = "kind";
        kind.arguments.push_back({std::string("predicate"), {}});
        document.push_back(std::move(kind));
        auto encode_rule=[&](auto&& self,Rule const& rule) -> g::KdlNode {
            g::KdlNode node; node.name = "rule";
            node.properties.push_back({"type", {rule.type, {}}});
            if (rule.children.empty()) node.properties.push_back({"value", {rule.value, {}}});
            else for (auto const& child:rule.children) node.children.push_back(self(self,child));
            return node;
        };
        for (auto const& entry:normalized->rules) document.push_back(encode_rule(encode_rule,entry));
        auto encoded = g::write_kdl_document(document);
        if (!encoded) return std::unexpected(Error{ErrorCode::syntax, "could not encode KDL"});
        if (encoded->size() > max_input_bytes) return std::unexpected(Error{ErrorCode::limit, "KDL output exceeds 256 MiB"});
        return *std::move(encoded);
    }
}
