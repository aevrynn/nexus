import std;
import rules;

namespace {
    int failures = 0;

    auto check(bool passed, std::string_view description) -> void {
        if (!passed) {
            ++failures;
            std::cerr << "FAIL: " << description << '\n';
        }
    }

    auto fails(std::string_view text) -> bool {
        return !::rules::parse_kdl(text);
    }

    auto read(std::string_view path) -> std::string {
        std::ifstream input(std::string(path), std::ios::binary);
        if (!input) return {};
        return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    }

}

int main() {
    using namespace ::rules;
    constexpr auto source = R"(
rule type="domain-suffix" value="Example.COM"
rule type="ip-cidr" value="2001:db8::/32"
)";
    auto parsed = parse_kdl(source);
    check(bool(parsed), "valid KDL should parse");
    if (parsed) {
        check(parsed->rules.size() == 2, "rule order and count are retained");
        check(parsed->rules[0].value == "example.com", "domain normalization");
        auto encoded = write_kdl(*parsed);
        check(bool(encoded), "valid rules should serialize");
        if (encoded) {
            auto roundtrip = parse_kdl(*encoded);
            check(roundtrip && *roundtrip == *parsed, "KDL roundtrip preserves rule semantics");
        }
        auto binary = write_beve(*parsed);
        check(bool(binary), "BEVE encoding succeeds");
        if (binary) {
            auto decoded = parse_beve(*binary);
            check(decoded && *decoded == *parsed, "KDL to BEVE preserves rule order and values");
            if (decoded) {
                auto text = write_kdl(*decoded);
                auto decoded_text = text ? parse_kdl(*text) : std::expected<RuleSet, Error>{std::unexpected(Error{ErrorCode::syntax, "encode"})};
                check(decoded_text && *decoded_text == *parsed, "BEVE to KDL preserves semantics");
            }
            auto truncated = *binary; truncated.pop_back();
            check(!parse_beve(truncated), "truncated BEVE rejected");
            auto bad_flags = *binary; bad_flags[11] = 1;
            check(!parse_beve(bad_flags), "unknown container flags rejected");
            auto trailing = *binary; trailing.push_back('\0');
            std::uint32_t size = static_cast<std::uint32_t>(trailing.size() - 16);
            for (int i = 0; i < 4; ++i) trailing[12 + i] = static_cast<char>((size >> (24 - 8 * i)) & 0xffU);
            check(!parse_beve(trailing), "trailing BEVE item rejected");
        }
    }
    auto empty = parse_kdl("");
    check(empty && empty->rules.empty(), "empty rule list roundtrips without a synthetic header");
    check(fails(R"(schema-version 2
domain "example.test"
)"), "obsolete schema header fails");
    check(fails(R"(kind "predicate"
domain "example.test"
)"), "obsolete kind header fails");
    check(fails("rule {"), "malformed KDL fails");
    check(fails("unknown 1"), "unknown node fails");
    check(fails("rule type=\"domain-suffix\" value=\"bad..name\""), "invalid domain fails");
    check(fails("rule type=\"ip-cidr\" value=\"1.2.3.4/33\""), "invalid CIDR fails");
    check(!normalize_rule(Rule{"ip-cidr", std::string("1.2.3.4\0evil/8", 14)}), "embedded NUL in CIDR fails");
    check(fails("rule type=\"unknown\" value=\"x\""), "unknown rule fails");
    auto duplicate_property = parse_kdl("rule type=\"unknown\" type=\"domain-suffix\" value=\"example.com\"");
    check(duplicate_property && duplicate_property->rules[0].type == "domain-suffix", "KDL duplicate property uses its final value");
    check(fails(std::string(max_input_bytes + 1, ' ')), "input budget enforced");
    for (auto path : {"docs/configuration/examples/paired/rules/blocked.kdl", "docs/configuration/examples/paired/rules/private.kdl"}) {
        auto content = read(path);
        check(!content.empty() && bool(parse_kdl(content)), "documented example rule sets parse");
    }
    // Fast-path flat KDL scanner & seamless Glaze fallback edge cases.
    {
        constexpr auto flat = "// domain rules\r\n"
            "  // comment line\r\n"
            "  rule value=\"Foo.Example.COM\" type=\"domain-suffix\"; // trailing\r\n"
            "  domain-suffix \"Bar.Test\"\r\n"
            "  ip-cidr \"10.0.0.0/8\";\r\n";
        auto r = parse_kdl(flat);
        check(bool(r) && r->rules.size() == 3 &&
              r->rules[0].type == "domain-suffix" && r->rules[0].value == "foo.example.com" &&
              r->rules[1].type == "domain-suffix" && r->rules[1].value == "bar.test" &&
              r->rules[2].type == "ip-cidr" && r->rules[2].value == "10.0.0.0/8",
              "fast-path flat KDL handles CRLF, reversed props, inline predicates, comments");
        check(fails("rule type=\"domain\"value=\"a.test\"\n"),
              "missing whitespace between rule properties rejected");
        auto bom = parse_kdl(std::string("\xef\xbb\xbf") + "rule type=\"domain\" value=\"bom.test\"\n");
        check(bool(bom) && bom->rules.size() == 1 && bom->rules[0].value == "bom.test",
              "UTF-8 BOM falls back cleanly");
        auto nested = parse_kdl("rule type=\"and\" {\n  domain \"a.test\"\n  port 443\n}\n");
        check(bool(nested) && nested->rules.size() == 1 && nested->rules[0].type == "and" && nested->rules[0].children.size() == 2,
              "nested logical KDL falls back cleanly");
        std::string large;
        large.reserve(10000 * 64);
        for (int i = 0; i < 10000; ++i)
            large += "rule type=\"domain-suffix\" value=\"d" + std::to_string(i) + ".bench.test\"\n";
        auto lr = parse_kdl(large);
        check(bool(lr) && lr->rules.size() == 10000 && lr->rules[9999].value == "d9999.bench.test",
              "10k flat KDL rules parse accurately via fast path");
    }
    if (!failures) std::cout << "KDL rule tests passed\n";
    return failures ? 1 : 0;
}
