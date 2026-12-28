import std;
import rules;

namespace {
    int failures = 0;

    auto check(bool passed, std::string_view description) -> void {
        if (!passed) { ++failures; std::cerr << "FAIL: " << description << '\n'; }
    }

    auto count(std::uint64_t value) -> std::string {
        unsigned width = value < 64 ? 1 : value < 16384 ? 2 : value < 1073741824 ? 4 : 8;
        auto encoded = (value << 2) | (width == 1 ? 0 : width == 2 ? 1 : width == 4 ? 2 : 3);
        std::string result;
        for (unsigned i = 0; i < width; ++i) result.push_back(static_cast<char>(encoded >> (8 * i)));
        return result;
    }

    auto key(std::string_view value) -> std::string { return count(value.size()) + std::string(value); }
    auto str(std::string_view value) -> std::string { return std::string(1, '\2') + key(value); }
    auto array_header(std::uint64_t n) -> std::string { return std::string(1, '\5') + count(n); }
    auto entry(std::string_view type, std::string_view value, std::string const& child = {}) -> std::string {
        return std::string(1, '\3') + count(3) + key("type") + str(type) + key("value") + str(value) +
               key("children") + array_header(child.empty() ? 0 : 1) + child;
    }
    auto container(std::string const& payload) -> std::string {
        std::string result("NXRULES\0\0\2\0\0", 12);
        auto size = static_cast<std::uint32_t>(payload.size());
        for (int shift = 24; shift >= 0; shift -= 8) result.push_back(static_cast<char>(size >> shift));
        return result + payload;
    }
    auto document(std::string const& rule) -> std::string {
        return container(array_header(1) + rule);
    }
}

int main() {
    using namespace ::rules;
    // A hand-built fixture fixes the v2 wire names and BEVE tags independently of the writer.
    auto fixture = document(entry("domain-suffix", "Example.COM"));
    for (unsigned i = 0; i < 16; ++i) {
        auto corrupt = fixture;
        corrupt[i] ^= 1;
        check(!parse_beve(corrupt), "invalid magic, version, flags or length rejected");
    }
    auto legacy = fixture;
    legacy[9] = 1;
    check(!parse_beve(legacy), "v1 container rejected even with a valid array");
    auto body = fixture.substr(16);
    check(!parse_beve(container(std::string(1, '\3') + count(1) + key("rules") + body)), "wrapped array rejected");
    check(!parse_beve(container('\6' + body)), "leading BEVE delimiter rejected");
    check(!parse_beve(container(body + array_header(0))), "trailing array rejected");
    auto parsed = parse_beve(fixture);
    check(parsed && parsed->rules.size() == 1 && parsed->rules[0].value == "example.com", "v2 fixture decodes");
    if (parsed) {
        auto text = write_kdl(*parsed);
        check(bool(text), "fixture writes KDL");
        if (text) {
            auto read_text = parse_kdl(*text);
            check(bool(read_text), "converted KDL parses");
            if (read_text) {
                auto binary = write_beve(*read_text);
                check(bool(binary), "converted KDL writes BEVE");
                if (binary) {
                    check(*binary == document(entry("domain-suffix", "example.com")), "v2 writer matches canonical bytes");
                    auto decoded = parse_beve(*binary);
                    check(decoded && *decoded == *parsed, "BEVE to KDL to BEVE preserves semantics");
                }
            }
        }
    }
    auto reordered_rule = std::string(1, '\3') + count(3) + key("children") + std::string(1, '\5') + count(0) +
                          key("value") + str("example.com") + key("type") + str("domain-suffix");
    check(bool(parse_beve(document(reordered_rule))), "field order is not significant");
    auto duplicate_rule = std::string(1, '\3') + count(3) + key("type") + str("domain-suffix") +
                          key("type") + str("domain-suffix") + key("children") + std::string(1, '\5') + count(0);
    check(!parse_beve(document(duplicate_rule)), "duplicate rule field rejected");
    auto fields = key("type") + str("port") + key("value") + str("443");
    check(!parse_beve(document('\3' + count(2) + fields)), "missing children rejected");
    check(!parse_beve(document('\3' + count(4) + fields + key("children") + array_header(0) +
                               key("extra") + str("invalid"))), "extra rule field rejected");
    check(!parse_beve(document('\3' + count(3) + fields + key("children") + str(""))), "non-array children rejected");
    auto leaf = entry("port","443");
    auto v2 = document(entry("not","",leaf));
    check(bool(parse_beve(v2)), "hand-built v2 nested profile accepted");
    RuleSet mixed{{{"domain", "example.org"}, {"port", "443"}}};
    auto index = compile_nxmm(mixed);
    check(index && index->starts_with(std::string_view("NXMM\0\0\0\1", 8)) &&
          index->ends_with(document(leaf)), "NXMM v1 embeds an independent BEVE v2 tail");
    if (index) {
        auto restored = parse_nxmm(*index);
        check(restored && *restored == mixed, "mapped table and v2 tail roundtrip");
    }
    auto duplicate_child = std::string(1, '\3') + count(3) + key("type") + str("port") +
        key("children") + std::string(1, '\5') + count(0) + key("children") + std::string(1, '\5') + count(0);
    check(!parse_beve(document(duplicate_child)), "v2 duplicate child field rejected");
    check(!parse_beve(document(entry("not", "", duplicate_rule))), "duplicate field in nested rule rejected");
    auto unknown_field = std::string(1, '\3') + count(3) + key("type") + str("port") +
        key("value") + str("443") + key("unknown") + std::string(1, '\5') + count(0);
    check(!parse_beve(document(unknown_field)), "v2 unknown child field rejected");
    auto deep = leaf;
    for (unsigned i=1;i<max_rule_depth;++i) deep=entry("not","",deep);
    check(bool(parse_beve(document(deep))), "maximum nesting accepted");
    check(!parse_beve(document(entry("not", "", deep))), "v2 BEVE nesting limit enforced before decode");
    for (std::size_t length=0;length<v2.size();++length)
        check(!parse_beve(std::string_view(v2).substr(0,length)), "truncated v2 container rejected");
    auto too_many = container(array_header(max_rules + 1));
    check(!parse_beve(too_many), "oversized declared array rejected");
    auto huge_length = container(std::string("\5\xff\xff\xff\xff\xff\xff\xff\xff", 9));
    check(!parse_beve(huge_length), "oversized count rejected");
    check(!parse_beve(document(entry("domain-suffix", std::string(256, 'a')))), "oversized domain rejected");
    auto path = "/" + std::string(4094, 'a');
    check(bool(parse_beve(document(entry("process-path", path)))), "maximum string length accepted");
    check(!parse_beve(document(entry("process-path", path + 'a'))), "oversized string rejected");
    auto bad_nul = document(entry("ip-cidr", std::string("1.2.3.4\0evil/8", 14)));
    check(!parse_beve(bad_nul), "embedded NUL rejected in BEVE CIDR");
    for (std::size_t length = 0; length < fixture.size(); ++length) {
        check(!parse_beve(std::string_view(fixture).substr(0, length)), "truncated container rejected");
    }
    auto payload = std::string_view(fixture).substr(16);
    for (std::size_t length = 0; length < payload.size(); ++length) {
        check(!parse_beve(container(std::string(payload.substr(0, length)))), "truncated payload with adjusted length rejected");
    }
    check(!parse_beve(std::string(max_input_bytes + 1, 'x')), "input byte limit enforced");
    RuleSet empty;
    auto empty_binary = write_beve(empty);
    check(empty_binary && *empty_binary == container(array_header(0)), "empty set encodes as an empty array");
    if (empty_binary) {
        auto decoded = parse_beve(*empty_binary);
        check(decoded && *decoded == empty, "empty set roundtrips");
    }
    // Cross BEVE count-width boundaries. The length excludes writer padding.
    for (auto n : {63u, 64u, 16383u, 16384u}) {
        RuleSet set;
        set.rules.resize(n, Rule{"port", "443"});
        auto wire = write_beve(set);
        auto expected = array_header(n);
        for (unsigned i = 0; i < n; ++i) expected += leaf;
        check(wire && *wire == container(expected), "v2 exact size at array count boundary");
    }
    RuleSet high_scale;
    high_scale.rules.resize(300000, Rule{"domain-suffix", "example.com"});
    auto encoded = write_beve(high_scale);
    check(bool(encoded), "high-scale (>262144) rule count encodes");
    if (encoded) {
        auto decoded = parse_beve(*encoded);
        check(decoded && *decoded == high_scale, "high-scale (>262144) rule count roundtrips");
    }
    auto long_domain = std::string(63, 'a') + "." + std::string(63, 'b') + "." +
                       std::string(63, 'c') + "." + std::string(61, 'd');
    RuleSet large;
    large.rules.resize(1020000, Rule{"domain-suffix", long_domain});
    check(!write_beve(large), "BEVE output budget enforced");
    check(!write_kdl(large), "KDL output budget enforced");
    if (!failures) std::cout << "BEVE rule tests passed\n";
    return failures ? 1 : 0;
}
