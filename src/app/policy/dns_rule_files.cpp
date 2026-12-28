module policy.route_files;
import std;
import config;
import dns.policy;
import rules;
import rules.rule_input;
import state.core;

namespace route_config {
    auto load_dns_rules(config::DnsRouting& routing, RuleFileInput& input,
        std::optional<config::StateOptions> const& state) -> std::expected<void, std::string> {
        routing.cache_rule_fingerprints.clear();
        auto fingerprint = [&](std::string_view bytes) {
            if (routing.unified_cache_root.empty() && !routing.fakeip) return;
            auto hash = ::state::fingerprint(std::as_bytes(std::span(bytes)));
            routing.cache_rule_fingerprints.append(reinterpret_cast<char const*>(hash.data()), hash.size());
        };
        std::set<std::string_view> keys;
        std::size_t remaining = ::rules::max_input_bytes;
        for (auto const& [indices, file] : routing.rule_files) {
            if (indices.empty() || indices.front() >= routing.rules.size())
                return std::unexpected("invalid DNS rule-set reference");
            std::shared_ptr<rules::MmapMatcher const> mapped;
            ::rules::RuleSet parsed{};
            if (file.inline_rules) {
                parsed = *file.inline_rules;
                fingerprint(file.inline_kdl);
            } else if (!file.url.empty() && input.allows_unfetched_remote()) {
                parsed.rules.push_back({"domain", "remote-placeholder.invalid", {}});
            } else {
                auto const& key = file.url.empty() ? file.path : file.url;
                auto data = input.read(key);
                if (!data) return std::unexpected("DNS rule-set: " + data.error());
                if (!file.url.empty()) {
                    if (auto ok = verify_remote_ruleset_sha256(file, *data); !ok)
                        return std::unexpected("DNS rule-set: " + ok.error());
                }
                if (keys.insert(key).second) {
                    if (data->size() > remaining) return std::unexpected("DNS rule sets exceed 256 MiB total");
                    remaining -= data->size();
                }
                fingerprint(*data);
                if (file.format == config::RuleFormat::srs && state)
                    mapped = input.map_srs(*data, file.ip_cidr_match_source, *state);
                if (file.format == config::RuleFormat::nxmm && !file.url.empty()) {
                    auto table = input.open_remote_nxmm(key);
                    if (!table) return std::unexpected("DNS rule-set: " + table.error());
                    // DNS limits apply to expanded CIDRs and the complete
                    // predicate tree, including the implicit OR at the root.
                    auto decoded = ::rules::nxmm_to_ruleset(**table, file.ip_cidr_match_source);
                    if (!decoded) return std::unexpected("DNS rule-set: " + decoded.error().message);
                    parsed = std::move(*decoded);
                } else if (!mapped) {
                    auto decoded = ::rules::parse_rule_input(*data, rule_input_format(file.format), file.ip_cidr_match_source);
                    if (!decoded) return std::unexpected("DNS rule-set: " + decoded.error().message);
                    parsed = std::move(*decoded);
                }
            }
            auto& first = routing.rules[indices.front()];
            bool bound = mapped ? ::policy::bind_mapped_dns_rule_set(first, std::move(mapped))
                                : ::policy::bind_dns_rule_set(first, std::move(parsed));
            if (!bound)
                return std::unexpected("DNS rule-set contains unsupported conditions or exceeds limits");
            for (auto index : std::span(indices).subspan(1)) {
                if (index >= routing.rules.size()) return std::unexpected("invalid DNS rule-set reference");
                auto& rule = routing.rules[index];
                if (!rule.has_rule_set || (first.rule_set.needs_destination_ip && !rule.accepts_ip_predicates()))
                    return std::unexpected("DNS rule-set contains unsupported conditions for this rule");
                rule.rule_set = first.rule_set;
            }
        }
        return {};
    }
}
