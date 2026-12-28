module rules;
import std;

namespace rules {
    // Apply the reference direction to the same CIDR leaves as the flat IP tables.
    // Other destination predicates (port, IP version, private address) stay intact.
    auto decode_nxmm_tail(MmapMatcher const& mm, bool match_source) -> std::expected<RuleSet, Error> {
        auto tail = parse_beve(mm.tail_beve());
        if (tail && match_source) {
            auto convert = [](auto& self, Rule& node) -> void {
                if (node.type == "ip-cidr") node.type = "source-ip-cidr";
                for (auto& child : node.children) self(self, child);
            };
            for (auto& node : tail->rules) convert(convert, node);
        }
        return tail;
    }

    auto Matcher::compile_nxmm(std::shared_ptr<MmapMatcher const> mmap, TailValidator validate_tail) -> std::expected<Matcher, Error> {
        if (!mmap) return std::unexpected(Error{ErrorCode::invalid_rule, "null mmap matcher"});
        Matcher out;
        if (mmap->tail_beve_bytes() > 0) {
            auto tail = decode_nxmm_tail(*mmap, mmap->ip_cidr_match_source());
            if (!tail) return std::unexpected(std::move(tail.error()));
            if (!validate_tail(*tail)) return std::unexpected(Error{ErrorCode::invalid_rule, "unsupported mapped tail predicates"});
            auto compiled = Matcher::compile(std::move(*tail));
            if (!compiled) return std::unexpected(std::move(compiled.error()));
            out = std::move(*compiled);
        }
        out.mmap_ = std::move(mmap);
        return out;
    }

    auto RouteProgram::compile_predicates(std::span<ProgramRule const> rules, std::size_t root_count)
        -> std::expected<void, Error> {
        // A table may be used in both directions. The tail is normalized for
        // that direction once, even across direct and nested references.
        std::map<MmapMatcher const*, std::array<std::optional<std::uint32_t>, 2>> slots;
        std::vector<Matcher::MappedSet> tables;
        auto bind = [&](std::shared_ptr<MmapMatcher const> const& table, bool source)
            -> std::expected<std::uint32_t, Error> {
            source |= table->ip_cidr_match_source();
            auto& slot = slots[table.get()][source];
            if (slot) return *slot;
            if (tables.size() >= no_index)
                return std::unexpected(Error{ErrorCode::limit, "program table index overflow"});
            std::shared_ptr<Matcher const> tail;
            if (table->tail_beve_bytes()) {
                auto decoded = decode_nxmm_tail(*table, source);
                if (!decoded) return std::unexpected(std::move(decoded.error()));
                // eval_mmap visits tail roots in order and never uses a flat root index.
                auto compiled = Matcher::compile_raw(std::move(*decoded));
                if (!compiled) return std::unexpected(std::move(compiled.error()));
                tail = std::make_shared<Matcher const>(std::move(*compiled));
            }
            slot = static_cast<std::uint32_t>(tables.size());
            tables.push_back({table, std::move(tail), source});
            return *slot;
        };

        RuleSet flattened;
        flattened.rules.reserve(root_count);
        std::size_t nodes = 0;
        std::vector<std::uint32_t> bindings;
        for (std::size_t i = 0; i < rules.size(); ++i) {
            auto const& rule = rules[i];
            if (rule.mmap) {
                auto slot = bind(rule.mmap, rule.mmap_match_source);
                if (!slot) return std::unexpected(std::move(slot.error()));
                instructions_[i].mapped_set = *slot;
            }
            // Collect bindings in the same preorder as Matcher::compile_raw.
            // Check depth before copying any caller-supplied tree.
            auto visit = [&](auto& self, Rule const& node, unsigned depth) -> std::expected<void, Error> {
                if (depth > max_rule_depth || ++nodes > max_program_nodes)
                    return std::unexpected(Error{ErrorCode::limit, "program rule count exceeds limit"});
                if (node.type == "rule-set") {
                    auto const& sets = rule.mapped_sets;
                    if (!sets) return std::unexpected(Error{ErrorCode::invalid_rule, "unbound rule-set reference"});
                    auto it = sets->find(node.value);
                    if (it == sets->end() || !it->second)
                        return std::unexpected(Error{ErrorCode::invalid_rule, "unbound rule-set reference"});
                    auto slot = bind(it->second, false);
                    if (!slot) return std::unexpected(std::move(slot.error()));
                    bindings.push_back(*slot);
                }
                for (auto const& child : node.children)
                    if (auto ok = self(self, child, depth + 1); !ok) return ok;
                return {};
            };
            for (auto const& root : rule.predicates.rules)
                if (auto ok = visit(visit, root, 1); !ok) return ok;
            flattened.rules.append_range(rule.predicates.rules);
        }
        auto compiled = Matcher::compile_raw(std::move(flattened), bindings);
        if (!compiled) return std::unexpected(std::move(compiled.error()));
        for (auto const& set : tables) {
            compiled->needs_source_ |= set.match_source && set.table->has_ip();
            if (!set.tail) continue;
            compiled->needs_source_ |= set.tail->needs_source_;
            compiled->needs_auth_user_ |= set.tail->needs_auth_user_;
            compiled->needs_inbound_ |= set.tail->needs_inbound_;
            compiled->uses_process_ |= set.tail->uses_process_;
            compiled->uses_source_uid_ |= set.tail->uses_source_uid_;
            compiled->uses_dns_context_ |= set.tail->uses_dns_context_;
            compiled->uses_query_type_ |= set.tail->uses_query_type_;
        }
        compiled->mapped_sets_ = std::move(tables);
        matcher_ = std::move(*compiled);
        return {};
    }

    auto expand_rule_sets(RuleSet const& source,RuleSetLookup lookup,std::size_t& remaining,BindMappedSet bind)
        -> std::expected<RuleSet,Error> {
        std::vector<std::string_view> chain;
        auto budget=std::min(remaining,static_cast<std::size_t>(max_rules));
        auto limit=std::unexpected(Error{ErrorCode::limit,"expanded rule nesting or count exceeds limit"});
        auto expand=[&](auto&& self,Rule const& rule,unsigned depth) -> std::expected<Rule,Error> {
            if (depth>max_rule_depth || !budget) return limit;
            --budget;
            if (rule.type=="rule-set") {
                auto tag=std::string_view(rule.value);
                if (!rule.children.empty() || tag.empty() || tag.size()>255 || tag.contains('\0'))
                    return std::unexpected(Error{ErrorCode::invalid_rule,"invalid rule-set reference"});
                if (std::ranges::find(chain,tag)!=chain.end())
                    return std::unexpected(Error{ErrorCode::invalid_rule,"cyclic rule-set reference: "+rule.value});
                if (bind(tag)) return rule;
                auto* source=lookup(tag);
                if (!source || source->rules.empty())
                    return std::unexpected(Error{ErrorCode::invalid_rule,"unknown or empty rule-set: "+rule.value});
                chain.push_back(tag);
                Rule expanded{"or",{},{}};
                for (auto const& operand:source->rules) {
                    auto child=self(self,operand,depth+1);
                    if (!child) return child;
                    expanded.children.push_back(std::move(*child));
                }
                chain.pop_back();
                if (expanded.children.size()==1) return std::move(expanded.children.front());
                return expanded;
            }
            Rule result{rule.type,rule.value,{}};
            for (auto const& operand:rule.children) {
                auto child=self(self,operand,depth+1);
                if (!child) return child;
                result.children.push_back(std::move(*child));
            }
            return result;
        };
        RuleSet result{};
        for (auto const& rule:source.rules) {
            auto item=expand(expand,rule,1);
            if (!item) return std::unexpected(std::move(item.error()));
            result.rules.push_back(std::move(*item));
        }
        remaining=budget;
        return result;
    }
}
