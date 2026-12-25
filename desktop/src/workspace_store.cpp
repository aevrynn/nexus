module desktop.workspace_store;

import std;
import desktop.mini_json;
import desktop.os;
import desktop.regex_filter;
import desktop.workspace_hash;
import desktop.workspace_json;
import desktop.workspace_models;

namespace desktop {
    namespace {
        auto write_file_atomic_ws(std::filesystem::path const& path, std::string_view content) -> bool {
            return os::write_file_atomic_0600(path, content);
        }
    }

    auto make_outbound_tag(std::string_view id) -> std::string {
        return ws_hash::make_collision_free_tag("ob_", id);
    }

    auto make_group_tag(std::string_view id) -> std::string {
        if (id == kCanonicalProxyGroupId) return std::string(kCanonicalProxyGroupTag);
        return ws_hash::make_collision_free_tag("grp_", id);
    }

    auto ensure_workspace_v2_invariants(WorkspaceDocument& doc) -> void {
        doc.schema_version = 2;
        if (doc.active_config_mode.empty()) doc.active_config_mode = "workspace";

        // Ensure canonical grp_proxy exists at index 0
        auto gp_it = std::ranges::find(doc.groups, kCanonicalProxyGroupId, &GroupItem::id);
        if (gp_it == doc.groups.end()) {
            GroupItem gp{};
            gp.id = std::string(kCanonicalProxyGroupId);
            gp.tag = std::string(kCanonicalProxyGroupTag);
            gp.name = "Proxy";
            gp.mode = "selector";
            gp.filters.push_back({.subscription_id = "*"});
            if (!doc.outbounds.empty()) gp.selected_target = doc.outbounds.front().id;
            doc.groups.insert(doc.groups.begin(), std::move(gp));
        } else {
            gp_it->tag = std::string(kCanonicalProxyGroupTag);
            if (gp_it->name.empty()) gp_it->name = "Proxy";
        }

        // Enforce collision-free immutable tags
        std::unordered_set<std::string> used{"direct", "block", std::string(kCanonicalProxyGroupTag)};
        for (auto& ob : doc.outbounds) {
            if (ob.name.empty()) ob.name = ob.id;
            if (ob.tag.empty() || !ws_hash::is_clean_tag(ob.tag) || ob.tag == "direct" || ob.tag == "block" ||
                ob.tag == "proxy" || !used.insert(ob.tag).second) {
                std::string base = ob.id.empty() ? ob.name : ob.id;
                std::string cand = ws_hash::make_collision_free_tag("ob_", base);
                for (unsigned n = 2; !used.insert(cand).second; ++n)
                    cand = ws_hash::make_collision_free_tag("ob_", base + "#" + std::to_string(n));
                ob.tag = std::move(cand);
            }
        }
        for (auto& g : doc.groups) {
            if (g.id == kCanonicalProxyGroupId) {
                g.tag = std::string(kCanonicalProxyGroupTag);
                continue;
            }
            if (g.name.empty()) g.name = g.id;
            if (g.tag.empty() || !ws_hash::is_clean_tag(g.tag) || g.tag == "direct" || g.tag == "block" ||
                g.tag == "proxy" || !used.insert(g.tag).second) {
                std::string base = g.id.empty() ? g.name : g.id;
                std::string cand = ws_hash::make_collision_free_tag("grp_", base);
                for (unsigned n = 2; !used.insert(cand).second; ++n)
                    cand = ws_hash::make_collision_free_tag("grp_", base + "#" + std::to_string(n));
                g.tag = std::move(cand);
            }
        }

        // Ensure at least one routing scheme and valid active_routing_scheme_id
        if (doc.routing_schemes.empty()) {
            doc.routing_schemes.push_back({
                .id = "rs_default",
                .name = "Default",
                .domain_strategy = "as-is",
                .default_target = std::string(kCanonicalProxyGroupId),
            });
        }
        bool has_active_rs = !doc.active_routing_scheme_id.empty() &&
            std::ranges::any_of(doc.routing_schemes, [&](auto const& s) { return s.id == doc.active_routing_scheme_id; });
        if (!has_active_rs) doc.active_routing_scheme_id = doc.routing_schemes.front().id;

        if (doc.dns.simple.remote_detour_target.empty()) {
            doc.dns.simple.remote_detour_target = std::string(kCanonicalProxyGroupId);
        }
        // Reset dangling raw_config active mode back to workspace
        if (doc.active_config_mode.starts_with("raw_config:")) {
            auto rid = std::string_view(doc.active_config_mode).substr(11);
            if (!std::ranges::any_of(doc.raw_configs, [&](auto const& rc) { return rc.id == rid; })) {
                doc.active_config_mode = "workspace";
            }
        }
    }

    auto make_default_workspace() -> WorkspaceDocument {
        WorkspaceDocument doc{};
        doc.schema_version = 2;
        doc.active_config_mode = "workspace";
        doc.active_routing_scheme_id = "rs_default";
        doc.groups.push_back({
            .id = std::string(kCanonicalProxyGroupId),
            .tag = std::string(kCanonicalProxyGroupTag),
            .name = "Proxy",
            .mode = "selector",
            .filters = {{.subscription_id = "*"}},
            .sort_order = 0,
        });
        doc.routing_schemes.push_back({
            .id = "rs_default",
            .name = "Default",
            .domain_strategy = "as-is",
            .default_target = std::string(kCanonicalProxyGroupId),
            .rules = {{
                .id = "rule-lan-direct",
                .enabled = true,
                .locked = true,
                .scope = "routing_only",
                .target = "direct",
                .ips = {"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7"},
            }},
        });
        return doc;
    }

    auto workspace_to_json(WorkspaceDocument const& doc) -> std::string {
        return json_stringify(ws_codec::workspace_v2_to_json_value(doc), true);
    }

    auto workspace_from_json(std::string_view text)
        -> std::expected<WorkspaceDocument, std::string> {
        auto parsed = json_parse(text);
        if (!parsed) return std::unexpected(parsed.error());
        if (!parsed->is_object()) return std::unexpected("workspace.json root must be an object");
        auto const& root = std::get<JsonObject>(parsed->data);
        auto const* sv = json_find(root, "schema_version");
        if (!sv || !sv->is_i64() || std::get<std::int64_t>(sv->data) != 2) {
            return std::unexpected("workspace.json requires explicit integer schema_version == 2");
        }

        WorkspaceDocument doc = ws_codec::workspace_v2_from_json_object(root);
        ensure_workspace_v2_invariants(doc);
        return doc;
    }

    auto load_workspace(std::filesystem::path const& path) -> std::expected<WorkspaceDocument, std::string> {
        std::ifstream in(path, std::ios::binary);
        if (!in) return std::unexpected("cannot open workspace.json");
        std::ostringstream ss;
        ss << in.rdbuf();
        return workspace_from_json(ss.str());
    }

    auto save_workspace_atomic(std::filesystem::path const& path, WorkspaceDocument const& doc) -> bool {
        return write_file_atomic_ws(path, workspace_to_json(doc));
    }

    auto is_safe_subscription_link(std::string_view url) noexcept -> bool {
        if (url.empty() || url.size() > 4096) return false;
        for (unsigned char c : url) {
            if (c < 0x21 || c == 0x7F) return false;
        }
        auto lower_prefix = url.substr(0, std::min<std::size_t>(url.size(), 8));
        std::string lp;
        for (char c : lower_prefix) lp.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
        return lp.starts_with("https://") || lp.starts_with("http://") ||
               lp.starts_with("tg://") || lp.starts_with("mailto:");
    }

    auto sanitize_workspace_id(std::string_view raw) -> std::string {
        constexpr std::size_t limit = 48;
        std::string out;
        out.reserve(std::min(limit, raw.size()));
        for (unsigned char c : raw) {
            char ch;
            if (std::isalnum(c) || c == '_') ch = static_cast<char>(std::tolower(c));
            else if (c == '-' || c == ' ' || c == '.' || c == '/') ch = '-';
            else continue;
            if (ch == '-' && out.empty()) continue;
            if (out.size() < limit) out.push_back(ch);
            else if (ch != '-') return out; // The retained prefix ends before the trailing separators.
        }
        while (!out.empty() && out.back() == '-') out.pop_back();
        return out.empty() ? "item" : std::move(out);
    }

    auto is_raw_config_mode(WorkspaceDocument const& doc) noexcept -> bool {
        return doc.active_config_mode.starts_with("raw_config:") && doc.active_config_mode.size() > 11;
    }

    auto active_raw_config_id(WorkspaceDocument const& doc) noexcept -> std::string_view {
        return is_raw_config_mode(doc) ? std::string_view(doc.active_config_mode).substr(11) : std::string_view{};
    }

    auto resolve_group_members_offline(
        WorkspaceDocument const& doc,
        GroupItem const& g) -> std::vector<std::string_view> {
        std::vector<std::string_view> ids;
        std::pmr::monotonic_buffer_resource arena;
        std::pmr::unordered_set<std::string_view> seen{&arena};
        bool const all = std::ranges::any_of(g.filters, [](GroupFilter const& f) {
            return (f.subscription_id.empty() || f.subscription_id == "*") && f.include_regex.empty() && f.exclude_regex.empty();
        });
        auto const count = g.static_members.size() + (all ? doc.outbounds.size() : 0);
        ids.reserve(count);
        seen.reserve(count);
        auto add_id = [&](std::string_view id) {
            if (id.empty() || id == g.id || !seen.insert(id).second) return;
            ids.push_back(id);
        };
        for (auto const& m : g.static_members) add_id(m);
        for (auto const& f : g.filters) {
            FilterMatcher inc_re(f.include_regex);
            FilterMatcher exc_re(f.exclude_regex);
            for (auto const& ob : doc.outbounds) {
                bool const is_manual = ob.subscription_id.empty() || ob.subscription_id == "manual";
                if (!f.subscription_id.empty() && f.subscription_id != "*") {
                    if (f.subscription_id == "manual") { if (!is_manual) continue; }
                    else if (ob.subscription_id != f.subscription_id) continue;
                }
                if (inc_re.valid() && !inc_re.matches(ob.name)) continue;
                if (exc_re.valid() && exc_re.matches(ob.name)) continue;
                add_id(ob.id);
            }
        }
        return ids;
    }

    auto OutboundLabels::refresh(std::span<OutboundItem const> outbounds) -> void {
        duplicates_.clear();
        if (outbounds.size() < 2) return;
        std::pmr::monotonic_buffer_resource arena;
        std::pmr::unordered_map<std::string_view, std::size_t> next{&arena};
        next.reserve(outbounds.size());
        for (auto const& ob : outbounds) {
            auto [it, unique] = next.try_emplace(ob.name.empty() ? ob.id : ob.name, 0);
            if (!unique) it->second = 1;
        }
        if (next.size() == outbounds.size()) return;
        for (auto const& ob : outbounds) {
            auto const& name = ob.name.empty() ? ob.id : ob.name;
            auto& ordinal = next.find(name)->second;
            if (!ordinal) continue;
            // An imported name can itself start with an ordinal.
            std::string numbered;
            do {
                numbered = std::format("{} · {}", ordinal++, name);
            } while (next.contains(numbered));
            duplicates_.emplace(ob.tag, std::move(numbered));
        }
    }

    auto OutboundLabels::label(OutboundItem const& ob) const noexcept -> std::string_view {
        return label(ob.tag, ob.name.empty() ? ob.id : ob.name);
    }

    auto OutboundLabels::label(std::string const& tag, std::string_view fallback) const noexcept -> std::string_view {
        if (!duplicates_.empty()) {
            if (auto it = duplicates_.find(tag); it != duplicates_.end()) return it->second;
        }
        return fallback;
    }

    WorkspaceTargetIndex::WorkspaceTargetIndex(WorkspaceDocument const& doc) {
        entries_.reserve(2 * (doc.outbounds.size() + doc.groups.size()));
        auto add = [&](auto const& item, Entry entry) {
            if (!item.id.empty()) entries_.try_emplace(item.id, entry);
            if (!item.tag.empty()) entries_.try_emplace(item.tag, entry);
        };
        for (auto const& group : doc.groups) add(group, Entry{.group = &group});
        for (auto const& ob : doc.outbounds) add(ob, Entry{.outbound = &ob});
    }

    auto find_outbound(WorkspaceDocument const& doc, std::string_view id_or_tag) -> OutboundItem const* {
        for (auto const& ob : doc.outbounds) {
            if (ob.id == id_or_tag || (!ob.tag.empty() && ob.tag == id_or_tag)) return &ob;
        }
        return nullptr;
    }

    auto find_group(WorkspaceDocument const& doc, std::string_view id_or_tag) -> GroupItem const* {
        for (auto const& g : doc.groups) {
            if (g.id == id_or_tag || (!g.tag.empty() && g.tag == id_or_tag)) return &g;
        }
        return nullptr;
    }

    auto find_routing_scheme(WorkspaceDocument const& doc, std::string_view id) -> RoutingScheme const* {
        for (auto const& rs : doc.routing_schemes) {
            if (rs.id == id) return &rs;
        }
        return nullptr;
    }

    auto active_routing_scheme(WorkspaceDocument const& doc) -> RoutingScheme const* {
        if (auto const* rs = find_routing_scheme(doc, doc.active_routing_scheme_id)) return rs;
        return doc.routing_schemes.empty() ? nullptr : &doc.routing_schemes.front();
    }

    auto active_raw_config(WorkspaceDocument const& doc) -> RawConfigItem const* {
        auto rid = active_raw_config_id(doc);
        if (rid.empty()) return nullptr;
        for (auto const& rc : doc.raw_configs) {
            if (rc.id == rid) return &rc;
        }
        return nullptr;
    }

    auto canonical_proxy_group(WorkspaceDocument const& doc) -> GroupItem const* {
        if (auto const* g = find_group(doc, kCanonicalProxyGroupId)) return g;
        return doc.groups.empty() ? nullptr : &doc.groups.front();
    }

    namespace {
        auto builtin(std::string_view ref, std::string_view lower) noexcept -> bool {
            return std::ranges::equal(ref, lower, [](unsigned char ch, unsigned char expected) {
                return (ch >= 'A' && ch <= 'Z' ? ch + ('a' - 'A') : ch) == expected;
            });
        }

        auto builtin_label(std::string_view ref, bool is_en) noexcept -> std::string_view {
            if (builtin(ref, "direct")) return is_en ? "Direct" : "直连";
            if (builtin(ref, "block") || builtin(ref, "reject")) return is_en ? "Block" : "拦截";
            return {};
        }

        auto builtin_tag(std::string_view ref) noexcept -> std::string_view {
            for (std::string_view tag : {"direct", "block", "proxy"}) {
                if (builtin(ref, tag)) return tag;
            }
            return {};
        }
    }

    auto WorkspaceTargetIndex::resolve(std::string_view ref) const -> Target {
        if (ref.empty()) return {ref, nullptr, nullptr};
        auto it = entries_.find(ref);
        auto [group, ob] = it != entries_.end() ? it->second : Entry{};
        return {ref, group, ob};
    }

    auto WorkspaceTargetIndex::Target::tag() const -> std::string {
        if (auto tag = builtin_tag(ref); !tag.empty()) return std::string(tag);
        if (group) return group->tag.empty() ? make_group_tag(group->id) : group->tag;
        if (outbound) return outbound->tag.empty() ? make_outbound_tag(outbound->id) : outbound->tag;
        return std::string(ref);
    }

    auto WorkspaceTargetIndex::Target::label(bool is_en, OutboundLabels const& labels) const -> std::string_view {
        if (auto name = builtin_label(ref, is_en); !name.empty()) return name;
        if (group) return group->name.empty() ? group->id : group->name;
        return outbound ? labels.label(*outbound) : ref;
    }

    auto resolve_display_name(
        WorkspaceDocument const& doc, std::string_view ref, bool is_en, OutboundLabels const* labels) -> std::string {
        if (ref.empty()) return {};
        if (auto name = builtin_label(ref, is_en); !name.empty()) return std::string(name);
        if (auto const* g = find_group(doc, ref)) return g->name.empty() ? g->id : g->name;
        if (auto const* ob = find_outbound(doc, ref)) {
            if (labels) return std::string(labels->label(*ob));
            return ob->name.empty() ? ob->id : ob->name;
        }
        return std::string(ref);
    }

    auto resolve_target_tag(WorkspaceDocument const& doc, std::string_view ref) -> std::string {
        if (ref.empty()) return {};
        if (auto tag = builtin_tag(ref); !tag.empty()) return std::string(tag);
        if (auto const* g = find_group(doc, ref)) return g->tag.empty() ? make_group_tag(g->id) : g->tag;
        if (auto const* ob = find_outbound(doc, ref)) return ob->tag.empty() ? make_outbound_tag(ob->id) : ob->tag;
        return std::string(ref);
    }

    auto resolve_target_id_by_tag(WorkspaceDocument const& doc, std::string_view tag) -> std::string {
        if (tag.empty()) return {};
        if (auto key = builtin_tag(tag); !key.empty())
            return std::string(key == "proxy" ? kCanonicalProxyGroupId : key);
        if (auto const* g = find_group(doc, tag)) return g->id;
        if (auto const* ob = find_outbound(doc, tag)) return ob->id;
        return std::string(tag);
    }
}
