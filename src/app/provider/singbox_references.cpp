// Resolve tagged sing-box targets before converting groups, routes and dialers.
module provider;
import std;
import :detail;

namespace provider::detail {
    namespace {
        struct PeerBinding {
            JsonVal const* endpoint;
            JsonVal const* peer;
            bool primary;
            std::string resolved;
        };
        using Peers = std::map<std::pair<std::string, std::string>, PeerBinding>;

        auto index_peers(JsonVal const& ep, std::string const& tag, Peers& peers) -> std::expected<void, std::string> {
            auto* list = ep.get("peers");
            if (!list || list->arr.empty()) return provider_error("WireGuard endpoint requires peers");
            for (auto const& peer : list->arr) {
                if (peer.get("allowed_ips"))
                    return provider_error("WireGuard allowed_ips is obsolete; use peer tags and explicit outbound references");
                if (peer.get("server") || peer.get("server_port"))
                    return provider_error("WireGuard peer requires address and port");
                if (peer.kind != JsonVal::Kind::obj_v || get_str(peer, "address").empty() ||
                    !valid_port(peer.get("port")) || get_str(peer, "public_key").empty())
                    return provider_error("incomplete WireGuard peer");
                auto* name = peer.get("tag");
                if (name && name->kind != JsonVal::Kind::str_v) return provider_error("invalid WireGuard peer tag");
                auto primary = &peer == &list->arr.front();
                if (!name || name->sval.empty()) {
                    if (!primary) return provider_error("additional WireGuard peers require tags for import");
                    continue;
                }
                if (tag.empty()) return provider_error("tagged WireGuard peers require an endpoint tag");
                if (!peers.emplace(std::pair{tag, name->sval}, PeerBinding{&ep, &peer, primary, {}}).second)
                    return provider_error("duplicate WireGuard peer tag on ", tag);
            }
            return {};
        }
    }

    auto bind_singbox_targets(JsonVal& root, ParsedDocument& doc, SingboxTargetRegistry& targets)
        -> std::expected<std::vector<SingboxPeer>, std::string> {
        Peers peers;
        std::set<std::string> used{"direct", "block"};
        std::vector<std::pair<std::string, std::string>> deferred;
        auto& tags = targets.raw_to_kdl_tag;
        // Reserve exact names before assigning suffixes to sanitized names.
        for (auto key : {"outbounds", "endpoints"}) {
            auto* items = root.get(key);
            if (!items) continue;
            for (auto const& item : items->arr) {
                auto type = lower_ascii(get_str(item, "type"));
                auto raw = get_str(item, "tag");
                if (type == "wireguard" && std::string_view(key) == "endpoints") {
                    if (auto ok = index_peers(item, raw, peers); !ok) return std::unexpected(ok.error());
                }
                if (raw.empty()) continue;
                auto [it, inserted] = tags.try_emplace(raw);
                if (!inserted) return provider_error("duplicate outbound or endpoint tag: ", raw);
                if (type == "direct" || type == "block") {
                    it->second = type;
                    if (type == "direct") doc.direct_aliases.insert(raw);
                    continue;
                }
                auto base = clean_display_name(raw);
                if (type == "selector" || type == "urltest") {
                    if (base == "direct" || base == "block") base += "-group";
                } else base = sanitize_tag(base, type.empty() ? "outbound" : type);
                if (base.empty()) return provider_error("unusable sing-box tag");
                if (base == raw && used.insert(base).second) it->second = std::move(base);
                else deferred.emplace_back(std::move(raw), std::move(base));
            }
        }
        for (auto& [raw, base] : deferred) tags.at(raw) = assign_unique_tag(std::move(base), used);

        // Only materialize additional dial targets when they are referenced.
        // References borrow the original peer records until conversion ends.
        std::vector<SingboxPeer> derived;
        auto bind = [&](JsonVal& ref) -> std::expected<void, std::string> {
            if (ref.kind != JsonVal::Kind::obj_v) return {};
            auto* tag = ref.get("tag");
            auto* peer = ref.get("peer");
            if (!tag || tag->kind != JsonVal::Kind::str_v || tag->sval.empty() ||
                ref.obj.size() != (peer ? 2u : 1u))
                return provider_error("invalid or unsupported parameterized outbound reference");
            auto name = tag->sval;
            if (!tags.contains(name) && name != "direct" && name != "block")
                return provider_error("unknown outbound reference: ", name);
            if (peer) {
                if (peer->kind != JsonVal::Kind::str_v || peer->sval.empty())
                    return provider_error("invalid outbound peer tag");
                auto found = peers.find({name, peer->sval});
                if (found == peers.end()) return provider_error("unknown WireGuard peer on ", name);
                auto& binding = found->second;
                if (!binding.primary) {
                    if (binding.resolved.empty()) {
                        if (get_bool(*binding.endpoint, "system") || valid_port(binding.endpoint->get("listen_port")))
                            return provider_error("cannot split peer references sharing a system interface or listen port");
                        binding.resolved = name + "[peer=" + peer->sval + "]";
                        if (!tags.emplace(binding.resolved, assign_unique_tag(sanitize_tag(binding.resolved, "wireguard-peer"), used)).second)
                            return provider_error("WireGuard peer reference collides with an existing tag");
                        derived.push_back({binding.endpoint, binding.peer, binding.resolved});
                    }
                    name = binding.resolved;
                }
            }
            ref = {};
            ref.kind = JsonVal::Kind::str_v;
            ref.sval = std::move(name);
            return {};
        };
        // Do not reinterpret unrelated objects, such as DNS policy or TLS metadata.
        auto visit = [&](this auto const& self, JsonVal& item) -> std::expected<void, std::string> {
            for (auto& [key, value] : item.obj) {
                if (key == "detour" || key == "outbound" || key == "default" || key == "final") {
                    if (auto ok = bind(value); !ok) return ok;
                } else if (key == "outbounds") {
                    for (auto& member : value.arr) if (auto ok = bind(member); !ok) return ok;
                } else if (key == "rules") {
                    for (auto& rule : value.arr) if (auto ok = self(rule); !ok) return ok;
                }
            }
            return {};
        };
        for (auto& [key, value] : root.obj) {
            if (key == "route") {
                if (auto ok = visit(value); !ok) return std::unexpected(ok.error());
            } else if (key == "outbounds" || key == "endpoints" || key == "http_clients") {
                for (auto& item : value.arr) if (auto ok = visit(item); !ok) return std::unexpected(ok.error());
            } else if (key == "dns") {
                for (auto& [field, entries] : value.obj) if (field == "servers")
                    for (auto& item : entries.arr) if (auto ok = visit(item); !ok) return std::unexpected(ok.error());
            }
        }
        return derived;
    }
}
