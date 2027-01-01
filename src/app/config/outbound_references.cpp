// Resolve endpoint parameters once, before group, dependency and reload indexing.
module config;
import std;
import glaze;
import config.kdl_common;

namespace config {
    using namespace config::kdl;

    namespace {
        struct Reference {
            std::string endpoint;
            std::string parameter;
            bool peer;
            auto operator<=>(Reference const&) const = default;
        };
        using References = std::map<Reference, std::string>;

        auto reference(Node const& node, std::string const* endpoint) -> std::expected<Reference, std::string> {
            auto peer = property(node, "peer"), exit = property(node, "exit-node");
            if (!endpoint || !valid_name(*endpoint) || bool(peer) == bool(exit))
                return error("outbound reference requires an endpoint and exactly one peer or exit-node");
            auto value = string(peer ? *peer : *exit);
            if (!value || !(peer ? valid_name(*value) : valid_exit_node(*value)))
                return error("invalid outbound peer or exit-node");
            return Reference{*endpoint, *value, peer != nullptr};
        }

        // Only syntax positions which accept outbound names participate. In particular,
        // inbound detours and DNS server selections have their own name spaces.
        auto resolve(Node& field, Value* target, References& references) -> std::expected<void, std::string> {
            if (!property(field, "peer") && !property(field, "exit-node")) return {};
            auto key = reference(field, target ? string(*target) : nullptr);
            if (!key) return std::unexpected(std::move(key.error()));
            auto [entry, inserted] = references.try_emplace(std::move(*key));
            if (inserted) {
                auto const& [base, value, peer] = entry->first;
                entry->second = base + (peer ? "[peer=" : "[exit_node=") + value + "]";
                if (!valid_name(entry->second)) return error("outbound reference name is too long; declare an alias");
            }
            target->data = entry->second;
            if (std::erase_if(field.properties, [](auto const& kv) {
                return kv.first == "peer" || kv.first == "exit-node";
            }) != 1) return error("duplicate outbound reference parameter");
            return {};
        }

        auto resolve_field(Node& node, std::string_view key, References& references) -> std::expected<void, std::string> {
            for (auto& [name, value] : node.properties)
                if (name == key) return resolve(node, &value, references);
            return {};
        }

        auto resolve_route(Node& rule, References& references) -> std::expected<void, std::string> {
            if (rule.arguments.size() == 2) {
                auto key = string(rule.arguments[0]);
                if (key && (*key == "final" || *key == "route" || *key == "bypass"))
                    return resolve(rule, &rule.arguments[1], references);
            }
            return resolve_field(rule, "to", references);
        }

        auto resolve_block(Node& top, References& references) -> std::expected<void, std::string> {
            for (auto& node : top.children) {
                if (top.name == "routing") {
                    if (node.name == "rules" || node.name == "sub-rule") {
                        for (auto& rule : node.children)
                            if (auto ok = resolve_route(rule, references); !ok) return ok;
                    } else if (node.name == "final" || node.name == "global-outbound") {
                        if (auto ok = resolve(node, argument(node) ? &node.arguments[0] : nullptr, references); !ok) return ok;
                    }
                } else if (top.name == "dns" && node.name == "servers") {
                    for (auto& server : node.children)
                        if (auto ok = resolve_field(server, "detour", references); !ok) return ok;
                } else if (top.name == "outbounds" || top.name == "endpoints" || top.name == "http-clients") {
                    for (auto& field : node.children) {
                        if (field.name != "member" && field.name != "selected" && field.name != "detour" &&
                            !(top.name == "http-clients" && field.name == "outbound")) continue;
                        if (auto ok = resolve(field, argument(field) ? &field.arguments[0] : nullptr, references); !ok) return ok;
                    }
                }
            }
            return {};
        }

        auto is_reference(Node const& node) -> bool {
            if (node.name == "reference") return true;
            if (node.name != "outbound") return false;
            auto type = text_property(node, "type");
            return type && *type == "reference";
        }

        // Index a multi-peer document only when a reference actually uses
        // it. Each view then copies the common fields and its one subtree.
        struct PeerOptions {
            std::vector<Node const*> common;
            struct Selection { std::size_t position; Node const* block; };
            std::map<std::string_view, Selection, std::less<>> selected;

            // The source is immutable and the parent endpoint outlives this index.
            auto index(std::span<Node const> document) -> void {
                auto remember = [&](Node const& peer) {
                    if (auto tag = argument(peer)) selected.emplace(*tag, Selection{common.size(), &peer});
                };
                for (auto const& field : document) {
                    if (field.name == "peers") {
                        for (auto const& peer : field.children) remember(peer);
                    } else if (field.name == "peer") remember(field);
                    else common.push_back(&field);
                }
            }

            auto select(std::string_view tag) const -> std::expected<OptionBlock, std::string> {
                auto it = selected.find(tag);
                if (it == selected.end()) return error("missing endpoint peer options");
                g::KdlDocument fields;
                fields.reserve(common.size() + 1);
                for (std::size_t i = 0; i <= common.size(); ++i) {
                    if (i == it->second.position) fields.push_back(*it->second.block);
                    if (i < common.size()) fields.push_back(*common[i]);
                }
                return OptionBlock(std::move(fields));
            }
        };
    }

    [[gnu::cold, clang::minsize]] auto normalize_outbound_references(g::KdlDocument& document) -> std::expected<void, std::string> {
        References references;
        Node* outbounds = nullptr;
        for (auto& block : document) {
            if (block.name != "outbounds") continue;
            if (outbounds) return error("duplicate outbounds block");
            outbounds = &block;
            // Collect explicit names first, independent of declaration order.
            for (auto const& field : block.children) {
                if (!is_reference(field)) continue;
                auto name = argument(field);
                if (!name || !valid_name(*name) || !field.children.empty() ||
                    field.properties.size() != (field.name == "reference" ? 2u : 3u))
                    return error("reference requires a name, endpoint and one parameter");
                auto key = reference(field, text_property(field, "endpoint"));
                if (!key) return std::unexpected(std::move(key.error()));
                if (!references.emplace(std::move(*key), *name).second)
                    return error("duplicate outbound reference for the same endpoint and parameter");
            }
            if (!references.empty()) std::erase_if(block.children, is_reference);
        }
        for (auto& block : document)
            if (auto ok = resolve_block(block, references); !ok) return ok;
        if (references.empty()) return {};
        if (!outbounds) return error("outbound references require an outbounds block");
        // Stable order keeps selector-only changes out of reload identities.
        for (auto& [ref, alias] : references) {
            Node node{.name = "outbound"};
            node.arguments.push_back({std::move(alias), {}});
            node.properties.push_back({"type", {std::string("reference"), {}}});
            node.properties.push_back({"endpoint", {ref.endpoint, {}}});
            node.properties.push_back({ref.peer ? "peer" : "exit-node", {ref.parameter, {}}});
            outbounds->children.push_back(std::move(node));
        }
        return {};
    }

    [[gnu::cold, clang::minsize]] auto bind_endpoint_references(g::KdlDocument const& document, Config& config) -> std::expected<void, std::string> {
        auto& entries = config.endpoints;
        std::map<std::string_view, NamedEndpoint*, std::less<>> endpoints;
        std::map<std::pair<std::string_view, std::string_view>, WireGuardPeer const*> peers;
        std::map<WireGuardEndpoint const*, PeerOptions> peer_options;
        for (auto const& block : document) {
            if (block.name != "outbounds") continue;
            auto count = std::ranges::count_if(block.children, is_reference);
            if (!count) return {};
            // References cannot derive from other views. Reserve before borrowing
            // endpoint addresses, keeping the original records stable on append.
            entries.reserve(entries.size() + static_cast<std::size_t>(count));
            for (auto& ep : entries) {
                if (!endpoints.emplace(ep.name, &ep).second) return error("duplicate endpoint: ", ep.name);
                if (auto wg = std::get_if<WireGuardEndpoint>(&ep.config))
                    for (auto const& peer : wg->peers)
                        if (!peer.tag.empty()) peers.emplace(std::pair{std::string_view(ep.name), std::string_view(peer.tag)}, &peer);
            }
            for (auto const& node : block.children) {
                if (!is_reference(node)) continue;
                auto name = argument(node);
                auto key = reference(node, text_property(node, "endpoint"));
                if (!name || !key) return error("invalid outbound reference");
                auto parent = endpoints.find(key->endpoint);
                if (parent == endpoints.end()) return error("unknown endpoint in outbound reference: ", key->endpoint);
                if (parent->second->is_system()) return error("cannot derive an outbound from a system interface");
                auto& base = parent->second->config;
                auto& view = entries.emplace_back();
                view.name = *name;
                view.kind = parent->second->kind;
                if (key->peer) {
                    auto wg = std::get_if<WireGuardEndpoint>(&base);
                    auto found = peers.find({key->endpoint, key->parameter});
                    if (!wg || found == peers.end()) return error("unknown WireGuard peer on ", key->endpoint);
                    if (wg->tcp_options.binding.udp_bind_port.value_or(0))
                        return error("WireGuard peer references cannot share a fixed UDP bind port");
                    auto const& peer = *found->second;
                    // Copy only the selected peer, including its ACL, keys and MTU.
                    auto& selected = std::get<WireGuardEndpoint>(view.config);
                    selected.l3 = wg->l3;
                    selected.l3.tag = *name;
                    auto [options, inserted] = peer_options.try_emplace(wg);
                    if (inserted) options->second.index(wg->application.structured_options.nodes());
                    auto block = options->second.select(peer.tag);
                    if (!block) return std::unexpected(std::move(block.error()));
                    selected.application.structured_options = std::move(*block);
                    selected.host = peer.host;
                    selected.port = peer.port;
                    selected.addresses = wg->addresses;
                    selected.connect_timeout_ms = wg->connect_timeout_ms;
                    selected.bootstrap_resolver = wg->bootstrap_resolver;
                    selected.detour = wg->detour;
                    selected.tcp_options = wg->tcp_options;
                    selected.peers.push_back(peer);
                } else if (auto plugin = std::get_if<PluginEndpoint>(&base)) {
                    auto& exit = view.config.emplace<PluginEndpoint>();
                    exit.l3.tag = *name;
                    exit.l3.mtu = plugin->l3.mtu;
                    exit.exit_parent = key->endpoint;
                    exit.exit_node = std::move(key->parameter);
                } else {
                    auto mesh = std::get_if<MeshEndpoint>(&base);
                    if (!mesh) return error("exit-node requires a mesh or plugin endpoint");
                    mesh->exit_nodes.push_back(key->parameter);
                    auto& exit = view.config.emplace<MeshEndpoint>();
                    exit.l3.tag = *name;
                    exit.l3.mtu = mesh->l3.mtu;
                    exit.spec.library = mesh->spec.library;
                    exit.exit_node_allow_lan_access = mesh->exit_node_allow_lan_access;
                    exit.exit_parent = key->endpoint;
                    exit.exit_node = std::move(key->parameter);
                }
            }
        }
        return {};
    }
}
