module;
#include <nexus/protocol_quic_tunnel.h>
export module plugin.masque.config;
import std;
import plugin.masque.address;
import plugin.masque.capsule;
import plugin.masque.headers;
import plugin.masque.control;

export namespace plugin::masque {
    struct Destination {
        Prefix prefix;
        std::uint16_t first, last;

        [[nodiscard]] auto matches(this Destination const& self, nx_socket_address const& peer) noexcept -> bool {
            return peer.ip.family == self.prefix.family && peer.port >= self.first && peer.port <= self.last &&
                self.prefix.includes(peer.ip.bytes);
        }
    };

    struct Config {
        nx_key_services_v1 const& keys;
        std::uint32_t role;
        bool server = false, system = false, ip = false;
        std::string authority, authorization;
        std::string path{default_path}, protocol = "connect-ip";
        std::vector<std::pair<std::string, std::string>> headers;
        std::vector<Destination> allow;
        std::uint16_t mtu = 1280;
        std::vector<Prefix> local;
        std::vector<Range> routes;
        Scope scope;
        mutable LeasePool pool;

        Config(nx_key_services_v1 const& keys, std::uint32_t role, bool server)
            : keys(keys), role(role), server(server), ip(role == NX_ENDPOINT) {}
        Config(Config const&) = delete;
        auto operator=(Config const&) -> Config& = delete;
        ~Config() {
            keys.host->crypto->cleanse(reinterpret_cast<std::uint8_t*>(authorization.data()), authorization.size());
            for (auto& [name, value] : headers)
                keys.host->crypto->cleanse(reinterpret_cast<std::uint8_t*>(value.data()), value.size());
        }

        [[nodiscard]] auto authenticate(this Config const& self, Headers const& message) noexcept -> bool {
            if (message.authority != self.authority) return false;
            auto candidate = bearer(message.authorization);
            auto expected = std::string_view(self.authorization).substr(7);
            return expected.size() == candidate.size() && self.keys.equal(
                reinterpret_cast<std::uint8_t const*>(candidate.data()),
                reinterpret_cast<std::uint8_t const*>(expected.data()), expected.size()) == 1;
        }
    };
}

namespace plugin::masque {
    auto text(nx_option_text v) noexcept -> std::string_view {
        return {v.data ? v.data : "", v.size};
    }

    auto string(nx_option_value const& v) noexcept -> std::optional<std::string_view> {
        if (v.tag.data || v.kind != NX_OPTION_STRING || (!v.text.data && v.text.size)) return {};
        return text(v.text);
    }

    auto positive(nx_option_value const& v, std::uint64_t limit) noexcept -> std::optional<unsigned> {
        if (v.tag.data || (v.kind != NX_OPTION_UINT && (v.kind != NX_OPTION_INT || v.i64 <= 0))) return {};
        auto value = v.kind == NX_OPTION_UINT ? v.u64 : static_cast<std::uint64_t>(v.i64);
        if (!value || value > limit) return {};
        return static_cast<unsigned>(value);
    }

    struct Options {
        Config& config;
        nx_options_v1 const& source;
        Prefix listen;
        std::vector<Prefix> clients;
        std::vector<Range> allowed;
        std::vector<std::string_view> seen;
        bool require_v3 = false, have_v3 = true, disjoint = false;

        auto destination(this Options& self, nx_option_node const& node) -> bool {
            if (self.config.role != NX_INBOUND || node.argument_count || node.child_count ||
                node.property_count != 3) return false;
            std::optional<Prefix> network;
            std::optional<unsigned> low, high;
            for (auto const& prop : std::span(node.properties, node.property_count)) {
                auto name = text(prop.name);
                if (name == "cidr") {
                    auto s = string(prop.value);
                    if (!s || !s->contains('/')) return false;
                    network = parse_address(self.config.keys, *s);
                } else if (name == "first-port") low = positive(prop.value, 65535);
                else if (name == "last-port") high = positive(prop.value, 65535);
                else return false;
            }
            if (!network || !network->aligned() || !low || !high || *low > *high) return false;
            self.config.allow.push_back({*network, static_cast<std::uint16_t>(*low), static_cast<std::uint16_t>(*high)});
            return true;
        }

        auto header(this Options& self, std::string_view name, nx_option_value const& raw) -> bool {
            auto value = string(raw);
            if (self.config.server || name.empty() || name.size() > 128 ||
                !std::ranges::all_of(name, token_char) || !value || value->size() > 4096 ||
                std::ranges::any_of(*value, [](unsigned char c) { return (c < 32 && c != '\t') || c == 127; }))
                return false;
            std::string key(name);
            std::ranges::transform(key, key.begin(), ascii_lower);
            if (key == "host" || key == "capsule-protocol" || key == "proxy-authorization" ||
                key == "connection" || key == "content-length" || key == "transfer-encoding" ||
                std::ranges::any_of(self.config.headers, [&](auto const& h) { return h.first == key; })) return false;
            self.config.headers.emplace_back(std::move(key), *value);
            return true;
        }

        auto header_node(this Options& self, nx_option_node const& node) -> bool {
            if (node.tag.data || node.property_count || node.child_count || !node.arguments) return false;
            auto key = text(node.name);
            if (key != "header") return node.argument_count == 1 && self.header(key, node.arguments[0]);
            if (node.argument_count != 2) return false;
            auto name = string(node.arguments[0]);
            return name && self.header(*name, node.arguments[1]);
        }

        auto credential(this Options& self, nx_option_value const& arg) -> bool {
            if (arg.tag.data || !self.config.authorization.empty()) return false;
            nx_option_text contents;
            if (nx_options_file(&self.source, &arg, &contents) || !contents.data) return false;
            auto token = text(contents);
            if (token.ends_with('\n')) {
                token.remove_suffix(1);
                if (token.ends_with('\r')) token.remove_suffix(1);
            }
            if (!valid_token(token)) return false;
            auto& header = self.config.authorization;
            header.reserve(7 + token.size());
            header.assign("Bearer ").append(token);
            return true;
        }

        auto authentication(this Options& self, nx_option_node const& node) -> bool {
            if (node.argument_count) return false;
            if (node.property_count == 1 && !node.child_count) {
                auto const& prop = node.properties[0];
                return text(prop.name) == "bearer-file" && self.credential(prop.value);
            }
            if (node.child_count != 1 || node.property_count || !node.children) return false;
            auto const& child = node.children[0];
            return text(child.name) == "bearer-file" && !child.tag.data && !child.child_count &&
                !child.property_count && child.argument_count == 1 && child.arguments &&
                self.credential(child.arguments[0]);
        }

        auto addresses(this Options& self, std::string_view name, nx_option_node const& node) -> bool {
            if ((!self.config.server && (name == "client-address" || name == "allow-ip" || name == "address")) ||
                (self.config.server && name == "local-address")) return false;
            for (auto const& arg : std::span(node.arguments, node.argument_count)) {
                auto raw = string(arg);
                if (!raw) return false;
                auto value = parse_address(self.config.keys, *raw);
                if (!value) return false;
                if (name == "local-address" &&
                    std::ranges::contains(self.config.local, value->family, address_family)) return false;
                if ((name == "client-address" || name == "address") &&
                    ((!raw->contains('/') && self.config.role == NX_ENDPOINT) || !value->bits))
                    return false;
                if (name == "client-address") self.clients.push_back(*value);
                else if (name == "address" || name == "local-address") self.config.local.push_back(*value);
                else {
                    if (!raw->contains('/') || !value->aligned()) return false;
                    (name == "allow-ip" ? self.allowed : self.config.routes).push_back(range(*value));
                }
            }
            return true;
        }

        auto connect_ip(this Options& self, nx_option_node const& node) -> bool {
            if (self.config.role != NX_INBOUND || node.property_count || node.argument_count ||
                !node.child_count || !node.children || std::ranges::contains(self.seen, "mode")) return false;
            self.seen.push_back("mode");
            self.config.ip = true;
            bool device = false;
            for (auto const& child : std::span(node.children, node.child_count)) {
                if (!child.name.data || child.tag.data || child.property_count || child.child_count ||
                    !child.argument_count || !child.arguments) return false;
                auto name = text(child.name);
                if (name == "interface-name") {
                    if (std::exchange(device, true) || child.argument_count != 1 ||
                        !string(child.arguments[0])) return false;
                    continue;
                }
                if (name == "local-address") name = "address";
                else if (name != "client-address" && name != "allow-ip") return false;
                if (!self.addresses(name, child)) return false;
            }
            return device && !self.allowed.empty() && !self.clients.empty() &&
                self.config.local.size() == self.clients.size();
        }

        auto read(this Options& self, nx_option_node const& node) -> bool {
            if (!node.name.data || node.tag.data || (node.argument_count && !node.arguments) ||
                (node.property_count && !node.properties)) return false;
            auto name = text(node.name);
            if (name == "allow") return self.destination(node);
            if (name == "authentication") return self.authentication(node);
            if (name == "connect-ip") return self.connect_ip(node);
            if (name == "headers") {
                if (self.config.server || node.argument_count || node.property_count || !node.child_count || !node.children)
                    return false;
                for (auto const& field : std::span(node.children, node.child_count))
                    if (!self.header_node(field)) return false;
                return true;
            }
            if (node.property_count || node.child_count || !node.argument_count) return false;
            if (name == "header") return self.header_node(node);
            if (name == "address" || name == "client-address" || name == "local-address" ||
                name == "advertise-routes" || name == "allow-ip") return self.addresses(name, node);
            if (std::ranges::contains(self.seen, name)) return false;
            self.seen.push_back(name);
            auto& cfg = self.config;
            if (name == "version") {
                if (!cfg.server && node.argument_count != 1) return false;
                self.have_v3 = false;
                for (auto const& arg : std::span(node.arguments, node.argument_count)) {
                    auto value = positive(arg, 3);
                    if (!value) return false;
                    self.have_v3 |= *value == 3;
                }
                return true;
            }
            if (node.argument_count != 1) return false;
            auto const& arg = node.arguments[0];
            if (arg.tag.data) return false;
            if (name == "mtu") {
                auto value = positive(arg, max_link_mtu);
                if (!value || *value < 68) return false;
                cfg.mtu = static_cast<std::uint16_t>(*value);
                return true;
            }
            if (name == "system" || (name == "disable-version-fallback" && !cfg.server)) {
                if (arg.kind != NX_OPTION_BOOL) return false;
                (name == "system" ? cfg.system : self.require_v3) = arg.boolean;
                return true;
            }
            auto s = string(arg);
            if (!s || s->empty()) return false;
            if (name == "authority") {
                if (s->size() > 255 || std::ranges::any_of(*s, [](unsigned char c) {
                    return c <= 32 || c >= 127 || std::string_view("/?#@\\").contains(c);
                })) return false;
                cfg.authority = *s;
            } else if (name == "listen-address" && cfg.server) {
                auto addr = parse_address(cfg.keys, *s);
                if (!addr || s->contains('/')) return false;
                self.listen = *addr;
            } else if (name == "mode") {
                if (*s != "connect-ip" && *s != "connect-udp") return false;
                cfg.ip = *s == "connect-ip";
            } else if (name == "path") {
                if (!s->starts_with('/') || s->size() > 2048 || std::ranges::any_of(*s, [](unsigned char c) {
                    return c <= 32 || c >= 127 || c == '#';
                })) return false;
                cfg.path = *s;
            } else if (name == "protocol" && !cfg.server) {
                if (s->size() > 64 || !std::ranges::all_of(*s, token_char)) return false;
                cfg.protocol = *s;
            } else return false;
            return true;
        }

        auto server(this Options& self) -> bool {
            auto& cfg = self.config;
            if (cfg.mtu < 1280) return false;
            if (cfg.system) {
                if (cfg.mtu != 1280 || self.clients.size() != cfg.local.size()) return false;
                for (auto const& local : cfg.local)
                    if (!local.bits || !usable(local.family, local.ip) ||
                        (local.family == self.listen.family && local.ip == self.listen.ip)) return false;
            }
            for (auto const& client : self.clients.empty() ? cfg.local : self.clients) {
                if (self.clients.empty() && client.bits == 8 * octets(client.family)) continue;
                if (cfg.system && (!client.bits || !client.aligned() || !usable(client.family, client.ip) ||
                    cfg.pool.has(client.family) || std::ranges::count(cfg.local, client.family, address_family) != 1))
                    return false;
                cfg.pool.add(client, cfg.local, self.listen, cfg.system);
                if (cfg.system && !cfg.pool.has(client.family)) return false;
            }
            if (!cfg.pool.has(4) && !cfg.pool.has(6)) return false;
            if (!self.allowed.empty() && !cfg.routes.empty()) {
                if (!normalize(self.allowed) || !normalize(cfg.routes)) return false;
                std::vector<Range> intersection;
                auto adv = cfg.routes.begin();
                auto allow = self.allowed.begin();
                while (adv != cfg.routes.end() && allow != self.allowed.end()) {
                    if (auto value = adv->intersection(*allow)) intersection.push_back(*value);
                    if (std::tie(adv->family, adv->last) < std::tie(allow->family, allow->last)) ++adv;
                    else ++allow;
                }
                if (intersection.empty()) { self.disjoint = true; return false; }
                cfg.routes = std::move(intersection);
            } else if (!self.allowed.empty()) cfg.routes = std::move(self.allowed);
            else if (cfg.routes.empty()) {
                for (auto const& local : cfg.local)
                    if (local.bits < 8 * octets(local.family)) cfg.routes.push_back(range(local));
            }
            if (cfg.system) {
                for (auto const& rule : cfg.routes) if (!cfg.pool.has(rule.family)) return false;
                for (auto const& item : self.clients)
                    if (std::ranges::find(cfg.routes, item.family, address_family) == cfg.routes.end()) return false;
            } else std::erase_if(cfg.routes, [&](Range const& r) { return !cfg.pool.has(r.family); });
            return !cfg.routes.empty() && normalize(cfg.routes) && cfg.routes.size() <= 16;
        }

        auto finish(this Options& self) -> char const* {
            auto& cfg = self.config;
            if (cfg.authority.empty()) return "authority";
            if (cfg.authorization.empty()) return "authentication";
            if (!self.have_v3 && cfg.server) return "version";
            if (!self.have_v3 && self.require_v3) return "disable-version-fallback";
            if (!cfg.ip) {
                if (cfg.role == NX_ENDPOINT || !cfg.local.empty() || !cfg.routes.empty() || !self.allowed.empty() ||
                    !self.clients.empty() || !cfg.headers.empty() || cfg.system ||
                    std::ranges::contains(self.seen, "path") || std::ranges::contains(self.seen, "mtu") ||
                    std::ranges::contains(self.seen, "protocol")) return "mode";
                return cfg.server && cfg.allow.empty() ? "allow" : nullptr;
            }
            if (cfg.path.starts_with(ip_base)) {
                auto scope = ip_scope(cfg.keys, cfg.path);
                if (!scope) return "path";
                cfg.scope = *scope;
            }
            if (cfg.server) return self.server() ? nullptr : self.disjoint ? "allow-ip" : "client-address";
            if (cfg.local.empty() && cfg.protocol != "connect-ip") return "protocol";
            if (cfg.mtu < 1280 && (cfg.local.empty() || cfg.system || cfg.role == NX_ENDPOINT ||
                std::ranges::any_of(cfg.local, [](Prefix const& p) { return p.family == 6; }))) return "mtu";
            for (auto const& entry : cfg.local)
                if (cfg.system && !usable(entry.family, entry.ip)) return "local-address";
            return normalize(cfg.routes) ? nullptr : "advertise-routes";
        }
    };
}

export namespace plugin::masque {
    [[nodiscard]] inline auto prepare(nx_host_v1 const* host, std::uint32_t role, bool server,
                                      nx_options_v1 const* options, nx_quic_settings* settings) -> void* {
        auto* keys = nx_host_keys(host);
        if (!keys || !nx_options_valid(options) || !settings) return nullptr;
        auto config = std::make_unique<Config>(*keys, role, server);
        Options parser{*config, *options};
        for (auto const& node : std::span(options->nodes, options->count)) {
            if (!parser.read(node)) {
                nx_options_error_at(options, node.name);
                return nullptr;
            }
        }
        if (auto* error = parser.finish()) {
            nx_options_error(options, error);
            return nullptr;
        }
        *settings = {.flags = NX_QUIC_HTTP3 | NX_QUIC_DATAGRAMS, .retry_rate = UINT32_MAX,
                     .max_streams = server ? 16u : 4u};
        if (server) settings->flags |= NX_QUIC_LISTENER;
        if (config->ip) {
            settings->flags |= NX_QUIC_LINK;
            if (!server) settings->max_payload = std::clamp<std::size_t>(config->mtu + 64, 1200, 1452);
        }
        if (!config->ip || !config->allow.empty()) {
            settings->flags |= NX_QUIC_FIXED_UDP;
            if (!server) {
                settings->flags |= NX_QUIC_POOL_UDP;
                settings->pool_idle_ms = 60000;
            }
        }
        return config.release();
    }
}
