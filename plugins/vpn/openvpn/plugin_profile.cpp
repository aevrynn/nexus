module;
#include <nexus/protocol_ip_listener.h>
module plugin.openvpn.profile;
import std;
import plugin.openvpn.bytes;

namespace ovpn {
    namespace {
        using Value = nx_option_value;
        using Node = nx_option_node;
        using Values = std::span<Value const>;

        auto string(nx_option_text value) noexcept -> std::string_view {
            return value.data ? std::string_view(value.data, value.size) : std::string_view{};
        }
        auto scalar(Value const& value) noexcept -> std::string_view {
            if (value.kind != NX_OPTION_STRING || value.tag.data) return {};
            auto result = string(value.text);
            return result.contains('\0') ? std::string_view{} : result;
        }
        template<std::unsigned_integral T>
        auto number(Value const& value, T& dest, std::uint64_t max = std::numeric_limits<T>::max()) -> bool {
            if (value.tag.data) return false;
            std::uint64_t n;
            if (value.kind == NX_OPTION_UINT) n = value.u64;
            else if (value.kind == NX_OPTION_INT && value.i64 >= 0) n = static_cast<std::uint64_t>(value.i64);
            else return false;
            if (n > max || n > std::numeric_limits<T>::max()) return false;
            dest = static_cast<T>(n);
            return true;
        }
        auto boolean(Value const& value, bool& dest) -> bool {
            if (value.kind != NX_OPTION_BOOL || value.tag.data || value.boolean > 1) return false;
            dest = value.boolean != 0;
            return true;
        }
        auto prefix(Services const& api, std::string_view value, bool optional = false)
            -> std::optional<nx_ip_prefix> {
            auto slash = value.find('/');
            auto ip = parse_address(api, value.substr(0, slash));
            if (!ip || (slash == value.npos && !optional)) return std::nullopt;
            nx_ip_prefix p{.address = *ip};
            p.prefix = ip->family == 4 ? 32 : 128;
            if (slash == value.npos) return p;
            auto bits = value.substr(slash + 1);
            auto [end, ec] = std::from_chars(bits.data(), bits.data() + bits.size(), p.prefix);
            if (ec != std::errc{} || end != bits.data() + bits.size() || p.prefix > (ip->family == 4 ? 32 : 128)) return std::nullopt;
            return p;
        }
        auto transport(std::string_view value) -> std::optional<Transport> {
            if (value == "tcp") return Transport::tcp;
            if (value == "udp") return Transport::udp;
            return std::nullopt;
        }

        auto pair(Node const& node, std::string_view a, std::string_view b)
            -> std::optional<std::array<Value, 2>> {
            if (node.tag.data || node.argument_count) return std::nullopt;
            std::array<Value, 2> values{};
            auto assign = [&](std::string_view name, Value const& value) {
                auto index = name == a ? 0 : name == b ? 1 : 2;
                if (index == 2 || value.tag.data || value.kind == NX_OPTION_NULL || values[index].kind) return false;
                values[index] = value;
                return true;
            };
            if (node.properties && node.property_count == 2 && !node.child_count) {
                for (auto const& [k, v] : std::span(node.properties, 2))
                    if (!assign(string(k), v)) return std::nullopt;
            } else if (node.children && node.child_count == 2 && !node.property_count) {
                for (auto const& field : std::span(node.children, 2)) {
                    if (field.tag.data || field.property_count || field.child_count || field.argument_count != 1 ||
                        !field.arguments || !assign(string(field.name), *field.arguments)) return std::nullopt;
                }
            } else return std::nullopt;
            return values;
        }

        struct Parser {
            Profile& profile;
            nx_options_v1 const& options;
            std::vector<nx_ip_prefix> networks;
            Value const* key{};
            Cipher primary{Cipher::aes_256_gcm};

            auto password(this Parser const& self, Value const& value) -> std::optional<std::string_view> {
                nx_option_text file{};
                if (value.tag.data || nx_options_password(&self.options, &value, &file)) return std::nullopt;
                return string(file);
            }

            auto remote(this Parser& self, Node const& node) -> bool {
                auto* client = self.profile.client.get();
                if (!client || node.tag.data || node.child_count ||
                    (node.argument_count && !node.arguments) || (node.property_count && !node.properties)) return false;
                Value const *host{}, *port{}, *mode{};
                if (node.argument_count) return false;
                for (auto const& [name, v] : std::span(node.properties, node.property_count)) {
                    if (string(name) == "host" && !host) host = &v;
                    else if (string(name) == "port" && !port) port = &v;
                    else if (string(name) == "transport" && !mode) mode = &v;
                    else return false;
                }
                if (!host || !port) return false;
                auto name = scalar(*host);
                Remote remote;
                auto& target = remote.target;
                if (name.empty() || name.size() > sizeof(target.host) || !number(*port, target.port) || !target.port)
                    return false;
                if (auto ip = parse_address(self.profile.api, name)) {
                    target.family = ip->family;
                    target.length = ip->family == 4 ? 4 : 16;
                    std::copy_n(ip->bytes, target.length, target.host);
                } else {
                    if (name.find_first_of(" \r\n\t/:") != name.npos) return false;
                    target.length = static_cast<std::uint8_t>(name.size());
                    std::ranges::copy(name, target.host);
                }
                if (mode) {
                    remote.transport = transport(scalar(*mode));
                    if (!remote.transport) return false;
                }
                client->remotes.push_back(remote);
                return true;
            }

            auto users(this Parser& self, ServerOptions& cfg, Node const& node) -> bool {
                if (node.argument_count || node.property_count || (node.child_count && !node.children)) return false;
                cfg.users.reserve(cfg.users.size() + node.child_count);
                for (auto const& child : std::span(node.children, node.child_count)) {
                    if (string(child.name) != "user" || child.tag.data || !child.arguments || child.argument_count != 1)
                        return false;
                    auto name = scalar(child.arguments[0]);
                    if (name.empty() || name.size() > 255) return false;
                    Value const* file{};
                    if (child.property_count == 1 && child.properties && !child.child_count) {
                        if (string(child.properties[0].name) != "password-file") return false;
                        file = &child.properties[0].value;
                    } else if (!child.property_count && child.children && child.child_count == 1) {
                        auto const& f = child.children[0];
                        if (string(f.name) != "password-file" || f.tag.data || f.argument_count != 1 ||
                            !f.arguments || f.child_count || f.property_count) return false;
                        file = f.arguments;
                    } else return false;
                    auto secret = self.password(*file);
                    if (!secret || !cfg.users.emplace_back().set(self.profile.api, name, *secret)) return false;
                }
                return true;
            }

            auto push(this Parser& self, ServerOptions& cfg, Node const& node) -> bool {
                if (node.argument_count || node.property_count || (node.child_count && !node.children)) return false;
                for (auto const& child : std::span(node.children, node.child_count)) {
                    if (child.tag.data || child.property_count || child.child_count || !child.argument_count || !child.arguments)
                        return false;
                    auto name = string(child.name);
                    Values args(child.arguments, child.argument_count);
                    if (name == "ping") {
                        if (args.size() != 1 || !number(args.front(), self.profile.ping_s, 3600)) return false;
                    } else if (name == "ping-restart") {
                        if (args.size() != 1 || !number(args.front(), self.profile.restart_s, 86400)) return false;
                    } else if (name == "redirect-gateway") {
                        if (args.size() != 1 || !boolean(args.front(), cfg.push.redirect_gateway)) return false;
                    } else if (name != "routes" && name != "dns" && name != "search-domains") return false;
                    else if (!self.server_list(cfg, name, args)) return false;
                }
                return true;
            }

            auto server_list(this Parser& self, ServerOptions& server, std::string_view name, Values args) -> bool {
                auto& cfg = self.profile;
                auto& push = server.push;
                for (auto const& arg : args) {
                    auto value = scalar(arg);
                    if (value.empty() || value.find_first_of(", \r\n\t") != value.npos) return false;
                    if (name == "search-domains") push.search_domains.emplace_back(value);
                    else if (name == "dns") {
                        if (!parse_address(cfg.api, value)) return false;
                        push.dns_servers.emplace_back(value);
                    } else if (name == "routes" || name == "address") {
                        auto entry = prefix(cfg.api, value);
                        if (!entry) return false;
                        if (name == "address") { self.networks.push_back(*entry); continue; }
                        auto bytes = std::span(entry->address.bytes).first(entry->address.family == 4 ? 4 : 16);
                        for (auto bit = unsigned(entry->prefix); bit < bytes.size() * 8; ++bit)
                            if (bytes[bit / 8] & (0x80u >> (bit % 8))) return false;
                        if (entry->address.family == 4) {
                            auto ip = read_be<std::uint32_t>(entry->address.bytes);
                            auto mask = entry->prefix ? UINT32_MAX << (32 - entry->prefix) : 0u;
                            push.routes_v4.push_back({v4_of(ip & mask), v4_of(mask), {}});
                        } else push.routes_v6.push_back({std::to_array(entry->address.bytes), entry->prefix, {}});
                    } else return false;
                }
                return true;
            }

            auto client_field(this Parser& self, ClientOptions& client, std::string_view name, Values args) -> bool {
                auto first = scalar(args.front());
                if (name == "local-address") {
                    for (auto const& arg : args) {
                        auto entry = prefix(self.profile.api, scalar(arg), true);
                        if (!entry || !entry->prefix || std::ranges::any_of(client.local, [&](auto const& ip) {
                            return ip.address.family == entry->address.family;
                        })) return false;
                        client.local.push_back(*entry);
                    }
                    return true;
                }
                if (name == "pull-filter") {
                    if (args.size() != 2 || scalar(args[1]).empty()) return false;
                    PullFilter filter{.prefix = std::string(scalar(args[1]))};
                    if (first == "ignore") filter.action = PullFilterAction::ignore;
                    else if (first == "reject") filter.action = PullFilterAction::reject;
                    else if (first != "accept") return false;
                    client.filters.push_back(std::move(filter));
                    return true;
                }
                if (args.size() != 1) return false;
                auto const& arg = args.front();
                if (name == "cipher") {
                    auto c = parse_cipher(first);
                    if (!c) return false;
                    self.primary = *c;
                } else if (name == "remote-random") return boolean(arg, client.random_order);
                else if (name == "route-no-pull") return boolean(arg, client.route_no_pull);
                else if (name == "reneg-bytes") return number(arg, self.profile.rekey.max_bytes);
                else if (name == "reneg-pkts") return number(arg, self.profile.rekey.max_packets);
                else if (name == "explicit-exit-notify") {
                    if (arg.kind == NX_OPTION_BOOL) {
                        client.exit_count = arg.boolean != 0;
                        return arg.boolean <= 1;
                    }
                    return number(arg, client.exit_count, 10);
                } else if (name == "connect-timeout-ms") return number(arg, client.timeout_ms, 3600000) && client.timeout_ms;
                else return false;
                return true;
            }

            auto field(this Parser& self, Node const& node) -> bool {
                auto& cfg = self.profile;
                auto name = string(node.name);
                if (node.tag.data || (node.property_count && !node.properties) || (node.argument_count && !node.arguments))
                    return false;
                if (name == "server") return cfg.client && cfg.client->remotes.empty() && self.remote(node);
                if (name == "users" && cfg.server) return self.users(*cfg.server, node);
                if (name == "push" && cfg.server) return self.push(*cfg.server, node);
                if (name == "servers" && cfg.client && cfg.client->remotes.empty() && !node.argument_count && !node.property_count &&
                    node.child_count && node.children) {
                    for (auto const& child : std::span(node.children, node.child_count)) {
                        if ((string(child.name) != "server" && string(child.name) != "remote") || !self.remote(child))
                            return false;
                    }
                    return true;
                }
                if (name == "authentication" && cfg.client) {
                    auto values = pair(node, "username", "password-file");
                    if (!values) return false;
                    auto name = scalar(values->front());
                    auto password = self.password(values->back());
                    if (name.empty() || (node.child_count && name.size() > 255) || !password) return false;
                    cfg.client->username = name;
                    cfg.client->password = *password;
                    return true;
                }
                if (name == "pull-filter" && cfg.client && node.property_count) {
                    auto values = pair(node, "action", "prefix");
                    return values && self.client_field(*cfg.client, name, *values);
                }
                if (name == "keepalive" && cfg.client && node.property_count) {
                    auto values = pair(node, "interval", "timeout");
                    return values && number(values->front(), cfg.ping_s, 3600)
                        && number(values->back(), cfg.restart_s, 86400);
                }
                if (node.child_count || node.property_count || !node.argument_count) return false;
                Values args(node.arguments, node.argument_count);
                if (std::ranges::any_of(args, [](auto const& a) { return a.tag.data != nullptr; })) return false;
                auto const& arg = args.front();
                auto first = scalar(arg);
                if (name == "data-ciphers") {
                    auto& allowed = cfg.handshake.data_ciphers;
                    for (auto const& value : args) {
                        auto c = parse_cipher(scalar(value));
                        if (!c) return false;
                        if (!std::ranges::contains(allowed, *c)) allowed.push_back(*c);
                    }
                    return true;
                }
                if (name == "keepalive" && cfg.client) {
                    return args.size() <= 2 && number(arg, cfg.ping_s, 3600)
                        && (args.size() == 1 || number(args.back(), cfg.restart_s, 86400));
                }
                if (args.size() == 1) {
                    if (name == "max-clients" && cfg.server)
                        return number(arg, cfg.server->pool.limit, 65535) && cfg.server->pool.limit;
                    if (name == "issue-auth-token" && cfg.server) return boolean(arg, cfg.server->issue_token);
                    if (name == "transport" && cfg.client) {
                        auto parsed = transport(first);
                        if (!parsed) return false;
                        cfg.handshake.transport = *parsed;
                        return true;
                    }
                    if (name == "mtu" && cfg.client) return number(arg, cfg.handshake.tun_mtu, 1500) && cfg.handshake.tun_mtu >= 576;
                    if (name == "mss-fix") {
                        std::uint16_t n;
                        if (!number(arg, n, 1500) || (n && n < 576)) return false;
                        cfg.mss_cap = n ? static_cast<std::uint16_t>(n - 40) : 0;
                        return true;
                    }
                    if (name == "reneg-sec") {
                        if (!number(arg, cfg.rekey.interval_ms, 86400)) return false;
                        cfg.rekey.interval_ms *= 1000;
                        return true;
                    }
                    if (name == "tls-auth-sha1") return boolean(arg, cfg.sha1);
                    if (name == "key-direction") {
                        if (first == "bidirectional" || (arg.kind == NX_OPTION_INT && arg.i64 == -1)) return true;
                        std::uint8_t value;
                        if (!number(arg, value, 1)) return false;
                        cfg.direction = static_cast<KeyDirection>(value);
                        return true;
                    }
                    if (name == "tls-auth-mode") {
                        if (first == "tls-auth") cfg.protection = Protection::tls_auth;
                        else if (first == "tls-crypt") cfg.protection = Protection::tls_crypt;
                        else if (first == "tls-crypt-v2") cfg.protection = Protection::tls_crypt_v2;
                        else if (first != "none") return false;
                        return true;
                    }
                    if (name == "static-key-file") { self.key = &arg; return true; }
                }
                if (cfg.server) return name == "address" && self.server_list(*cfg.server, name, args);
                return self.client_field(*cfg.client, name, args);
            }

            auto load_key(this Parser& self) -> bool {
                auto& cfg = self.profile;
                if (!self.key) return cfg.protection == Protection::none;
                if (cfg.protection == Protection::none) cfg.protection = Protection::tls_crypt;
                nx_option_text contents{};
                if (nx_options_file(&self.options, self.key, &contents)) return false;
                auto pem = string(contents);
                cfg.handshake.tls_auth_enabled = true;
                if (cfg.protection == Protection::tls_crypt_v2) {
                    if (cfg.server) {
                        auto parsed = parse_tls_crypt_v2_server_key(pem);
                        if (!parsed) return false;
                        cfg.server->v2.emplace(std::move(*parsed));
                    } else {
                        auto parsed = parse_tls_crypt_v2_client_key(pem);
                        if (!parsed) return false;
                        cfg.client->v2.emplace(std::move(*parsed));
                    }
                } else {
                    auto parsed = parse_static_key_v1(pem);
                    if (!parsed) return false;
                    cfg.static_key = *parsed;
                    cleanse(*parsed);
                }
                return true;
            }
        };
    }

    auto configure(Services const& api, nx_options_v1 const& options, std::uint32_t flags) -> std::unique_ptr<Profile> {
        auto fail = [&](char const* field) -> std::unique_ptr<Profile> {
            nx_options_error(&options, field);
            return nullptr;
        };
        if (!(flags & NX_IP_HAS_MEMORY_TLS)) return fail("host-tls");
        auto cfg = std::make_unique<Profile>(api);
        if (flags & NX_IP_SERVER) {
            cfg->server = std::make_unique<ServerOptions>();
            cfg->handshake.transport = flags & NX_IP_LISTENER_STREAM ? Transport::tcp : Transport::udp;
        } else cfg->client = std::make_unique<ClientOptions>();
        Parser parser{*cfg, options};
        std::vector<std::string_view> seen;
        for (auto const& node : std::span(options.nodes, options.count)) {
            auto name = string(node.name);
            bool repeated = name == "pull-filter" || name == "address" || name == "local-address" || name == "users";
            if ((!repeated && std::ranges::contains(seen, name)) || !parser.field(node)) {
                nx_options_error_at(&options, node.name);
                return nullptr;
            }
            if (!repeated) seen.push_back(name);
        }
        if (!parser.load_key()) return fail("static-key-file");
        auto& ciphers = cfg->handshake.data_ciphers;
        if (cfg->server) {
            auto& server = *cfg->server;
            if (!server.pool.configure(parser.networks)) return fail("address");
            auto const& pool = server.pool.prototype;
            if (pool.prefix4) {
                auto& gateway = server.gateways.emplace_back();
                gateway.address.family = 4;
                gateway.prefix = pool.prefix4;
                std::ranges::copy(pool.gateway4, gateway.address.bytes);
            }
            if (pool.prefix6) {
                auto& gateway = server.gateways.emplace_back();
                gateway.address.family = 6;
                gateway.prefix = pool.prefix6;
                std::ranges::copy(pool.gateway6, gateway.address.bytes);
            }
            if (ciphers.empty()) ciphers = default_data_ciphers();
            server.push.ping_s = cfg->ping_s;
            server.push.ping_restart_s = cfg->restart_s;
            cfg->rekey.transition_window_ms = 60000;
        } else {
            auto& client = *cfg->client;
            if (client.remotes.empty()) return fail("server");
            if (client.username.empty() != client.password.empty()) return fail("authentication");
            if (client.local.empty()) client.local.push_back({{4, {10, 8, 0, 2}}, 32});
            client.restrict_cipher = !ciphers.empty();
            if (!client.restrict_cipher) {
                ciphers.push_back(parser.primary);
                for (auto c : default_data_ciphers()) if (c != parser.primary) ciphers.push_back(c);
            }
            auto ms = cfg->rekey.interval_ms;
            cfg->rekey.transition_window_ms = std::clamp<std::uint64_t>(ms ? ms / 2 : 60000, 30000, 3600000);
        }
        return cfg;
    }
}
