module;
#include <nexus/protocol_ip.h>
export module plugin.wireguard.config;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.crypto;
import plugin.wireguard.endpoint;
import plugin.wireguard.routing;
import plugin.wireguard.multi_peer_outbound;

export namespace wireguard {
    struct Profile {
        crypto::Services const& services;
        SecretKey private_key;
        std::vector<OutboundPeerSpec> peers;
        std::vector<nx_destination> destinations;
        std::vector<nx_ip_prefix> addresses;
        std::vector<nx_ip_route> include, exclude;
        std::uint16_t mtu = 1420;
        bool on_demand = false;
        std::chrono::seconds idle_timeout{120};

        explicit Profile(crypto::Services const& services) : services(services) {}
    };
}

namespace wireguard::config {
    using Node = nx_option_node;
    using Value = nx_option_value;
    using Text = std::string_view;
    using Result = std::expected<void, char const*>;

    auto text(nx_option_text value) noexcept -> Text {
        return value.data ? Text(value.data, value.size) : Text{};
    }
    auto string(Value const& value) noexcept -> Text {
        if (value.tag.data || value.kind != NX_OPTION_STRING) return {};
        return text(value.text);
    }
    auto number(Value const& value) noexcept -> std::optional<std::uint64_t> {
        if (value.tag.data) return {};
        if (value.kind == NX_OPTION_UINT) return value.u64;
        if (value.kind == NX_OPTION_INT && value.i64 >= 0) return static_cast<std::uint64_t>(value.i64);
        return {};
    }
    auto simple(Node const& field) noexcept -> bool {
        return !field.tag.data && !field.child_count && !field.property_count &&
            field.argument_count && field.arguments;
    }
    auto scalar(Node const& field) noexcept -> Value const* {
        return simple(field) && field.argument_count == 1 && !field.arguments->tag.data ? field.arguments : nullptr;
    }
    auto number(Node const& field) noexcept -> std::optional<std::uint64_t> {
        if (auto item = scalar(field)) return number(*item);
        return {};
    }
    auto flag(Node const& field) noexcept -> std::optional<bool> {
        auto item = scalar(field);
        if (!item || item->kind != NX_OPTION_BOOL || item->boolean > 1) return {};
        return item->boolean != 0;
    }

    constexpr auto digit(char c) noexcept -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        return -1;
    }
    // The key files are canonical RFC 4648 with at most one final LF or CRLF.
    auto read_key(nx_options_v1 const& options, Node const& field, std::span<std::uint8_t, 32> out) noexcept -> bool {
        auto item = scalar(field);
        nx_option_text contents{};
        if (!item || nx_options_file(&options, item, &contents)) return false;
        auto input = text(contents);
        if (input.ends_with('\n')) {
            input.remove_suffix(1);
            if (input.ends_with('\r')) input.remove_suffix(1);
        }
        if (input.size() != 44 || input.back() != '=') return false;
        std::uint32_t acc = 0;
        unsigned bits = 0;
        auto pos = out.begin();
        for (char c : input.substr(0, 43)) {
            int n = digit(c);
            if (n < 0) return false;
            acc = (acc << 6) | static_cast<unsigned>(n);
            bits += 6;
            if (bits >= 8) {
                bits -= 8;
                *pos++ = static_cast<std::uint8_t>(acc >> bits);
            }
        }
        return !(acc & 3);
    }

    auto reserved(Node const& field, std::array<std::uint8_t, 3>& out) noexcept -> bool {
        if (!simple(field)) return false;
        if (field.argument_count == out.size()) {
            for (std::size_t i = 0; i < out.size(); ++i) {
                auto n = number(field.arguments[i]);
                if (!n || *n > 255) return false;
                out[i] = static_cast<std::uint8_t>(*n);
            }
            return true;
        }
        if (field.argument_count != 1) return false;
        std::uint32_t acc = 0;
        unsigned bits = 0;
        std::size_t pos = 0;
        for (char c : string(field.arguments[0])) {
            if (Text("= \t\r\n\f\v").contains(c)) continue;
            auto n = digit(c == '-' ? '+' : c == '_' ? '/' : c);
            if (n < 0) return false;
            acc = (acc << 6) | static_cast<unsigned>(n);
            bits += 6;
            if (bits >= 8) {
                if (pos == out.size()) return false;
                bits -= 8;
                out[pos++] = static_cast<std::uint8_t>(acc >> bits);
            }
        }
        return pos == out.size();
    }

    enum class Kind { local, allowed, excluded };
    auto prefix(crypto::Services const& keys, Text input, Kind kind) noexcept -> std::optional<AllowedPrefix> {
        auto slash = input.find('/');
        auto address = input.substr(0, slash);
        if (address.empty() || address.contains('\0')) return {};
        AllowedPrefix result{};
        auto family = keys.parse_ip(address.data(), address.size(), result.address.data());
        if (family != 4 && family != 6) return {};
        result.family = static_cast<std::uint8_t>(family);
        unsigned bits = family == 4 ? 32 : 128;
        if (slash != Text::npos) {
            auto suffix = input.substr(slash + 1);
            auto [end, ec] = std::from_chars(suffix.data(), suffix.data() + suffix.size(), bits);
            if (ec != std::errc{} || end != suffix.data() + suffix.size() ||
                bits > (family == 4 ? 32u : 128u) || (!bits && kind != Kind::allowed)) return {};
        } else if (kind != Kind::local) return {};
        result.bits = static_cast<std::uint8_t>(bits);
        if (kind != Kind::local && !valid_prefix(result)) return {};
        return result;
    }
    auto network_prefix(AllowedPrefix const& prefix) noexcept -> nx_ip_prefix {
        nx_ip_prefix out{.address = {.family = prefix.family}, .prefix = prefix.bits};
        std::ranges::copy(prefix.address, out.address.bytes);
        return out;
    }
    auto destination(crypto::Services const& keys, Node const& field) noexcept -> std::optional<nx_destination> {
        if (field.tag.data || field.child_count || field.argument_count || field.property_count != 2 || !field.properties)
            return {};
        Text host;
        std::optional<std::uint64_t> port;
        for (auto const& p : std::span(field.properties, field.property_count)) {
            if (text(p.name) == "host") host = string(p.value);
            else if (text(p.name) == "port") port = number(p.value);
        }
        if (!port || !*port || *port > 65535 || host.empty() || host.size() > 253 ||
            !std::ranges::all_of(host, [](unsigned char c) { return c >= 33 && c <= 126; })) return {};
        nx_destination result{.network = NX_UDP, .port = static_cast<std::uint16_t>(*port)};
        auto family = keys.parse_ip(host.data(), host.size(), result.host);
        if (family == 4 || family == 6) {
            result.family = static_cast<std::uint8_t>(family);
            result.length = family == 4 ? 4 : 16;
        } else {
            result.length = static_cast<std::uint8_t>(host.size());
            std::ranges::copy(host, result.host);
        }
        return result;
    }

    struct Peer {
        OutboundPeerSpec spec{.mtu = 0};
        std::optional<nx_destination> server;
        std::optional<bool> warp;
        std::array<std::uint8_t, 3> bytes{};
        bool key = false, has_reserved = false, keepalive = false;

        [[nodiscard]] auto field(this Peer& self, Profile& profile, nx_options_v1 const& options, Node const& node)
            -> Result {
            auto name = text(node.name);
            auto& peer = self.spec;
            if (name == "server") {
                if (self.server || !(self.server = destination(profile.services, node))) return std::unexpected("server");
            } else if (name == "peer-public-key-file") {
                if (std::exchange(self.key, true) || !read_key(options, node, peer.peer_public))
                    return std::unexpected("peer-public-key-file");
            } else if (name == "preshared-key-file") {
                if (peer.psk || !read_key(options, node, peer.psk.emplace().writable()))
                    return std::unexpected("preshared-key-file");
            } else if (name == "allowed-ips") {
                if (!simple(node)) return std::unexpected("allowed-ips");
                for (auto const& item : std::span(node.arguments, node.argument_count)) {
                    auto route = prefix(profile.services, string(item), Kind::allowed);
                    if (!route) return std::unexpected("allowed-ips");
                    peer.allowed_ips.push_back(*route);
                    profile.include.push_back({network_prefix(*route)});
                }
            } else if (name == "mtu") {
                auto value = number(node);
                if (peer.mtu || !value || *value < 68 || *value > 1500) return std::unexpected("mtu");
                peer.mtu = *value;
            } else if (name == "warp") {
                if (self.warp || !(self.warp = flag(node))) return std::unexpected("warp");
            } else if (name == "reserved") {
                if (std::exchange(self.has_reserved, true) || !reserved(node, self.bytes))
                    return std::unexpected("reserved");
            } else if (name == "keepalive-s") {
                auto value = number(node);
                if (std::exchange(self.keepalive, true) || !value || *value > 65535) return std::unexpected("keepalive-s");
                peer.persistent_keepalive = std::chrono::seconds(*value);
            } else return std::unexpected("peer");
            return {};
        }

        [[nodiscard]] auto append(this Peer&& self, Profile& profile) -> Result {
            if (!self.server) return std::unexpected("server");
            if (!self.key || self.spec.peer_public == Key{}) return std::unexpected("peer-public-key-file");
            auto warp = self.warp.value_or(self.bytes != std::array<std::uint8_t, 3>{});
            auto provider = ReservedProfile::create(warp ? Provider::warp : Provider::standard, self.bytes);
            if (!provider) return std::unexpected("reserved");
            self.spec.reserved = *provider;
            if (!routing::prepare_prefixes(self.spec.allowed_ips)) return std::unexpected("allowed-ips");
            profile.peers.push_back(std::move(self.spec));
            profile.destinations.push_back(*self.server);
            return {};
        }
    };

    [[nodiscard]] auto parse(Profile& profile, nx_options_v1 const& options, std::uint32_t flags) -> Result {
        bool key = false, mtu = false, demand = false, timeout = false;
        std::optional<Peer> single;
        std::set<Text> peer_tags;
        auto add_peer = [&](Node const& node) -> Result {
            if (text(node.name) != "peer" || node.tag.data || node.property_count || node.argument_count > 1 ||
                !node.children || !node.child_count || single) return std::unexpected("peer");
            if (node.argument_count) {
                auto tag = node.arguments ? string(node.arguments[0]) : Text{};
                if (tag.empty() || tag.size() > 255 || tag.contains('\0') || !peer_tags.insert(tag).second)
                    return std::unexpected("peer");
            }
            Peer peer;
            for (auto const& child : std::span(node.children, node.child_count)) {
                if (auto result = peer.field(profile, options, child); !result) return result;
            }
            return std::move(peer).append(profile);
        };

        for (auto const& node : std::span(options.nodes, options.count)) {
            auto name = text(node.name);
            if (name == "private-key-file") {
                if (std::exchange(key, true) || !read_key(options, node, profile.private_key.writable()))
                    return std::unexpected("private-key-file");
            } else if (name == "mtu") {
                auto value = number(node);
                if (std::exchange(mtu, true) || !value || *value < 68 || *value > 1500)
                    return std::unexpected("mtu");
                profile.mtu = static_cast<std::uint16_t>(*value);
            } else if (name == "on-demand") {
                auto value = flag(node);
                if (std::exchange(demand, true) || !value) return std::unexpected("on-demand");
                profile.on_demand = *value;
            } else if (name == "idle-timeout-s") {
                auto value = number(node);
                if (std::exchange(timeout, true) || !value || *value < 10 || *value > 86400)
                    return std::unexpected("idle-timeout-s");
                profile.idle_timeout = std::chrono::seconds(*value);
            } else if (name == "local-address") {
                if (!simple(node)) return std::unexpected("local-address");
                for (auto const& item : std::span(node.arguments, node.argument_count)) {
                    auto address = prefix(profile.services, string(item), Kind::local);
                    if (!address || std::ranges::any_of(profile.addresses, [&](auto const& old) {
                        return old.address.family == address->family;
                    })) return std::unexpected("local-address");
                    profile.addresses.push_back(network_prefix(*address));
                }
            } else if (name == "route-exclude") {
                if (!simple(node) || !(flags & NX_IP_SYSTEM)) return std::unexpected("route-exclude");
                for (auto const& item : std::span(node.arguments, node.argument_count)) {
                    auto route = prefix(profile.services, string(item), Kind::excluded);
                    if (!route) return std::unexpected("route-exclude");
                    profile.exclude.push_back({network_prefix(*route)});
                }
            } else if (name == "peer") {
                if (auto result = add_peer(node); !result) return result;
            } else if (name == "peers") {
                if (node.tag.data || node.property_count || node.argument_count || !node.children || !node.child_count)
                    return std::unexpected("peers");
                for (auto const& child : std::span(node.children, node.child_count)) {
                    if (auto result = add_peer(child); !result) return result;
                }
            } else {
                if (!profile.peers.empty()) return std::unexpected("peer");
                if (!single) single.emplace();
                if (auto result = single->field(profile, options, node); !result) return result;
            }
        }
        if (!key) return std::unexpected("private-key-file");
        if (single) {
            if (auto result = std::move(*single).append(profile); !result) return result;
        }
        if (profile.peers.empty() || profile.peers.size() > std::numeric_limits<std::uint16_t>::max())
            return std::unexpected("peer");
        if (timeout && !profile.on_demand) return std::unexpected("idle-timeout-s");
        if ((flags & NX_IP_DETOUR) && (profile.peers.size() > 1 || profile.on_demand)) return std::unexpected("detour");
        if (profile.addresses.empty()) profile.addresses.push_back({{4, {10, 0, 0, 2}}, 32});
        auto ipv6 = std::ranges::any_of(profile.addresses, [](auto const& address) { return address.address.family == 6; });
        std::set<Key> keys;
        crypto::X25519Private identity(profile.services, SecretKey(profile.private_key.view()));
        for (auto& peer : profile.peers) {
            if (!keys.insert(peer.peer_public).second || !identity.agree(peer.peer_public))
                return std::unexpected("peer-public-key-file");
            if (!peer.mtu) peer.mtu = profile.mtu;
            else if (peer.mtu > profile.mtu || (peer.mtu < 1280 &&
                (peer.allowed_ips.empty() ? ipv6 : std::ranges::any_of(peer.allowed_ips,
                    [](auto const& prefix) { return prefix.family == 6; }))))
                return std::unexpected("mtu");
            // Implicit cryptokey defaults authorize traffic but do not request OS routes.
            if (peer.allowed_ips.empty()) peer.allowed_ips = {{4, {}, 0}, {6, {}, 0}};
            peer.on_demand = profile.on_demand;
            peer.idle_timeout = profile.idle_timeout;
        }
        return {};
    }

    export auto prepare(nx_key_services_v1 const* services, nx_options_v1 const* options, std::uint32_t flags) -> void* {
        if (!nx_key_services_valid(services) || !nx_options_valid(options) ||
            (flags & ~(NX_IP_DETOUR | NX_IP_SYSTEM))) return nullptr;
        auto profile = std::make_unique<Profile>(*services);
        auto result = parse(*profile, *options, flags);
        if (!result) {
            nx_options_error(options, result.error());
            return nullptr;
        }
        return profile.release();
    }
    export auto release(void* config) noexcept -> void { delete static_cast<Profile*>(config); }
}
