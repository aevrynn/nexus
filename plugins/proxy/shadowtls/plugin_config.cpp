module;
#include <nexus/protocol_secure_stream.h>
#include <nexus/protocol_keyed.h>
module plugin.shadowtls.config;
import std;
import plugin.shadowtls.records;
import plugin.shadowtls.replay;

namespace shadowtls {
    namespace {
        auto text(nx_option_text value) noexcept -> std::string_view {
            return {value.data, value.size};
        }
        auto string(nx_option_value const& value) noexcept -> std::string_view {
            if (value.tag.data || value.kind != NX_OPTION_STRING) return {};
            return text(value.text);
        }
        auto endpoint(std::string_view host, std::uint64_t port) noexcept -> std::optional<nx_exchange_peer> {
            if (!port || port > 65535 || host.empty() || host.size() > 253 ||
                std::ranges::any_of(host, [](unsigned char c) { return c < 33 || c > 126; })) return {};
            nx_exchange_peer peer{};
            std::ranges::copy(host, peer.host);
            peer.length = host.size();
            peer.port = static_cast<std::uint16_t>(port);
            return peer;
        }
        auto address(std::string_view value) noexcept -> std::optional<nx_exchange_peer> {
            auto colon = value.rfind(':');
            if (value.size() > 260 || colon == value.npos || !colon) return {};
            auto host = value.substr(0, colon);
            auto number = value.substr(colon + 1);
            if (host.front() == '[' && host.back() == ']') {
                host = host.substr(1, host.size() - 2);
                if (!host.contains(':')) return {};
            } else if (host.contains(':')) return {};
            if (host.contains('[') || host.contains(']') || number.empty() ||
                number.size() > 5 || number.front() == '0') return {};
            std::uint16_t port = 0;
            auto [end, error] = std::from_chars(number.data(), number.data() + number.size(), port);
            if (error != std::errc{} || end != number.data() + number.size()) return {};
            return endpoint(host, port);
        }

        auto peer(nx_option_node const& node, std::size_t offset, bool shorthand) noexcept
            -> std::optional<nx_exchange_peer> {
            if (node.tag.data || node.child_count) return {};
            if (shorthand && !node.property_count && node.argument_count == offset + 1)
                return address(string(node.arguments[offset]));
            if (node.argument_count != offset || node.property_count != 2) return {};
            std::string_view host;
            std::uint64_t port = 0;
            for (auto const& property : std::span(node.properties, node.property_count)) {
                auto const& value = property.value;
                if (text(property.name) == "host") host = string(value);
                else if (text(property.name) == "port" && !value.tag.data) {
                    if (value.kind == NX_OPTION_UINT) port = value.u64;
                    else if (value.kind == NX_OPTION_INT && value.i64 > 0) port = static_cast<std::uint64_t>(value.i64);
                }
            }
            return endpoint(host, port);
        }

        auto binding(Configuration& config, nx_option_node const& node, bool named) -> bool {
            if (!named && !node.argument_count) return false;
            auto name = lower_name(named ? text(node.name) : string(*node.arguments));
            std::array<Byte, 16> ip;
            if (!valid_hostname(name) || config.api.parse_ip(name.data(), name.size(), ip.data()) == 4) return false;
            auto target = peer(node, named ? 0 : 1, true);
            if (!target) return false;
            config.bindings.push_back({std::move(name), *target});
            return true;
        }

        auto parse_users(Configuration& config, nx_options_v1 const& options, nx_option_node const& block) -> bool {
            if (block.argument_count || block.property_count || !block.child_count ||
                !config.users.empty() || (config.client && block.child_count != 1)) return false;
            config.users.reserve(block.child_count);
            std::vector<std::string_view> names;
            names.reserve(block.child_count);
            for (auto const& node : std::span(block.children, block.child_count)) {
                if (node.tag.data || node.child_count || node.argument_count != 1) return false;
                nx_option_value const* file;
                std::string_view name;
                if (config.client) {
                    if (text(node.name) != "password-file" || node.property_count) return false;
                    file = node.arguments;
                } else {
                    if (text(node.name) != "user" || node.property_count != 1 ||
                        text(node.properties[0].name) != "password-file") return false;
                    file = &node.properties[0].value;
                    name = string(*node.arguments);
                    if (name.empty() || name.size() > 255 || name.contains('\0')) return false;
                    names.push_back(name);
                }
                nx_option_text password{};
                if (file->tag.data || nx_options_password(&options, file, &password)) return false;
                auto& user = config.users.emplace_back(config.api, name, text(password));
                if (!config.client) {
                    auto history = ReplayWindow::acquire(*config.listeners, config.api, user.password);
                    if (!history) return false;
                    user.history.emplace(std::move(*history));
                }
            }
            std::ranges::sort(names);
            return std::ranges::adjacent_find(names) == names.end();
        }
    }

    auto Configuration::parse(this Configuration& self, nx_options_v1 const& options)
        -> std::expected<void, std::string_view> {
        bool strict_seen = false, wildcard_seen = false;
        for (auto const& node : std::span(options.nodes, options.count)) {
            auto name = text(node.name);
            auto invalid = std::unexpected(name);
            if (node.tag.data) return invalid;
            if (name == "strict-tls13") {
                if (std::exchange(strict_seen, true) || node.property_count || node.child_count ||
                    node.argument_count != 1 || node.arguments->tag.data || node.arguments->kind != NX_OPTION_BOOL)
                    return invalid;
                self.strict = node.arguments->boolean != 0;
            } else if (name == "authentication") {
                if (!parse_users(self, options, node)) return invalid;
            } else if (self.client) return invalid;
            else if (name == "handshake" || name == "target") {
                auto& field = name == "handshake" ? self.backend : self.target;
                auto value = peer(node, 0, false);
                if (field.port || !value) return invalid;
                field = *value;
            } else if (name == "wildcard-sni") {
                if (std::exchange(wildcard_seen, true) || node.argument_count != 1 ||
                    node.property_count || node.child_count) return invalid;
                auto mode = string(*node.arguments);
                if (mode == "authed") self.wildcard = Wildcard::authed;
                else if (mode == "all") self.wildcard = Wildcard::all;
                else if (mode != "off") return invalid;
            } else if (name == "handshake-for-server-name") {
                if (node.child_count) {
                    if (node.argument_count || node.property_count) return invalid;
                    for (auto const& child : std::span(node.children, node.child_count)) {
                        auto kind = text(child.name);
                        if (!binding(self, child, kind != "server" && kind != "entry")) return invalid;
                    }
                } else if (!binding(self, node, false)) return invalid;
            } else return invalid;
        }
        if (self.users.empty()) return std::unexpected("authentication");
        if (!self.client && !self.backend.port) return std::unexpected("handshake");
        if (!self.client && !self.target.port) return std::unexpected("target");
        std::ranges::sort(self.bindings, {}, &Backend::name);
        if (std::ranges::adjacent_find(self.bindings, {}, &Backend::name) != self.bindings.end())
            return std::unexpected("handshake-for-server-name");
        return {};
    }
}
