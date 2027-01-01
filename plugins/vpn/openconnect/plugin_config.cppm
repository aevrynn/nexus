module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.config;
import std;
import plugin.openconnect.types;
import plugin.openconnect.otp;

export namespace openconnect {
    struct Profile {
        Keys const& keys;
        nx_destination server{.network = NX_TCP};
        std::string host, agent{"AnyConnect Linux_64 5.0"}, username, group;
        std::string password, cookie;
        Token token;
        bool dtls = true, fallback = true;
        std::uint16_t mtu = 1400, dpd = 30, keepalive = 20;
        nx_ip_prefix ipv4{}, ipv6{};

        explicit Profile(Keys const& services) : keys(services), token(services) {}
        Profile(Profile const&) = delete;
        auto operator=(Profile const&) -> Profile& = delete;
        ~Profile() {
            cleanse(keys, password);
            cleanse(keys, cookie);
        }
    };
}

namespace openconnect {
    [[nodiscard]] auto text(nx_option_text value) noexcept -> std::string_view {
        return value.data ? std::string_view(value.data, value.size) : std::string_view{};
    }

    [[nodiscard]] auto integer(nx_option_value const& value) noexcept -> std::optional<std::uint64_t> {
        if (value.kind == NX_OPTION_UINT) return value.u64;
        if (value.kind == NX_OPTION_INT && value.i64 >= 0) return static_cast<std::uint64_t>(value.i64);
        return {};
    }

    [[nodiscard]] auto scalar(nx_option_node const& node) noexcept -> bool {
        return !node.tag.data && node.arguments && node.argument_count == 1 && !node.child_count && !node.property_count &&
               !node.arguments->tag.data;
    }

    [[nodiscard]] auto endpoint_name(std::string_view name) noexcept -> bool {
        return !name.empty() && name.size() <= 253 &&
               std::ranges::all_of(name, [](unsigned char c) { return c >= 33 && c <= 126; });
    }

    struct Settings {
        Profile& profile;
        nx_options_v1 const& options;
        nx_option_value const* password_file{};
        nx_option_value const* cookie_file{};
        nx_option_value const* token_file{};
        std::string_view token_mode{};
        nx_option_text invalid{};
        static constexpr std::string_view fields[]{
            "server", "server-name", "authentication", "user-agent", "mtu", "dpd", "keepalive",
            "dtls", "dtls-fallback", "username", "group", "password-file", "cookie-file",
            "token-secret-file", "token-mode",
        };
        std::bitset<std::size(fields)> seen{};

        [[nodiscard]] auto once(this Settings& self, std::string_view field) noexcept -> bool {
            auto const match = std::ranges::find(fields, field);
            if (match == std::end(fields)) return false;
            auto const index = static_cast<std::size_t>(match - fields);
            if (self.seen[index]) return false;
            self.seen[index] = true;
            return true;
        }

        [[nodiscard]] auto server(this Settings& self, nx_option_node const& node) -> bool {
            if (node.argument_count || node.child_count || node.property_count != 2) return false;
            std::string_view name;
            auto& destination = self.profile.server;
            for (auto const& property : std::span(node.properties, node.property_count)) {
                self.invalid = property.name;
                if (property.value.tag.data) return false;
                auto const key = text(property.name);
                if (key == "host" && property.value.kind == NX_OPTION_STRING) {
                    name = text(property.value.text);
                } else if (key == "port") {
                    auto const port = integer(property.value);
                    if (!port || !*port || *port > 65535) return false;
                    destination.port = static_cast<std::uint16_t>(*port);
                } else return false;
            }
            self.invalid = node.name;
            if (!destination.port || !endpoint_name(name)) return false;
            auto ip = parse_ip(self.profile.keys, name);
            if (ip.family) {
                destination.family = ip.family;
                destination.length = static_cast<std::uint8_t>(address_size(ip.family));
                std::copy_n(ip.bytes, destination.length, destination.host);
            } else {
                destination.length = static_cast<std::uint8_t>(name.size());
                std::memcpy(destination.host, name.data(), name.size());
            }
            if (self.profile.host.empty()) self.profile.host = name;
            return true;
        }

        [[nodiscard]] auto credential(this Settings& self, std::string_view key, nx_option_value const& value,
                                      bool child) -> bool {
            if (!self.once(key) || value.tag.data || value.kind != NX_OPTION_STRING) return false;
            auto const data = text(value.text);
            auto& p = self.profile;
            if (key == "username" || key == "group") {
                if (!safe_text(data, true) || (child && (data.empty() || data.size() > 255))) return false;
                (key == "username" ? p.username : p.group) = data;
            } else if (key == "token-mode") {
                if (data != "hotp" && data != "totp") return false;
                self.token_mode = data;
            } else if (key == "password-file") self.password_file = &value;
            else if (key == "cookie-file") self.cookie_file = &value;
            else if (key == "token-secret-file") self.token_file = &value;
            else return false;
            return true;
        }

        [[nodiscard]] auto authentication(this Settings& self, nx_option_node const& node) -> bool {
            if (node.argument_count || (node.child_count && node.property_count)) return false;
            for (auto const& field : std::span(node.properties, node.property_count)) {
                self.invalid = field.name;
                if (!self.credential(text(field.name), field.value, false)) return false;
            }
            for (auto const& field : std::span(node.children, node.child_count)) {
                self.invalid = field.name;
                if (!scalar(field) || !self.credential(text(field.name), *field.arguments, true)) return false;
            }
            return true;
        }

        [[nodiscard]] auto addresses(this Settings& self, nx_option_node const& node) -> bool {
            if (!node.argument_count || node.property_count || node.child_count) return false;
            for (auto const& value : std::span(node.arguments, node.argument_count)) {
                if (value.tag.data || value.kind != NX_OPTION_STRING) return false;
                auto addr = prefix(self.profile.keys, text(value.text), PrefixKind::local);
                if (!addr) return false;
                auto& dest = addr->address.family == 4 ? self.profile.ipv4 : self.profile.ipv6;
                if (dest.address.family) return false;
                dest = *addr;
            }
            return true;
        }

        [[nodiscard]] auto option(this Settings& self, nx_option_node const& node) -> bool {
            self.invalid = node.name;
            if (node.tag.data || (node.argument_count && !node.arguments) ||
                (node.property_count && !node.properties) || (node.child_count && !node.children)) return false;
            auto const key = text(node.name);
            if (key == "local-address") return self.addresses(node);
            if (!self.once(key)) return false;
            if (key == "server") return self.server(node);
            if (key == "authentication") return self.authentication(node);
            if (!scalar(node)) return false;
            auto const& value = *node.arguments;
            auto& p = self.profile;
            if (key == "dtls" || key == "dtls-fallback") {
                if (value.kind != NX_OPTION_BOOL || value.boolean > 1) return false;
                (key == "dtls" ? p.dtls : p.fallback) = value.boolean != 0;
            } else if (key == "mtu" || key == "dpd" || key == "keepalive") {
                auto const n = integer(value);
                if (!n) return false;
                if (key == "mtu") {
                    if (*n < 576 || *n > 9000) return false;
                    p.mtu = static_cast<std::uint16_t>(*n);
                } else {
                    if (*n > 3600) return false;
                    (key == "dpd" ? p.dpd : p.keepalive) = static_cast<std::uint16_t>(*n);
                }
            } else {
                if (value.kind != NX_OPTION_STRING || !value.text.size || !value.text.data) return false;
                auto const data = text(value.text);
                if (key == "user-agent" && data.size() <= 256 && safe_text(data, true)) p.agent = data;
                else if (key == "server-name" && endpoint_name(data)) p.host = data;
                else return false;
            }
            return true;
        }

        [[nodiscard]] auto finish(this Settings& self, std::uint32_t flags) -> char const* {
            auto& p = self.profile;
            if (!p.server.port) return "server";
            if (!self.cookie_file && (p.username.empty() || !self.password_file) && !(flags & NX_IP_HAS_CLIENT_CERT))
                return "authentication";
            if (self.token_file && self.token_mode.empty()) return "token-mode";
            if (!self.token_file && !self.token_mode.empty()) return "token-secret-file";
            if (p.dtls && !p.fallback && (flags & NX_IP_DETOUR)) return "dtls-fallback";
            // Field structure and transport dependencies have been accepted.
            // Copy only secrets needed at runtime and drop all file views.
            if (self.password_file) {
                nx_option_text password{};
                if (nx_options_password(&self.options, self.password_file, &password)) return "password-file";
                p.password = text(password);
            }
            if (self.cookie_file) {
                nx_option_text cookie{};
                if (nx_options_file(&self.options, self.cookie_file, &cookie)) return "cookie-file";
                auto token = text(cookie);
                while (token.ends_with('\r') || token.ends_with('\n')) token.remove_suffix(1);
                if (token.empty() || !safe_text(token, true)) return "cookie-file";
                p.cookie = token;
            }
            if (self.token_file && !p.token.configure(self.options, *self.token_file, self.token_mode))
                return "token-secret-file";
            if (!p.ipv4.address.family && !p.ipv6.address.family)
                p.ipv4 = nx_ip_prefix{{4, {10, 99, 0, 2}}, 32};
            return nullptr;
        }
    };
}

export namespace openconnect {
    [[nodiscard]] auto prepare(Keys const* keys, nx_options_v1 const* options, std::uint32_t flags) -> void* {
        if (!nx_key_services_valid(keys) || !keys->host->monotonic_ms || !nx_options_valid(options) ||
            (flags & NX_IP_SERVER)) return nullptr;
        if (!(flags & NX_IP_HAS_TLS)) {
            nx_options_error(options, "host-tls");
            return nullptr;
        }
        auto profile = std::make_unique<Profile>(*keys);
        Settings settings{*profile, *options};
        for (auto const& node : std::span(options->nodes, options->count)) {
            if (!settings.option(node)) {
                nx_options_error_at(options, settings.invalid);
                return nullptr;
            }
        }
        if (auto field = settings.finish(flags)) {
            nx_options_error(options, field);
            return nullptr;
        }
        return profile.release();
    }
}
