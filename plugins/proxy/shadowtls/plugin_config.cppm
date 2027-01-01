module;
#include <nexus/protocol_secure_stream.h>
#include <nexus/protocol_keyed.h>
export module plugin.shadowtls.config;
import std;
import plugin.shadowtls.records;
import plugin.shadowtls.replay;

export namespace shadowtls {
    enum class Wildcard { off, authed, all };

    struct Credential {
        Services const& services;
        std::string name;
        Buffer password;
        std::optional<ReplayWindow> history;

        Credential(Services const& api, std::string_view user, std::string_view value)
            : services(api), name(user), password(value.begin(), value.end()) {}
        Credential(Credential const&) = delete;
        auto operator=(Credential const&) -> Credential& = delete;
        Credential(Credential&&) noexcept = default;
        ~Credential() {
            if (!password.empty()) services.host->crypto->cleanse(password.data(), password.size());
        }
    };

    struct Backend {
        std::string name;
        nx_exchange_peer peer;
    };

    [[nodiscard]] inline auto lower_name(std::string_view value) -> std::string {
        std::string normalized(value);
        for (auto& c : normalized)
            if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + ('a' - 'A'));
        return normalized;
    }

    [[nodiscard]] inline auto valid_hostname(std::string_view name) noexcept -> bool {
        if (name.empty() || name.size() > 253) return false;
        for (auto label : name | std::views::split('.')) {
            if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
            for (char c : label)
                if (c != '-' && (c < 'a' || c > 'z') && (c < '0' || c > '9')) return false;
        }
        return true;
    }

    [[nodiscard]] inline auto public_name(std::string_view name) noexcept -> bool {
        constexpr std::array<std::string_view, 10> internal{
            ".localhost", ".local", ".localdomain", ".internal", ".arpa",
            ".lan", ".home", ".corp", ".intranet", ".invalid"
        };
        if (!valid_hostname(name) || !name.contains('.')) return false;
        auto tld = name.substr(name.rfind('.') + 1);
        if (!std::ranges::any_of(tld, [](char c) { return c >= 'a' && c <= 'z'; })) return false;
        return std::ranges::none_of(internal, [name](auto suffix) { return name.ends_with(suffix); });
    }

    [[nodiscard]] inline auto blocked_ipv4(Input ip) noexcept -> bool {
        return ip[0] == 0 || ip[0] == 10 || ip[0] == 127 || ip[0] >= 224 ||
            (ip[0] == 100 && (ip[1] & 0xc0) == 64) || (ip[0] == 169 && ip[1] == 254) ||
            (ip[0] == 172 && (ip[1] & 0xf0) == 16) || (ip[0] == 192 && ip[1] == 168) ||
            (ip[0] == 192 && !ip[1] && !ip[2]);
    }

    [[nodiscard]] inline auto public_address(nx_ip_address const& address) noexcept -> bool {
        Input ip = address.bytes;
        if (address.family == 4) return !blocked_ipv4(ip.first(4));
        if (address.family != 6) return false;
        auto zero = [](Input bytes) { return std::ranges::all_of(bytes, [](Byte b) { return !b; }); };
        if ((zero(ip.first(15)) && ip[15] <= 1) || ip[0] == 0xff || (ip[0] & 0xfe) == 0xfc ||
            (ip[0] == 0xfe && (ip[1] & 0x80))) return false;
        if (zero(ip.first(10)) && ip[10] == 0xff && ip[11] == 0xff) return !blocked_ipv4(ip.last(4));
        if (!ip[0] && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b) {
            if (zero(ip.subspan(4, 8))) return !blocked_ipv4(ip.last(4));
            if (!ip[4] && ip[5] == 1) return false;
        }
        return true;
    }

    struct Configuration {
        Services const& api;
        ReplayWindow::Registry* listeners;
        bool client, strict = true;
        Wildcard wildcard = Wildcard::off;
        nx_exchange_peer backend{}, target{};
        std::vector<Backend> bindings;
        std::vector<Credential> users;

        Configuration(Services const& services, ReplayWindow::Registry* group, bool outbound)
            : api(services), listeners(group), client(outbound) {}
        [[nodiscard]] auto parse(this Configuration& self, nx_options_v1 const& options)
            -> std::expected<void, std::string_view>;

        [[nodiscard]] auto authenticate(this Configuration const& self, Input hello) -> std::expected<Credential const*, Error> {
            if (hello.size() < 71 || hello[0] != 1 || hello[38] != 32) return nullptr;
            // Reuse the zero-tagged prefix across all users. The rest of the
            // ClientHello stays in its original borrowed buffer.
            std::array<Byte, 71> prefix{};
            std::copy_n(hello.data(), prefix.size() - tag_size, prefix.data());
            auto suffix = view(hello.subspan(prefix.size()));
            auto tag = hello.data() + prefix.size() - tag_size;
            Credential const* matched = nullptr;
            for (auto const& user : self.users) {
                std::array<Byte, 20> digest;
                if (self.api.hmac(NX_SHA1, view(user.password), view(prefix), suffix, digest.data(), digest.size()))
                    return std::unexpected(Error::backend);
                if (self.api.equal(digest.data(), tag, tag_size) && !matched) matched = &user;
            }
            return matched && matched->history && matched->history->admit(hello) ? matched : nullptr;
        }

        [[nodiscard]] auto uses_sni(this Configuration const& self, bool authenticated) noexcept -> bool {
            return !self.bindings.empty() || self.wildcard == Wildcard::all ||
                (self.wildcard == Wildcard::authed && authenticated);
        }

        auto select(this Configuration const& self, std::string_view name, bool authenticated,
                    nx_exchange_plan& plan) -> void {
            plan.backend = self.backend;
            plan.target = self.target;
            if (name.empty()) return;
            std::string folded;
            if (std::ranges::any_of(name, [](char c) { return c >= 'A' && c <= 'Z'; })) {
                folded = lower_name(name);
                name = folded;
            }
            auto binding = std::ranges::lower_bound(self.bindings, name, {}, &Backend::name);
            if (binding != self.bindings.end() && binding->name == name) {
                plan.backend = binding->peer;
                return;
            }
            if ((self.wildcard == Wildcard::all || (self.wildcard == Wildcard::authed && authenticated)) &&
                public_name(name)) {
                std::ranges::copy(name, plan.backend.host);
                plan.backend.length = name.size();
                plan.dial_timeout_ms = 5000;
            }
        }
    };
}
