module;
#include <nexus/protocol_quic_profile.h>
export module plugin.hysteria2.auth;
import std;
import plugin.hysteria2.wire;
import plugin.hysteria2.cover;
import plugin.hysteria2.profile;

namespace hy2_plugin {
    enum class Key { method, scheme, authority, path, status, host, credential, rate, udp, padding, count };
    using enum Key;

    export struct Claim {
        Text secret;
        std::uint64_t receive{};
        bool automatic{}, datagrams{};
    };

    export [[nodiscard]] auto read_headers(std::span<nx_h3_field const> fields, bool server) noexcept -> std::optional<Claim> {
        if (fields.size() > 64) return {};
        std::array<std::optional<Text>, static_cast<unsigned>(Key::count)> values;
        std::size_t remaining = 16384;
        bool ordinary = false;
        auto get = [&](Key key) -> std::optional<Text>& { return values[static_cast<unsigned>(key)]; };
        for (auto const& h : fields) {
            if (!h.name_size || h.name_size > remaining || h.value_size > remaining - h.name_size) return {};
            remaining -= h.name_size + h.value_size;
            Text name{h.name, h.name_size}, value{h.value, h.value_size};
            if (!valid_value(value) || (!value.empty() && (value.front() == ' ' || value.front() == '\t' ||
                value.back() == ' ' || value.back() == '\t'))) return {};
            Key key;
            if (name.starts_with(':')) {
                if (ordinary) return {};
                if (!server && name == ":status") key = status;
                else if (server && name == ":method") key = method;
                else if (server && name == ":scheme") key = scheme;
                else if (server && name == ":authority") key = authority;
                else if (server && name == ":path") key = path;
                else return {};
            } else {
                ordinary = true;
                if (!token(name) || std::ranges::any_of(name, [](char c) { return c >= 'A' && c <= 'Z'; }) ||
                    name == "connection" || name == "keep-alive" || name == "proxy-connection" ||
                    name == "transfer-encoding" || name == "upgrade" || (name == "te" && value != "trailers"))
                    return {};
                if (server && name == "hysteria-auth") key = credential;
                else if (name == "hysteria-cc-rx") key = rate;
                else if (!server && name == "hysteria-udp") key = udp;
                else if (name == "hysteria-padding") key = padding;
                else if (server && name == "host") key = host;
                else continue;
            }
            if (get(key)) return {};
            get(key) = value;
        }
        Claim claim;
        if (server) {
            if (get(method) != "POST" || get(scheme) != "https" || get(path) != "/auth" ||
                (get(authority) && get(host) && get(authority) != get(host)) ||
                get(authority).value_or(get(host).value_or("")) != "hysteria") return {};
            claim.secret = get(credential).value_or("");
            if (claim.secret.empty() || claim.secret.size() > 4096) return {};
        } else {
            if (get(status) != "233" || (get(udp) != "true" && get(udp) != "false")) return {};
            claim.datagrams = get(udp) == "true";
            if (get(rate) == "auto") { claim.automatic = true; return claim; }
        }
        auto parsed = decimal<std::uint64_t>(get(rate).value_or(""));
        if (!parsed) return {};
        claim.receive = *parsed;
        return claim;
    }
}

export namespace hy2_plugin {
    [[nodiscard]] inline auto server_rate(std::uint64_t send, std::uint64_t receive, bool ignore,
                                          std::uint64_t peer) noexcept -> std::optional<std::uint64_t> {
        if (ignore && receive && !peer) return {};
        if (ignore && !receive) return 0;
        return send ? std::min(send, peer) : peer;
    }
    [[nodiscard]] inline auto client_rate(std::uint64_t send, Claim const& peer) noexcept -> std::uint64_t {
        if (peer.automatic) return 0;
        return peer.receive ? std::min(send, peer.receive) : send;
    }

    class Auth {
        Profile const& profile_;
        nx_quic_port_v1 const& port_;
        std::int64_t request_ = -1;
        std::uint64_t selected_{};
        bool authorized_{}, udp_{};

        [[nodiscard]] auto response(this Auth const& self, std::int64_t id, std::uint64_t selected) -> int {
            auto rate = selected ? std::to_string(self.profile_.receive) : "auto";
            std::array fields{
                field(":status", "233"), field("hysteria-udp", self.profile_.udp ? "true" : "false"),
                field("hysteria-cc-rx", rate), field("hysteria-padding", "")
            };
            return self.port_.headers(self.port_.context, id, fields.data(), fields.size(), NX_QUIC_END);
        }

    public:
        Auth(Profile const& profile, nx_quic_port_v1 const& port) : profile_(profile), port_(port) {}
        [[nodiscard]] auto ready(this Auth const& self) noexcept -> bool { return self.authorized_; }
        [[nodiscard]] auto datagrams(this Auth const& self) noexcept -> bool { return self.authorized_ && self.udp_; }

        [[nodiscard]] auto start(this Auth& self) -> int {
            if (self.profile_.server) return NX_QUIC_OK;
            auto* channel = self.port_.open(self.port_.context, NX_QUIC_HTTP);
            if (!channel) return NX_QUIC_ERROR;
            self.request_ = channel->id;
            auto rate = std::to_string(self.profile_.receive);
            auto const& bytes = self.profile_.users.front().password;
            std::array fields{
                field(":method", "POST"), field(":scheme", "https"),
                field(":authority", "hysteria"), field(":path", "/auth"),
                field("hysteria-auth", {reinterpret_cast<char const*>(bytes.data()), bytes.size()}),
                field("hysteria-cc-rx", rate), field("hysteria-padding", "")
            };
            return self.port_.headers(self.port_.context, self.request_, fields.data(), fields.size(), NX_QUIC_END);
        }

        // DENIED asks the HTTP fallback to serve an ordinary request.
        // Quota reservation and the response precede visible authorization.
        [[nodiscard]] auto finish(this Auth& self, std::int64_t id, std::span<nx_h3_field const> fields) -> int {
            auto const& p = self.profile_;
            auto const& port = self.port_;
            if (id < 0 || (id & 3) || (!p.server && (self.authorized_ || id != self.request_))) return NX_QUIC_ERROR;
            auto claim = read_headers(fields, p.server);
            if (!claim) return p.server ? NX_QUIC_DENIED : NX_QUIC_ERROR;
            if (p.server && self.authorized_) return self.response(id, self.selected_);
            std::uint64_t selected;
            if (p.server) {
                auto rate = server_rate(p.send, p.receive, p.ignore, claim->receive);
                if (!rate) return NX_QUIC_DENIED;
                selected = *rate;
                auto* user = p.authenticate(claim->secret);
                if (!user || port.forward->admit(port.context, user->name.data(), user->name.size())) return NX_QUIC_DENIED;
                if (self.response(id, selected)) return NX_QUIC_ERROR;
            } else {
                selected = client_rate(p.send, *claim);
            }
            if (port.forward->publish(port.context, 0, selected, p.compensate)) return NX_QUIC_ERROR;
            self.selected_ = selected;
            self.udp_ = p.udp && (p.server || claim->datagrams);
            self.authorized_ = true;
            return NX_QUIC_OK;
        }
    };
}
