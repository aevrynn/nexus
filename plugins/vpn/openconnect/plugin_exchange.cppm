module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.exchange;
import std;
import plugin.openconnect.types;
import plugin.openconnect.config;
import plugin.openconnect.otp;
import plugin.openconnect.http;
import plugin.openconnect.xml;
import plugin.openconnect.cstp;
import plugin.openconnect.hello;

export namespace openconnect {
    // The exchange pins each wire request until its write completes. The
    // worker releases this state immediately after publishing the IP lease.
    struct Exchange {
        Profile const& profile;
        Authentication auth;
        AuthStep step{};
        std::uint32_t backoff = 5;
        std::string request, response, fingerprint;
        std::array<std::uint8_t, 4096> buffer{};
        Response http;
        Negotiation negotiated;
        Master master{};
        std::vector<nx_socket_address> peers;
        std::size_t prefix{};
        nx_socket_address peer{};
        bool connect{}, dtls{};

        explicit Exchange(Profile const& config, nx_ip_host_v1 const& host)
            : profile(config), auth(config.keys), dtls(config.dtls && !(host.flags & NX_IP_DETOUR)) {
            if (host.flags & NX_IP_HAS_CLIENT_CERT) append_hex(fingerprint, {host.client_cert_sha256, 32});
        }
        ~Exchange() {
            reset();
            cleanse(profile.keys, master);
            cleanse(profile.keys, buffer);
        }

        auto reset(this Exchange& self) -> void {
            cleanse(self.profile.keys, self.request);
            cleanse(self.profile.keys, self.response);
            self.request.clear();
            self.response.clear();
            self.http = {};
        }

        auto remember(this Exchange& self, nx_socket_address const* peer) -> void {
            self.peer = peer ? *peer : nx_socket_address{};
            if (!peer || !peer->port || (peer->ip.family != 4 && peer->ip.family != 6)) return;
            auto same = [&](nx_socket_address const& item) {
                return item.port == peer->port && item.ip.family == peer->ip.family &&
                       item.scope_id == peer->scope_id &&
                       !std::memcmp(item.ip.bytes, peer->ip.bytes, address_size(peer->ip.family));
            };
            if (!std::ranges::any_of(self.peers, same)) self.peers.push_back(*peer);
        }

        [[nodiscard]] auto build(this Exchange& self) -> Result<bool> {
            auto const& p = self.profile;
            if (self.connect) {
                if (self.dtls && p.keys.host->secure_random(self.master.data(), self.master.size()))
                    return std::unexpected(Error::crypto);
                auto const& cookie = p.cookie.empty() ? self.auth.cookie : p.cookie;
                write_connect_request(self.request, p.host, p.agent, cookie, p.mtu, self.dtls ? View(self.master) : View{});
                cleanse(p.keys, self.auth.cookie);
                self.auth.cookie.clear();
                return true;
            }
            std::array<char, 8> code{};
            Wipe wipe{p.keys, code};
            std::string_view otp;
            if (self.step == AuthStep::otp || self.step == AuthStep::challenge) {
                auto result = p.token.generate(code);
                if (!result) return std::unexpected(result.error());
                if (result->empty()) return false;
                otp = *result;
            }
            if (self.step == AuthStep::username && p.username.empty()) return std::unexpected(Error::rejected);
            write_auth_request(self.request, AuthRequest{p.host, p.agent, p.username, p.password, p.group,
                self.fingerprint, self.auth.opaque, otp, self.step, self.auth.hints, self.auth.context});
            cleanse(p.keys, self.auth.context);
            self.auth.context.clear();
            return true;
        }

        [[nodiscard]] auto read(this Exchange& self, std::size_t length, bool eof) -> Result<bool> {
            if (length > self.buffer.size()) return std::unexpected(Error::oversized);
            auto const old = self.response.size();
            self.response.append(reinterpret_cast<char const*>(self.buffer.data()), length);
            if (!self.connect) {
                auto body = self.http.read(self.response, eof);
                if (!body) return std::unexpected(body.error());
                if (!*body) return false;
                if (auto result = parse_auth(self.auth, **body, self.http.cookies(self.response)); !result)
                    return std::unexpected(result.error());
                return true;
            }
            auto const end = self.response.find("\r\n\r\n", old > 3 ? old - 3 : 0);
            if (end == self.response.npos) {
                if (eof || self.response.size() >= 16384) return std::unexpected(Error::incomplete);
                return false;
            }
            self.prefix = end + 4;
            auto const headers = std::string_view(self.response).substr(0, self.prefix);
            if (auto r = self.negotiated.parse(self.profile, headers); !r) return std::unexpected(r.error());
            return true;
        }
    };
}
