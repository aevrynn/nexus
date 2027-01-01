export module plugin.openconnect.http;
import std;
import plugin.openconnect.types;

export namespace openconnect {
    // The caller may grow or relocate the buffer between reads. Decoded
    // chunks stay contiguous from body_ onward and each line is scanned once.
    class Response {
        enum class Phase { headers, fixed, until_eof, chunk_size, chunk_body, trailer };
        Phase phase_{};
        std::size_t cursor_{}, scan_{}, body_{}, size_{}, remaining_{};
        struct Field {
            std::size_t offset{}, length{};
        };
        Field context_, session_;

        // These offsets stay valid if the receive buffer grows while reading
        // the body. Scope is the current HTTPS exchange on the configured host.
        [[nodiscard]] auto cookie(this Response& self, char const* base, std::string_view line) -> bool {
            auto value = take(line, ';');
            auto const pair = value.contains('=');
            auto const key = take(value, '=');
            if (key != "webvpn" && key != "webvpncontext") return true;
            auto& field = key == "webvpn" ? self.session_ : self.context_;
            if (!pair || field.offset || !cookie_value(value)) return false;
            bool secure = false;
            while (!line.empty()) {
                auto attribute = trim(take(line, ';'));
                if (equals(attribute, "secure")) secure = true;
                auto const name = trim(take(attribute, '='));
                if (equals(name, "domain") || (equals(name, "path") && attribute != "/")) return false;
                if (equals(name, "max-age") && !value.empty() && !number<std::uint64_t>(attribute).value_or(0))
                    return false;
            }
            if (!secure) return false;
            field = {static_cast<std::size_t>(value.data() - base), value.size()};
            return true;
        }

        [[nodiscard]] auto headers(this Response& self, std::string_view data) -> Result<void> {
            auto const* base = data.data();
            if (!ok_status(take(data, '\n'))) return std::unexpected(Error::rejected);
            bool length = false, chunked = false;
            while (!data.empty()) {
                auto value = take(data, '\n');
                if (value.ends_with('\r')) value.remove_suffix(1);
                if (!value.contains(':') || !safe_text(value, true)) return std::unexpected(Error::malformed);
                auto const name = take(value, ':');
                if (name.empty() || trim(name) != name) return std::unexpected(Error::malformed);
                value = trim(value);
                if (equals(name, "content-length")) {
                    auto const n = number<std::size_t>(value);
                    if (!n || (length && *n != self.remaining_)) return std::unexpected(Error::malformed);
                    self.remaining_ = *n;
                    length = true;
                } else if (equals(name, "transfer-encoding")) {
                    if (chunked || !equals(value, "chunked")) return std::unexpected(Error::malformed);
                    chunked = true;
                } else if (equals(name, "set-cookie") && !self.cookie(base, value))
                    return std::unexpected(Error::malformed);
            }
            if (length && chunked) return std::unexpected(Error::malformed);
            self.phase_ = chunked ? Phase::chunk_size : length ? Phase::fixed : Phase::until_eof;
            return {};
        }

        [[nodiscard]] static auto chunk_size(std::string_view line) -> Result<std::size_t> {
            auto text = take(line, ';');
            while (text.ends_with(' ') || text.ends_with('\t')) text.remove_suffix(1);
            if (text.size() > 16 || line.contains('\0')) return std::unexpected(Error::malformed);
            auto const n = number<std::size_t>(text, 16);
            if (!n) return std::unexpected(Error::malformed);
            return *n;
        }

    public:
        static constexpr std::size_t limit = 131072;

        [[nodiscard]] auto cookies(this Response const& self, std::string_view buffer) -> AuthCookies {
            return {buffer.substr(self.context_.offset, self.context_.length),
                    buffer.substr(self.session_.offset, self.session_.length)};
        }

        [[nodiscard]] auto read(this Response& self, std::string& buffer, bool eof)
            -> Result<std::optional<std::string_view>> {
            std::string_view data(buffer);
            auto const n = data.size();
            if (n > limit) return std::unexpected(Error::oversized);
            auto pending = [eof, n]() -> Result<std::optional<std::string_view>> {
                if (eof || n == limit) return std::unexpected(Error::incomplete);
                return std::nullopt;
            };
            if (self.phase_ == Phase::headers) {
                auto const pos = data.find("\r\n\r\n", self.scan_);
                if (pos == data.npos) {
                    self.scan_ = n > 3 ? n - 3 : 0;
                    return pending();
                }
                if (auto r = self.headers(data.substr(0, pos)); !r) return std::unexpected(r.error());
                self.scan_ = self.cursor_ = self.body_ = pos + 4;
            }
            if (self.phase_ == Phase::until_eof) {
                if (!eof) return pending();
                return data.substr(self.body_);
            }
            if (self.phase_ == Phase::fixed) {
                if (self.remaining_ > limit - self.body_) return std::unexpected(Error::oversized);
                if (n - self.body_ < self.remaining_) return pending();
                return data.substr(self.body_, self.remaining_);
            }
            for (;;) {
                if (self.phase_ == Phase::chunk_body) {
                    if (self.remaining_ > limit - self.cursor_) return std::unexpected(Error::oversized);
                    if (n - self.cursor_ < self.remaining_ + 2) return pending();
                    if (data.substr(self.cursor_ + self.remaining_, 2) != "\r\n")
                        return std::unexpected(Error::malformed);
                    std::memmove(buffer.data() + self.body_ + self.size_, data.data() + self.cursor_, self.remaining_);
                    self.size_ += self.remaining_;
                    self.cursor_ += self.remaining_ + 2;
                    self.scan_ = self.cursor_;
                    self.phase_ = Phase::chunk_size;
                }
                auto const pos = data.find("\r\n", self.scan_);
                self.scan_ = pos == data.npos ? std::max(n - 1, self.cursor_) : pos;
                if (self.scan_ - self.cursor_ > (self.phase_ == Phase::chunk_size ? 1024u : 4096u))
                    return std::unexpected(Error::oversized);
                if (pos == data.npos) return pending();
                auto const line = data.substr(self.cursor_, pos - self.cursor_);
                self.scan_ = self.cursor_ = pos + 2;
                if (self.phase_ == Phase::trailer) {
                    if (line.empty()) return data.substr(self.body_, self.size_);
                    if (line.contains('\0')) return std::unexpected(Error::malformed);
                } else {
                    auto const count = chunk_size(line);
                    if (!count) return std::unexpected(count.error());
                    self.remaining_ = *count;
                    self.phase_ = self.remaining_ ? Phase::chunk_body : Phase::trailer;
                }
            }
        }
    };

    struct AuthRequest {
        std::string_view host, agent, username, password, group, fingerprint, opaque, otp;
        AuthStep step;
        Hints hints;
        std::string_view context;
    };
}

namespace openconnect {
    // Count the XML once, reserve the final wire request, then write into it.
    // Opaque was validated while parsing the preceding server challenge.
    auto auth_body(AuthRequest const& req, auto&& append) -> void {
        auto xml = [&](std::string_view value) {
            while (!value.empty()) {
                auto const pos = value.find_first_of("&<>\"'");
                append(value.substr(0, pos));
                if (pos == value.npos) break;
                switch (value[pos]) {
                case '&': append("&amp;"); break;
                case '<': append("&lt;"); break;
                case '>': append("&gt;"); break;
                case '"': append("&quot;"); break;
                case '\'': append("&apos;"); break;
                }
                value.remove_prefix(pos + 1);
            }
        };
        auto const init = req.step == AuthStep::init;
        append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<config-auth client=\"vpn\" type=\"");
        append(init ? "init" : "auth-reply");
        append("\">\n  <version who=\"vpn\">");
        xml(req.agent);
        append("</version>\n");
        if (init) append("  <device-id>linux-64</device-id>\n");
        if (!init || !req.group.empty()) {
            append("  <group-access>");
            xml(req.group);
            append("</group-access>\n");
        }
        if (!init) {
            if (!req.opaque.empty()) {
                append("  <opaque>");
                append(req.opaque);
                append("</opaque>\n");
            }
            auto const challenge = req.step == AuthStep::challenge;
            if (!challenge && !req.fingerprint.empty() && req.username.empty() && req.password.empty() && req.otp.empty()) {
                append("  <auth/>\n");
            } else {
                append("  <auth>\n");
                if (!challenge || !req.username.empty()) {
                    append("    <username>");
                    xml(req.username);
                    append("</username>\n");
                }
                if (req.step != AuthStep::username &&
                    (!challenge || ((req.hints.password || req.hints.secondary) && !req.password.empty()))) {
                    append("    <password>");
                    xml(req.step == AuthStep::otp ? req.otp : req.password);
                    append("</password>\n");
                }
                if (challenge && req.hints.secondary) {
                    append("    <secondary_password>");
                    xml(req.otp);
                    append("</secondary_password>\n");
                }
                if (challenge && req.hints.answer) {
                    append("    <answer>");
                    xml(req.otp);
                    append("</answer>\n");
                }
                append("  </auth>\n");
            }
        }
        append("</config-auth>\n");
    }
}

export namespace openconnect {
    auto write_auth_request(std::string& out, AuthRequest const& req) -> void {
        std::size_t length = 0;
        auth_body(req, [&](std::string_view slice) { length += slice.size(); });
        out.reserve(length + req.host.size() + req.agent.size() + req.fingerprint.size() + req.context.size() + 352);
        out.append("POST / HTTP/1.1\r\nHost: ").append(req.host);
        out.append("\r\nUser-Agent: ").append(req.agent);
        out.append("\r\nX-Aggregate-Auth: 1\r\nX-Transcend-Version: 1\r\n");
        if (!req.context.empty()) out.append("Cookie: webvpncontext=").append(req.context).append("\r\n");
        if (!req.fingerprint.empty()) {
            out.append("X-Support-HTTP-Auth: true\r\nX-Client-Cert-SHA256: ");
            out.append(req.fingerprint).append("\r\n");
        }
        out.append("Content-Type: application/xml; charset=utf-8\r\nContent-Length: ");
        out.append(std::to_string(length)).append("\r\nConnection: close\r\n\r\n");
        auth_body(req, [&](std::string_view slice) { out.append(slice); });
    }

    auto write_connect_request(std::string& out, std::string_view host, std::string_view agent,
                               std::string_view cookie, std::uint16_t mtu, View secret) -> void {
        auto const size = std::to_string(mtu);
        out.reserve(host.size() + agent.size() + cookie.size() + 512);
        out.append("CONNECT /CSCOSSLC/tunnel HTTP/1.1\r\nHost: ").append(host);
        out.append("\r\nUser-Agent: ").append(agent).append("\r\nCookie: webvpn=").append(cookie);
        out.append("\r\nX-CSTP-Version: 1\r\nX-CSTP-MTU: ").append(size).append("\r\nX-CSTP-Base-MTU: ").append(size);
        out.append("\r\nX-CSTP-Accept-Encoding: identity\r\nX-DTLS-Accept-Encoding: identity\r\nX-DTLS-Master-Secret: ");
        if (secret.empty()) out.append("supported");
        else append_hex(out, secret);
        out.append("\r\nX-DTLS12-CipherSuite: ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:"
                   "ECDHE-RSA-AES128-GCM-SHA256\r\n\r\n");
    }
}
