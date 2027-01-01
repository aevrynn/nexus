export module plugin.openconnect.xml;
import std;
import plugin.openconnect.types;

namespace openconnect {
    constexpr auto word(char c) noexcept -> bool {
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
               (c >= '0' && c <= '9') || c == '-' || c == '_';
    }

    auto otp_hint(std::string_view text) noexcept -> bool {
        while (!text.empty()) {
            if (!word(text.front())) {
                text.remove_prefix(1);
                continue;
            }
            auto end = std::ranges::find_if_not(text, word);
            auto token = text.substr(0, static_cast<std::size_t>(end - text.begin()));
            text.remove_prefix(token.size());
            if (equals(token, "otp") || equals(token, "totp") || equals(token, "hotp") ||
                equals(token, "token") || equals(token, "passcode")) return true;
            if (equals(token, "verification") && equals(text.substr(0, 5), " code") &&
                (text.size() == 5 || !word(text[5]))) return true;
        }
        return false;
    }

    auto decode_xml(std::string& out, std::string_view text) -> void {
        constexpr std::string_view escapes[]{"&amp;", "&lt;", "&gt;", "&quot;", "&apos;"};
        constexpr std::string_view decoded = "&<>\"'";
        while (!text.empty()) {
            auto const amp = text.find('&');
            out.append(text.substr(0, amp));
            if (amp == text.npos) return;
            text.remove_prefix(amp);
            auto it = std::ranges::find_if(escapes, [&](auto s) { return text.starts_with(s); });
            if (it == std::end(escapes)) {
                out.push_back('&');
                text.remove_prefix(1);
            } else {
                out.push_back(decoded[static_cast<std::size_t>(it - escapes)]);
                text.remove_prefix(it->size());
            }
        }
    }

    // This reader accepts only the bounded XML subset used by config-auth.
    // Opaque is echoed byte-for-byte. Token and session ID are decoded separately.
    struct Reader {
        Authentication& auth;
        std::string_view input;
        std::array<std::string_view, 32> stack{};
        std::size_t depth{}, form_depth{}, form_scope{};
        bool excluded{}, active{}, auth_otp{}, root_otp{};
        bool request{}, complete{}, success{}, failed{}, main{}, closed{}, opaque_seen{}, token_seen{};
        char const* opaque{};
        std::string token, session_id;

        Reader(Authentication& result, std::string_view source) : auth(result), input(source) {}
        ~Reader() {
            cleanse(auth.keys, token);
            cleanse(auth.keys, session_id);
        }

        auto match(this Reader& self, std::string_view value) noexcept -> bool {
            if (!self.input.starts_with(value)) return false;
            self.input.remove_prefix(value.size());
            return true;
        }

        auto until(this Reader& self, std::string_view delimiter) noexcept -> std::optional<std::string_view> {
            auto const pos = self.input.find(delimiter);
            if (pos == self.input.npos) return {};
            auto value = self.input.substr(0, pos);
            self.input.remove_prefix(pos + delimiter.size());
            return value;
        }

        auto skip_space(this Reader& self) noexcept -> void {
            while (!self.input.empty() && space(self.input.front())) self.input.remove_prefix(1);
        }

        auto name(this Reader& self) noexcept -> std::string_view {
            auto const end = std::ranges::find_if_not(self.input, [](char c) { return word(c) || c == ':' || c == '.'; });
            auto const value = self.input.substr(0, static_cast<std::size_t>(end - self.input.begin()));
            self.input.remove_prefix(value.size());
            return value;
        }

        auto text(this Reader& self, std::string_view data, bool cdata) -> void {
            if (self.depth < 2) return;
            auto tag = self.stack[self.depth - 1];
            if ((equals(tag, "prompt") || equals(tag, "message")) && otp_hint(data)) {
                if (self.form_depth && self.depth == self.form_depth + 1) self.auth.hints.otp = true;
                else if (self.depth == 2) self.root_otp = true;
                else if (self.depth == 3 && equals(self.stack[1], "auth") && !self.excluded) {
                    self.auth_otp = true;
                    if (self.active) self.auth.hints.otp = true;
                }
            }
            auto append = [&](std::string& out) {
                if (cdata) out.append(data);
                else decode_xml(out, data);
            };
            if (self.depth == 2 && tag == "session-token") {
                self.token_seen = true;
                append(self.token);
            } else if (self.depth == 2 && tag == "session-id") append(self.session_id);
            else if ((self.depth == 2 || (self.depth == 3 && self.stack[1] == "auth")) && tag == "banner")
                append(self.auth.banner);
        }

        [[nodiscard]] auto attributes(this Reader& self, std::string_view tag) -> Result<bool> {
            bool const input = self.form_depth && self.depth == self.form_depth && equals(tag, "input");
            for (unsigned count = 0; ; ++count) {
                self.skip_space();
                if (self.match(">")) return false;
                if (self.match("/>")) return true;
                if (count >= 32) return std::unexpected(Error::oversized);
                auto const key = self.name();
                self.skip_space();
                if (key.empty() || !self.match("=")) return std::unexpected(Error::malformed);
                self.skip_space();
                if (self.input.empty() || (self.input.front() != '"' && self.input.front() != '\''))
                    return std::unexpected(Error::malformed);
                auto const quote = self.input.substr(0, 1);
                self.input.remove_prefix(1);
                auto const raw = self.until(quote);
                if (!raw) return std::unexpected(Error::malformed);
                auto const value = trim(*raw);
                if (!self.depth && key == "type") {
                    if (self.request || self.complete) return std::unexpected(Error::malformed);
                    self.request = value == "auth-request";
                    self.complete = value == "complete";
                }
                if (self.depth == 1 && equals(tag, "auth") && equals(key, "id")) {
                    if (tag == "auth" && key == "id" && value == "main") self.main = true;
                    if (tag == "auth" && key == "id" && value == "success") self.success = true;
                    if (equals(value, "error") || equals(value, "fail") || equals(value, "failure"))
                        self.failed = self.excluded = true;
                    if (equals(value, "success")) self.excluded = true;
                }
                if (input && equals(key, "name")) {
                    if (equals(value, "username")) self.auth.hints.username = true;
                    if (equals(value, "password")) self.auth.hints.password = true;
                    if (equals(value, "secondary_password")) self.auth.hints.secondary = true;
                    if (equals(value, "answer")) self.auth.hints.answer = true;
                } else if (input && (equals(key, "label") || equals(key, "placeholder")) && otp_hint(value))
                    self.auth.hints.otp = true;
            }
        }

        [[nodiscard]] auto open(this Reader& self, std::string_view tag) -> Result<void> {
            if (self.closed || (!self.depth && tag != "config-auth")) return std::unexpected(Error::malformed);
            if (self.depth == self.stack.size()) return std::unexpected(Error::oversized);
            if (self.depth == 1 && equals(tag, "auth")) self.active = self.auth_otp = self.excluded = false;
            auto const empty = self.attributes(tag);
            if (!empty) return std::unexpected(empty.error());
            if ((self.depth == 1 || (self.depth == 2 && self.stack[1] == "auth")) && tag == "client-cert-fail")
                self.failed = true;
            if (self.form_depth && self.depth == self.form_depth && equals(tag, "secondary_password"))
                self.auth.hints.secondary = true;
            if (*empty) {
                if (!self.depth) self.closed = true;
                return {};
            }
            if (self.depth == 1 && tag == "opaque" && !self.opaque_seen) self.opaque = self.input.data();
            if (!self.form_scope && equals(tag, "form") &&
                (self.depth == 1 || (self.depth == 2 && equals(self.stack[1], "auth") && !self.excluded))) {
                self.form_depth = self.depth + 1;
                self.form_scope = self.depth;
                if (self.depth == 2) {
                    self.active = true;
                    self.auth.hints.otp = self.auth_otp;
                }
            }
            self.stack[self.depth++] = tag;
            return {};
        }

        [[nodiscard]] auto close(this Reader& self, std::string_view tag, char const* start) -> Result<void> {
            self.skip_space();
            if (!self.match(">") || !self.depth || self.stack[self.depth - 1] != tag)
                return std::unexpected(Error::malformed);
            if (self.depth == 2 && tag == "opaque" && self.opaque) {
                auto const content = trim(std::string_view(self.opaque, start));
                if (content.contains('\0')) return std::unexpected(Error::malformed);
                self.auth.opaque.assign(content);
                self.opaque_seen = true;
                self.opaque = nullptr;
            }
            if (self.depth == self.form_depth) self.form_depth = 0;
            if (self.depth == 2 && equals(tag, "auth")) self.active = self.auth_otp = self.excluded = false;
            if (!--self.depth) self.closed = true;
            return {};
        }

        [[nodiscard]] auto parse(this Reader& self, AuthCookies cookies) -> Result<void> {
            auto& auth = self.auth;
            auth.hints = {};
            auth.certificate_accepted = false;
            cleanse(auth.keys, auth.cookie);
            auth.cookie.clear();
            cleanse(auth.keys, auth.context);
            auth.context.clear();
            cleanse(auth.keys, auth.opaque);
            auth.opaque.clear();
            auth.banner.clear();
            if (self.input.size() > 262144) return std::unexpected(Error::oversized);
            while (!self.input.empty()) {
                auto const* start = self.input.data();
                if (!self.match("<")) {
                    auto const raw = self.input.substr(0, self.input.find('<'));
                    if (!self.depth && !trim(raw).empty()) return std::unexpected(Error::malformed);
                    self.text(raw, false);
                    self.input.remove_prefix(raw.size());
                } else if (self.match("!--")) {
                    if (!self.until("-->")) return std::unexpected(Error::malformed);
                } else if (self.match("![CDATA[")) {
                    auto const chunk = self.until("]]>");
                    if (!chunk) return std::unexpected(Error::malformed);
                    self.text(*chunk, true);
                } else if (self.match("?")) {
                    if (!self.until("?>")) return std::unexpected(Error::malformed);
                } else if (self.match("!")) {
                    if (!self.until(">")) return std::unexpected(Error::malformed);
                } else {
                    bool const closing = self.match("/");
                    auto const tag = self.name();
                    if (tag.empty()) return std::unexpected(Error::malformed);
                    auto result = closing ? self.close(tag, start) : self.open(tag);
                    if (!result) return result;
                }
            }
            if (!self.closed || self.depth) return std::unexpected(Error::incomplete);
            auth.hints.otp |= auth.hints.secondary || auth.hints.answer || (self.form_scope == 1 && self.root_otp);
            auto cookie = trim(self.token_seen ? self.token : self.session_id);
            if (!cookies.session.empty()) {
                if (!self.complete || !self.success || self.main || self.form_scope ||
                    (!cookie.empty() && cookie != cookies.session)) return std::unexpected(Error::rejected);
                cookie = cookies.session;
            }
            if (!cookie_value(cookie)) return std::unexpected(Error::malformed);
            if (!cookie.empty()) {
                if (self.failed) return std::unexpected(Error::rejected);
                auth.cookie.assign(cookie);
            } else {
                if (self.complete || (!self.main && auth.opaque.empty())) return std::unexpected(Error::rejected);
                if (!cookies.context.empty()) {
                    if (!self.request || !self.main || !self.form_scope || self.failed || self.success)
                        return std::unexpected(Error::rejected);
                    auth.context.assign(cookies.context);
                }
            }
            auth.certificate_accepted = self.complete && !self.failed;
            auth.banner.assign(trim(auth.banner));
            return {};
        }
    };
}

export namespace openconnect {
    [[nodiscard]] auto parse_auth(Authentication& state, std::string_view xml, AuthCookies cookies = {}) -> Result<void> {
        Reader reader(state, xml);
        return reader.parse(cookies);
    }
}
