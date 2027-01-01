#pragma once
#include "openconnect_test_io.hpp"

namespace oc_test {
    inline auto options(std::string_view fields, std::string_view error = {}, std::uint32_t flags = NX_IP_HAS_TLS)
        -> std::unique_ptr<Profile> {
        auto block = config::PluginSpec::parse_options(
            std::string("server host=\"gw.example\" port=443\n").append(fields).append("\n"));
        expect(block.has_value(), "parse OpenConnect option block");
        config::PluginSpec spec{.structured_options = std::move(*block)};
        relay::plugin::Options tree;
        expect(tree.assign(spec).has_value(), "parse structured options");
        auto view = *tree.get();
        view.read_file = [](void*, std::size_t index, nx_option_text* out) -> int {
            constexpr std::string_view files[]{"correct-password\n", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"};
            if (index >= std::size(files)) return -1;
            *out = {files[index].data(), files[index].size()};
            return 0;
        };
        auto* raw = prepare(relay::plugin::key_services(), &view, flags);
        expect(tree.error() == error && bool(raw) == error.empty(), "setup reports only the expected field");
        return std::unique_ptr<Profile>(static_cast<Profile*>(raw));
    }

    inline auto configuration() -> void {
        auto profile = options(R"kdl(authentication {
    username "alice"
    group "engineering"
    password-file "/unit/password"
    token-mode "totp"
    token-secret-file "/unit/secret"
}
user-agent "AnyConnect Test 1.0"
local-address "fd00::1/64"
dpd 0
keepalive 3600
)kdl");
        expect(profile && profile->token.active() && profile->username == "alice" && profile->group == "engineering" &&
               profile->password == "correct-password" && profile->agent == "AnyConnect Test 1.0" &&
               !profile->ipv4.address.family && profile->ipv6.prefix == 64 && profile->dpd == 0 && profile->keepalive == 3600,
               "nested credentials, token mode, timers and IPv6-only local address");
        expect(!options("authentication username=\"alice\"", "authentication"), "missing password");
        expect(!options("authentication cookie-file=\"/unit/cookie\" token-mode=\"hotp\"", "token-secret-file"),
               "token mode needs a file");
        expect(!options("authentication cookie-file=\"/unit/cookie\" token-secret-file=\"/unit/token\"", "token-mode"),
               "token file needs a mode");
        expect(!options("authentication cookie-file=\"/unit/cookie\" token-mode=\"invalid\"", "token-mode"),
               "unknown token mode");
        expect(!options("authentication token=\"never-log-this\"", "token"), "unknown authentication field");
        expect(!options("user-agent \"a\\r\\nb\"", "user-agent"), "reject control characters in HTTP headers");
        expect(!options("local-address \"10.0.0.1/0\"", "local-address"), "local zero prefix");
        expect(!options("local-address \"10.0.0.1/24\" \"10.0.0.2/24\"", "local-address"), "duplicate address family");
        expect(!options("dpd 1\ndpd 2", "dpd"), "duplicate timer");
        expect(!options("keepalive 3601", "keepalive"), "timer upper bound");
        expect(!options("authentication cookie-file=\"/unit/cookie\"", "host-tls", 0), "authenticated TLS required");
    }

    inline auto form(std::string_view xml) -> Hints {
        Authentication auth(*relay::plugin::key_services());
        expect(parse_auth(auth, xml).has_value(), "valid form");
        return auth.hints;
    }

    inline auto challenge(Hints hints, std::string_view code) -> std::string {
        std::string wire, fingerprint(64, 'a');
        write_auth_request(wire, {.host = "gw.example", .agent = "AnyConnect", .username = "alice",
                                  .password = "p&w", .group = "eng", .fingerprint = fingerprint, .opaque = "op1",
                                  .otp = code, .step = AuthStep::challenge, .hints = hints});
        return wire;
    }

    inline auto xml_forms() -> void {
        auto const& keys = *relay::plugin::key_services();
        Authentication auth(keys);
        expect(parse_auth(auth,
            "<?xml version='1.0'?>"
            "<!-- <config-auth type='complete'><session-token>evil</session-token></config-auth> -->"
            "<config-auth type='auth-request' client='vpn'>"
            "<!-- <session-token>comment-tok</session-token> <client-cert-fail/> -->"
            "<other><session-token>nested-evil</session-token></other>"
            "<auth type='auth-request' id = 'main'><banner>Hello &amp; Welcome</banner></auth>"
            "<opaque><tunnel-group>corp</tunnel-group></opaque></config-auth>") &&
            !auth.certificate_accepted && auth.cookie.empty() && auth.banner == "Hello & Welcome" &&
            auth.opaque == "<tunnel-group>corp</tunnel-group>", "ignore comments and nested token decoys");
        expect(parse_auth(auth, "<config-auth type='complete'><!-- <client-cert-fail/> -->"
                               "<session-token>real-<![CDATA[tok]]>-9</session-token></config-auth>") &&
               auth.certificate_accepted && auth.cookie == "real-tok-9", "session token assembled from CDATA");
        for (auto bad : {"<config-auth><session-token>unclosed",
                         "<!-- <config-auth/> --><not-config-auth><session-token>x</session-token></not-config-auth>",
                         "<config-auth><form><input name='answer'/></config-auth>",
                         "<config-auth><session-token>abc\r\nxyz</session-token></config-auth>"})
            expect(!parse_auth(auth, bad), "malformed or unsafe authentication response");

        auto password = form("<config-auth><!-- <input name='secondary_password'/> Enter OTP token -->"
                             "<banner>Hardware token supported</banner><session-token>ignored</session-token>"
                             "<form><INPUT myname='secondary_password' type = 'password' name = 'password' /></form>"
                             "</config-auth>");
        expect(password.password && !password.secondary && !password.answer && !password.otp,
               "ignore comments, banner and unrelated attributes");
        auto secondary = form("<config-auth><auth id='main'><form><input name='password'/>"
                              "<input type = 'password' name = 'secondary_password' /></form></auth></config-auth>");
        expect(secondary.password && secondary.secondary && secondary.otp, "secondary-password prompt");
        auto wire = challenge(secondary, "755224");
        expect(wire.contains("<password>p&amp;w</password>") &&
               wire.contains("<secondary_password>755224</secondary_password>") && wire.contains("X-Client-Cert-SHA256: "),
               "escaped password and secondary code");
        auto answer = form("<config-auth><auth id='main'><form><input name='answer'/></form></auth></config-auth>");
        wire = challenge(answer, "287082");
        expect(answer.otp && answer.answer && wire.contains("<answer>287082</answer>") &&
               !wire.contains("<secondary_password>") && !wire.contains("<password>"), "answer only");
        auto dual = form("<config-auth><auth id='main'><form><input name='password'/><input name='answer'/>"
                         "</form></auth></config-auth>");
        wire = challenge(dual, "123456");
        expect(dual.password && dual.answer && !dual.secondary && wire.contains("<password>p&amp;w</password>") &&
               wire.contains("<answer>123456</answer>"), "password and answer form emits both");
        auto label = form("<config-auth><auth id='main'><form><input type='text' name='password' "
                          "label='Enter Passcode'/></form></auth></config-auth>");
        expect(label.password && !label.secondary && label.otp, "passcode hint in input label");
        auto cdata = form("<config-auth><message><![CDATA[Enter your TOTP code]]></message>"
                          "<form><input name='password'/></form><opaque>carry</opaque></config-auth>");
        expect(cdata.password && cdata.otp, "prompt CDATA");
        auto decoy = form("<config-auth type='auth-request'>"
                          "<opaque><input name='secondary_password'/><input name='answer'/><message>Enter OTP token</message>"
                          "<form><input name='answer'/></form></opaque>"
                          "<input name='secondary_password'/><secondary_password/>"
                          "<other><message>Enter passcode</message><form><input name='answer'/></form></other>"
                          "<auth id='error'><message>Invalid OTP token</message></auth>"
                          "<auth id='main'><form><input type='password' name='password'/></form></auth></config-auth>");
        expect(decoy.password && !decoy.secondary && !decoy.answer && !decoy.otp, "scope hints to active form");
        auto scoped = form("<config-auth><opaque><input name='answer'/></opaque>"
                           "<auth id='main'><message>Enter your passcode</message>"
                           "<form><input type='password' name='password'/></form></auth></config-auth>");
        expect(scoped.password && !scoped.answer && scoped.otp, "message preceding active form");
        auto root = form("<config-auth><message>Hardware token supported</message>"
                         "<auth id='main'><form><input name='password'/></form></auth></config-auth>");
        expect(root.password && !root.otp, "ignore root prompt outside child auth form");
        auto none = form("<config-auth><auth id='main'><message>Enter OTP token</message></auth></config-auth>");
        expect(!none.password && !none.secondary && !none.answer && !none.otp, "no form, no hint");
        Authentication rounds(keys);
        expect(rounds.next(true, true) == AuthStep::init && rounds.next(true, true) == AuthStep::primary,
               "begin with init then primary");
        rounds.hints = secondary;
        expect(rounds.next(true, true) == AuthStep::challenge, "secondary OTP challenge");
        rounds.hints = {};
        expect(rounds.next(true, true) == AuthStep::otp && !rounds.next(true, true), "bounded authentication rounds");
    }

    inline auto staged_login() -> void {
        constexpr std::string_view user = "<config-auth type='auth-request'><auth id='main'><form>"
                                          "<input name='username'/></form></auth></config-auth>";
        constexpr std::string_view password = "<config-auth type='auth-request'><auth id='main'><form>"
                                              "<input name='password'/></form></auth></config-auth>";
        constexpr std::string_view success = "<config-auth type='complete'><auth id='success'/></config-auth>";
        for (bool cancel : {true, false}) {
            Fixture f;
            f.profile.cookie.clear();
            f.profile.username = "alice";
            f.profile.password = "test-secret";
            f.profile.dtls = false;
            Worker worker(f.profile, f.host, 1);
            std::uint64_t next{};
            expect(worker.poll(1000, next) == 0 && f.dial.done, "begin staged authentication");
            auto request = [&] {
                f.connected();
                return std::string_view(reinterpret_cast<char const*>(f.write_tls.output.data()), f.write_tls.output.size());
            };
            auto respond = [&](std::string_view headers, std::string_view xml) {
                f.write_tls.written();
                auto header = std::format("HTTP/1.1 200 OK\r\n{}Content-Length: {}\r\n\r\n", headers, xml.size());
                f.read_tls.deliver(bytes(header));
                f.read_tls.deliver(bytes(xml));
            };
            expect(!request().contains("Cookie:"), "new worker starts without authentication state");
            respond("Set-Cookie: webvpncontext=; Path=/; Secure; HttpOnly\r\n", user);
            auto wire = request();
            expect(wire.contains("<username>alice</username>") && !wire.contains("<password>") &&
                   !wire.contains("Cookie:"), "only supply a username for the first form");
            respond("Set-Cookie: webvpncontext=part+/1==; Max-Age=300; Secure; HttpOnly\r\n", password);
            wire = request();
            expect(wire.contains("Cookie: webvpncontext=part+/1==\r\n") &&
                   wire.contains("<password>test-secret</password>") && !wire.contains("Max-Age"),
                   "submit the requested password on the same gateway");
            if (cancel) {
                auto const id = f.write_tls.id;
                worker.stop();
                expect(f.cancelled == id && f.closed_tls && !f.revision, "cancel the pending login write");
                f.drain();
                expect(!f.dial.done && !f.read_tls.done && !f.failed, "cancelled login cannot continue");
                continue;
            }
            respond("Set-Cookie: webvpncontext=part2; Secure\r\nSet-Cookie: webvpn=final==; Secure; HttpOnly\r\n"
                    "Set-Cookie: webvpnc=profile; Secure\r\n", success);
            wire = request();
            expect(wire.starts_with("CONNECT ") && wire.contains("Cookie: webvpn=final==\r\n") &&
                   !wire.contains("webvpncontext") && !wire.contains("test-secret") && !wire.contains("profile"),
                   "only the authenticated session reaches CONNECT");
            f.write_tls.written();
            f.read_tls.deliver(bytes("HTTP/1.1 200 OK\r\nX-CSTP-Address: 10.77.0.50\r\n\r\n"));
            expect(f.revision == 1 && f.address.address.bytes[3] == 50 && !f.failed, "publish the negotiated lease");
            worker.stop();
            f.drain();
        }
        Authentication auth(*relay::plugin::key_services());
        expect(parse_auth(auth, success, {.session = "test"}) && auth.cookie == "test",
               "certificate login can finish in one round");
        for (std::string_view xml : {"<config-auth type='complete'><auth id='error'/></config-auth>",
                                     "<config-auth type='complete'><auth id='success'/><client-cert-fail/></config-auth>",
                                     "<config-auth type='complete'><other><auth id='success'/></other></config-auth>",
                                     "<config-auth type='auth-request'><auth id='main'/></config-auth>",
                                     "<config-auth type='complete'><auth id='success'/><session-token>other</session-token>"
                                     "</config-auth>"})
            expect(!parse_auth(auth, xml, {.session = "test"}) && auth.cookie.empty() && auth.context.empty(),
                   "non-final, contradictory or failed authentication cannot publish a session");
    }

    inline auto http_fragments() -> void {
        staged_login();
        Response response;
        std::string buffer;
        constexpr std::string_view reply = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
            "3;ext=1\r\nabc\r\n2\r\nde\r\n0\r\nExample: value\r\n\r\n";
        for (auto ch : reply) {
            buffer.push_back(ch);
            auto body = response.read(buffer, false);
            expect(body && (buffer.size() < reply.size() ? !*body : *body == "abcde"), "fragmented chunk decoder");
        }
        for (std::string bad : {"HTTP/1.0 403 Forbidden\r\n\r\n",
                                "HTTP/1.1 302 Moved\r\nSet-Cookie: webvpn=abc; Secure\r\n\r\n",
                                "HTTP/1.1 200 OK\r\nSet-Cookie: webvpncontext=x; Domain=elsewhere; Secure\r\n\r\n",
                                "HTTP/1.1 200 OK\r\nSet-Cookie: webvpncontext=x; Max-Age=0; Secure\r\n\r\n",
                                "HTTP/1.1 200 OK\r\nSet-Cookie: webvpn=invalid value; Secure\r\n\r\n",
                                "HTTP/1.1 200 OK\r\nSet-Cookie: webvpn=one; Secure\r\nSet-Cookie: webvpn=two; Secure\r\n\r\n",
                                "HTTP/1.1 200 OK\r\nSet-Cookie: webvpncontext=x; HttpOnly\r\n\r\n",
                                "HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 2\r\n\r\n1234",
                                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
                                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nabc",
                                "HTTP/1.1 200 OK\r\nContent-Length: 160000\r\n\r\n"}) {
            Response invalid;
            expect(!invalid.read(bad, true), "reject ambiguous, truncated or oversized HTTP response");
        }
    }
}
