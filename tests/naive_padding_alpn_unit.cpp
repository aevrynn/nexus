#include "../include/nexus/protocol_http.h"
import std;
import config;
import crypto;
import encoding.base64;
import http.connect;
import relay;
import relay.module_loader;
import relay.plugin;
import rulefile;
import tls.profiles;
import tls.server_credential;
import tls.server_handshake_io;
#include "support/naive_http.hpp"

namespace {
    int failures = 0;

    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            ++failures;
        }
    }

    using namespace naive_test;

    auto test_naive_auth_and_headers() -> void {
        Credentials files;
        auto parsed = config::parse_kdl(R"(
            libraries { - "web" module="naive"; }
            inbounds { web "in" {
                listen host="127.0.0.1" port=8443
                http2 #true; http3 #true
                tls { certificate-file "/tmp/cert"; private-key-file "/tmp/key"; }
                authentication { user "alice-tag" username="alice" password-file="/tmp/a"
                                 user "bob-tag" username="bob" password-file="/tmp/b"; }
                options { padding #true; }
            }; }
            outbounds { direct; }
            routing { final "direct"; }
        )");
        if (!parsed || parsed->inbounds.size() != 1 || !parsed->inbounds.front().http ||
            parsed->inbounds.front().http->users.size() != 2)
            return expect(false, parsed ? "HTTP alias binding" : parsed.error());
        auto& in = *parsed->inbounds.front().http;
        in.users[0].password_file = files.write("alice", "s3cr3t");
        in.users[1].password_file = files.write("bob", "hunter2");
        auto header = basic("alice:s3cr3t");
        auto result = Probe::run(in, [&](Binding b) {
            expect(b.plan.h1_prefix_bytes == 4096 && b.plan.h3_datagrams, "Naive listener transport policy");
            expect(admitted(b, header, "alice-tag"), "Basic principal");
            expect(admitted(b, "basic " + header.substr(6), "alice-tag"), "case-insensitive Basic scheme");
            expect(admitted(b, basic("alice:wrong"), "") && admitted(b, "Bearer token", "") &&
                   admitted(b, "Basic !!!", ""), "bad password, scheme and base64 are refused");
            for (auto offer : {"1, 0", "0,1", "0"}) {
                std::array fields{nx_http_field{text("proxy-authorization"), text(header)},
                                  nx_http_field{text("padding-type-request"), text(offer)}};
                nx_http_message msg{.method = text("CONNECT"), .authority = text("[::1]:443"),
                                    .headers = fields.data(), .count = fields.size(), .version = 3, .secure = 1};
                for (bool ordered : {false, true}) {
                    Stream stream(b);
                    expect(stream.step(NX_HTTP_START, &msg) == NX_HTTP_ADMIT, "admission precedes dialing");
                    auto first = stream.step(NX_HTTP_ADMITTED, nullptr, ordered);
                    if (!ordered) {
                        expect(first == NX_HTTP_DIAL, "dial before reply");
                        first = stream.step(NX_HTTP_DIALED);
                    }
                    bool active = std::string_view(offer) != "0";
                    expect(first == NX_HTTP_REPLY && stream.out.message.status == 200 &&
                           stream.out.filter == active && (stream.field("padding-type-reply") == "1") == active,
                           "negotiated padding matches offered types");
                    auto next = stream.step(NX_HTTP_REPLIED);
                    if (ordered) {
                        expect(next == NX_HTTP_DIAL, "reply before ordered route");
                        next = stream.step(NX_HTTP_DIALED);
                    }
                    expect(next == NX_HTTP_RELAY, "relay only after both operations");
                }
                Stream refused(b);
                expect(refused.step(NX_HTTP_START, &msg) == NX_HTTP_ADMIT &&
                       refused.step(NX_HTTP_DENIED) == NX_HTTP_LOCAL && refused.out.message.status == 404 &&
                       view(refused.out.message.body).contains("404 Not Found"), "default local response on denied admission");
                fields[1] = fields[0];
                Stream duplicate(b);
                expect(duplicate.step(NX_HTTP_START, &msg) == NX_HTTP_LOCAL, "duplicate credentials rejected");
            }
        });
        expect(bool(result), result ? "" : result.error());
        for (auto [authority, kind, port] : {std::tuple{"example.com:8443", http::HostKind::domain, 8443},
                                             std::tuple{"127.0.0.1:443", http::HostKind::ipv4, 443},
                                             std::tuple{"[::1]:8443", http::HostKind::ipv6, 8443}}) {
            auto parsed = http::parse_destination_authority(authority);
            expect(parsed.status == http::ConnectStatus::accepted && parsed.kind == kind && parsed.port == port,
                   "CONNECT destination authority");
        }
        for (auto value : {"example.com", ":443", "example.com:0"}) {
            auto parsed = http::parse_destination_authority(value);
            expect(parsed.status != http::ConnectStatus::accepted || !parsed.port, "invalid CONNECT destination");
        }
    }

    auto test_naive_padding_framing(Binding b) -> void {
        expect(b.plan.stream_window == 131072 && b.plan.connection_window == 2097152,
               "Naive HTTP/3 receive windows reach the transport");
        nx_http_attempt attempt{.leases = 2, .reused = true, .usable = true, .open_timeout = true};
        expect(b.api.retry(b.instance, &attempt) == NX_HTTP_RETRY_SKIP, "keep an active shared connection");
        attempt.leases = 1;
        expect(b.api.retry(b.instance, &attempt) == NX_HTTP_RETRY_RETIRE, "retire a timed-out idle connection");
        attempt.retry = true;
        expect(b.api.retry(b.instance, &attempt) == NX_HTTP_RETRY_STOP, "do not repeat a failed retry");
        nx_http_message target{.authority = text("example.com:443"), .version = 3, .secure = 1};
        Stream stream(b);
        expect(stream.step(NX_HTTP_START, &target) == NX_HTTP_REQUEST &&
               stream.field("proxy-authorization") == basic("alice:s3cr3t") &&
               stream.field("padding-type-request") == "1, 0" && stream.field("x-probe") == "1",
               "client prepares authentication and ordered headers");
        auto padding = stream.field("padding");
        expect(padding.size() >= 16 && padding.size() <= 32 && !padding.contains('\r') && !padding.contains('\n'),
               "padding is single-line ASCII");
        nx_http_field selected{text("padding-type-reply"), text("1")};
        nx_http_message reply{.headers = &selected, .count = 1, .status = 200, .version = 3, .secure = 1};
        Stream plain(b);
        expect(plain.step(NX_HTTP_START, &target) == NX_HTTP_REQUEST && plain.field("padding") != padding,
               "independent header randomness");
        selected.value = text("0");
        expect(plain.step(NX_HTTP_RESPONSE, &reply) == NX_HTTP_RELAY && !plain.out.filter,
               "peer may decline padding");
        selected.value = text("1");
        expect(stream.step(NX_HTTP_RESPONSE, &reply) == NX_HTTP_RELAY && stream.out.filter,
               "peer may negotiate padding");

        std::vector<std::uint8_t> expected, wire, decoded;
        bool active = true;
        for (unsigned step = 0; step < 12; ++step) {
            std::vector<std::uint8_t> chunk(step == 2 ? 0 : step == 5 ? 70000 : 13 + step * 7);
            for (std::size_t i = 0; i < chunk.size(); ++i) chunk[i] = static_cast<std::uint8_t>((step + i * 31) & 255);
            expected.append_range(chunk);
            if (chunk.empty() || !active) { wire.append_range(chunk); continue; }
            auto pos = wire.size();
            wire.resize(pos + chunk.size() + b.plan.expansion);
            nx_io io{chunk.data(), chunk.size(), 0, wire.data() + pos, wire.size() - pos, 0};
            auto rc = b.api.encode(b.instance, &stream.state, &io);
            expect(io.consumed == chunk.size() && io.produced <= io.capacity &&
                   rc == (step == 7 ? NX_HTTP_PASSTHROUGH : NX_READY), "eighth frame ends write filtering");
            if (rc < 0 || io.produced > io.capacity) return;
            active = rc != NX_HTTP_PASSTHROUGH;
            wire.resize(pos + io.produced);
        }
        expect(!active, "large payload split into two frames");
        active = true;
        for (auto byte : wire) {
            if (!active) { decoded.push_back(byte); continue; }
            nx_io io{&byte, 1, 0, &byte, 1, 0};
            auto rc = b.api.decode(b.instance, &stream.state, &io, false);
            if (rc < 0 || io.consumed != 1 || io.produced > 1) { expect(false, "one-byte decode"); return; }
            if (io.produced) decoded.push_back(byte);
            active = rc != NX_HTTP_PASSTHROUGH;
        }
        expect(!active && decoded == expected, "fragmented roundtrip including raw suffix");
        for (std::size_t length : {1u, 2u, 4u, 24u, 25u}) {
            Stream manual(b);
            expect(manual.step(NX_HTTP_START, &target) == NX_HTTP_REQUEST &&
                   manual.step(NX_HTTP_RESPONSE, &reply) == NX_HTTP_RELAY, "manual framing handshake");
            std::array<std::uint8_t, 25> frame{0, 3, 19, 9, 8, 7};
            nx_io io{frame.data(), length, 0, frame.data(), length, 0}, eof{};
            expect(b.api.decode(b.instance, &manual.state, &io, false) == NX_READY && io.consumed == length,
                   "in-place decode with explicit padding length");
            expect((b.api.decode(b.instance, &manual.state, &eof, true) == NX_READY) == (length == frame.size()),
                   "reject truncated header, payload or padding at EOF");
            if (length == frame.size()) expect(io.produced == 3 && frame[0] == 9 && frame[1] == 8 && frame[2] == 7,
                                               "manual frame body");
        }
    }

    auto test_multi_alpn_server_handshake(TempCertDir const& tmp) -> void {
        auto cert = read_bytes(tmp.cert_file);
        auto key = read_bytes(tmp.key_file);
        auto cred = tls::ServerCredential::create_file_contents(cert, key);
        crypto::cleanse(key);
        expect(cred.has_value(), "151A: load test ServerCredential");
        if (!cred) return;

        auto c1 = cred->clone();
        expect(c1.has_value(), "151A: clone ServerCredential");
        if (c1) {
            std::array<std::string_view, 2> prefs{"h2", "http/1.1"};
            auto hs = tls::ServerHandshakeIo::create_alpn(std::move(*c1), 100, 10000, prefs, true);
            expect(hs.has_value(), "151A: ServerHandshakeIo::create_alpn accepts h2 + http/1.1");
        }
        auto c2 = cred->clone();
        if (c2) {
            std::array<std::string_view, 1> bad_prefs{""};
            auto hs_bad = tls::ServerHandshakeIo::create_alpn(std::move(*c2), 100, 10000, bad_prefs, true);
            expect(!hs_bad.has_value(), "151A: create_alpn rejects empty ALPN token");
        }
        auto mk = tls::make_server_handshake(*cred, 100, 10000, {}, std::array<std::string_view, 2>{"h2", "http/1.1"}, true);
        expect(mk.has_value(), "151A: tls::make_server_handshake multi-ALPN succeeds");
    }

    auto test_kdl_configs(std::string const& ca) -> void {
        constexpr std::string_view naive_kdl = R"(
            dns { servers { server "boot" type="udp" host="1.1.1.1" port=53; }; final "boot"; }
            inbounds {
                inbound "n-in" type="naive" {
                    listen host="127.0.0.1" port=8443
                    protocol "both"
                    tls { certificate-file "/etc/nexus/cert.pem"; private-key-file "/etc/nexus/key.pem"; }
                    authentication {
                        user "alice" username="alice" password-file="/tmp/pw"
                    }
                    padding #true
                    fallback-status 200
                    handshake-timeout-ms 5000
                    idle-timeout-ms 30000
                    native-bytes 4194304
                }
            }
            outbounds {
                outbound "n-out-h3" type="naive" {
                    protocol "h3"
                    server host="naive.example.com" port=443
                    authentication username="alice" password-file="/tmp/pw"
                    tls {
                        server-name "naive.example.com"
                        ca-file "/etc/nexus/ca.pem"
                        fingerprint "chrome"
                        verify #true
                    }
                    padding #true
                    extra-header "X-Probe" "1"
                    stream-receive-window 131072
                    connection-receive-window 2097152
                    max-sessions 4
                    domain-resolver "boot"
                }
                outbound "n-out-h2" type="naive" {
                    protocol "h2"
                    server host="127.0.0.1" port=8443
                    authentication username="alice" password-file="/tmp/pw"
                    tls {
                        server-name "localhost"
                        ca-file "/etc/nexus/ca.pem"
                        verify #true
                    }
                    tcp-fast-open #true
                }
                outbound "direct" type="direct"
                outbound "grp" type="selector" { member "n-out-h3"; member "n-out-h2"; selected "n-out-h3"; }
            }
            routing { final "grp"; }
        )";
        auto ok_naive = config::parse_kdl(naive_kdl);
        expect(ok_naive.has_value(), ok_naive ? "151B: naive KDL ok" : ("151B: naive KDL failed: " + ok_naive.error()));
        auto reject_alias = [](std::string_view doc, std::string_view canonical, std::string_view alias) {
            auto text = std::string(doc);
            text.replace(text.find(canonical), canonical.size(), alias);
            expect(!config::parse_kdl(text), "obsolete HTTP protocol alias");
        };
        reject_alias(naive_kdl, R"(protocol "both")", R"(protocol "quic")");
        reject_alias(naive_kdl, R"(protocol "h2")", R"(protocol "https")");
        reject_alias(naive_kdl, R"(protocol "h3")", R"(protocol "quic")");
        Credentials secrets;
        auto password = secrets.write("alice", "s3cr3t");
        if (ok_naive) {
            auto& inbound = ok_naive->inbounds.front();
            auto& out = ok_naive->tcp_proxy_outbounds;
            auto ok = inbound.type == config::Inbound::http && inbound.http &&
                inbound.http->http2 && inbound.http->http3 && inbound.http->users.size() == 1 &&
                inbound.http->handshake_timeout_ms == 5000 && inbound.http->idle_timeout_ms == 30000 &&
                inbound.http->native_bytes == 4194304 && out.size() == 2 &&
                out[0].config.tls && out[1].config.tls && out[0].config.plugin && out[1].config.plugin &&
                out[0].config.http_version == config::HttpProxyVersion::h3 && out[0].config.max_sessions == 4 &&
                out[1].config.http_version == config::HttpProxyVersion::h2 && out[1].config.tcp_options.tcp_fast_open == true;
            expect(ok, "Naive uses both HTTP transports and retains carrier settings");
            if (!ok) return;
            for (auto& entry : out) entry.config.tls->ca_file = ca;
            inbound.http->users.front().password_file = password;
            auto server = Probe::run(*inbound.http, [](Binding b) {
                for (auto method : {"GET", "HEAD"}) {
                    Stream stream(b);
                    nx_http_message msg{.method = text(method), .version = 1, .secure = 1};
                    expect(stream.step(NX_HTTP_START, &msg) == NX_HTTP_LOCAL && stream.out.message.status == 200 &&
                           stream.out.message.has_length && stream.out.message.length &&
                           (std::string_view(method) == "HEAD" ? !stream.out.message.body.size :
                               view(stream.out.message.body).contains("Welcome")), "configured H1 local reply");
                }
            });
            expect(bool(server), server ? "" : server.error());
            out[0].config.password_file = password;
            auto client = Probe::run(out[0].config, test_naive_padding_framing);
            expect(bool(client), client ? "" : client.error());
            auto invalid_windows = out[0].config;
            invalid_windows.native_bytes = 2097152;
            relay::plugin::ConfigurationBatch batch;
            auto check = relay::validate_tcp_proxy(invalid_windows, true, batch);
            expect(!check && check.error().contains("native-bytes"), "reject undersized HTTP/3 native memory");
            out[1].config.password_file = password;
            out[1].config.plugin->structured_options = config::PluginSpec::parse_options("padding #false\n").value();
            auto plain = Probe::run(out[1].config, [](Binding b) {
                Stream stream(b);
                nx_http_message msg{.authority = text("example.com:443"), .version = 2, .secure = 1};
                expect(stream.step(NX_HTTP_START, &msg) == NX_HTTP_REQUEST && stream.field("padding").empty() &&
                       stream.field("padding-type-request").empty(), "padding disabled omits negotiation");
                nx_http_field offer{text("padding-type-reply"), text("1")};
                nx_http_message reply{.headers = &offer, .count = 1, .status = 200};
                expect(stream.step(NX_HTTP_RESPONSE, &reply) == NX_HTTP_RELAY && !stream.out.filter,
                       "peer cannot enable disabled filter");
            });
            expect(bool(plain), plain ? "" : plain.error());
        }

        constexpr std::string_view http_kdl = R"(
            dns { servers { server "boot" type="udp" host="1.1.1.1" port=53; }; final "boot"; }
            inbounds {
                inbound "h-in" type="http" {
                    listen host="127.0.0.1" port=8444
                    authentication "password" username="u" password-file="/tmp/pw"
                    tls {
                        certificate-file "/etc/nexus/cert.pem"
                        private-key-file "/etc/nexus/key.pem"
                    }
                    http2 #true
                    http3 #true
                    datagram-library "module:masque"
                }
            }
            outbounds {
                outbound "hc-h3" type="http-connect" {
                    http-version "h3"
                    server host="proxy.example.com" port=443
                    authentication username="u" password-file="/tmp/pw"
                    datagram-library "module:masque"
                    tls {
                        server-name "proxy.example.com"
                        ca-file "/etc/nexus/ca.pem"
                        fingerprint "chrome"
                        verify #true
                    }
                    domain-resolver "boot"
                }
                outbound "hc-auto" type="http-connect" {
                    http-version "auto"
                    server host="127.0.0.1" port=8444
                    tls {
                        server-name "localhost"
                        ca-file "/etc/nexus/ca.pem"
                        fingerprint "firefox"
                        verify #true
                    }
                }
                outbound "direct" type="direct"
                outbound "pool" type="selector" { member "hc-h3"; member "hc-auto"; selected "hc-h3"; }
            }
            routing { final "pool"; }
        )";
        auto ok_http = config::parse_kdl(http_kdl);
        expect(ok_http.has_value(), ok_http ? "151A: modern HTTP KDL ok" : ("151A: modern HTTP KDL failed: " + ok_http.error()));
        for (auto alias : {"1.1", "http/1.1", "http/2", "http/3"})
            reject_alias(http_kdl, R"(http-version "auto")", std::format("http-version \"{}\"", alias));
        if (ok_http) {
            expect(!ok_http->inbounds.empty() && ok_http->inbounds[0].http &&
                   ok_http->inbounds[0].http->has_tls && ok_http->inbounds[0].http->http2 &&
                   ok_http->inbounds[0].http->http3 && ok_http->inbounds[0].http->datagram_library == "module:masque" &&
                   ok_http->tcp_proxy_outbounds.size() == 2 &&
                   ok_http->tcp_proxy_outbounds[0].config.http_version == config::HttpProxyVersion::h3 &&
                   ok_http->tcp_proxy_outbounds[0].config.udp &&
                   ok_http->tcp_proxy_outbounds[0].config.datagram_library == "module:masque" &&
                   ok_http->tcp_proxy_outbounds[1].config.http_version == config::HttpProxyVersion::auto_h2,
                "151A: parsed modern HTTP inbound/outbound fields");
        }

        // Validation negative tests
        expect(!config::parse_kdl(R"(
            inbounds { inbound "h" type="http" { listen host="127.0.0.1" port=8080; authentication "none"; http2 #true; }; }
            outbounds { outbound "d" type="direct"; }; routing { final "d"; }
        )").has_value(), "151A: reject http2 without tls on http inbound");

        expect(!config::parse_kdl(R"(
            inbounds {
                inbound "h" type="http" {
                    listen host="127.0.0.1" port=8443; authentication "none"
                    tls { certificate-file "/etc/c.pem"; private-key-file "/etc/k.pem"; }
                    http2 #true; datagram-library "module:masque"
                }
            }
            outbounds { outbound "d" type="direct"; }; routing { final "d"; }
        )").has_value(), "151A: reject inbound datagram-library without http3 #true");

        expect(!config::parse_kdl(R"(
            inbounds { inbound "s" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds {
                outbound "hc" type="http-connect" {
                    http-version "h2"; server host="127.0.0.1" port=8443; datagram-library "module:masque"
                    tls { server-name "localhost"; ca-file "/etc/ca.pem"; verify #true; }
                }
                outbound "direct" type="direct"
            }
            routing { final "hc"; }
        )").has_value(), "151A: reject outbound datagram-library without h3");

        auto invalid_status = config::parse_kdl(R"(
            inbounds {
                inbound "n" type="naive" {
                    listen host="127.0.0.1" port=8443
                    tls { certificate-file "/etc/c.pem"; private-key-file "/etc/k.pem"; }
                    authentication { user "u" username="u" password-file="/tmp/p"; }
                    fallback-status 407
                }
            }
            outbounds { outbound "d" type="direct"; }; routing { final "d"; }
        )");
        bool has_server = invalid_status && invalid_status->inbounds.size() == 1 && invalid_status->inbounds.front().http &&
                          invalid_status->inbounds.front().http->users.size() == 1;
        expect(has_server, "invalid status reaches the role factory");
        if (has_server) {
            auto& cfg = *invalid_status->inbounds.front().http;
            cfg.users.front().password_file = password;
            auto result = relay::validate_http_stream(cfg);
            expect(!result && result.error().contains("fallback-status"), "plugin rejects fallback-status 407");
        }

        expect(!config::parse_kdl(R"(
            inbounds { inbound "s" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds {
                outbound "n" type="naive" {
                    protocol "h3"; server host="127.0.0.1" port=8443
                    authentication username="u" password-file="/tmp/p"
                    tls { server-name "localhost"; ca-file "/etc/ca.pem"; fingerprint "tls12"; verify #true; }
                }
                outbound "direct" type="direct"
            }
            routing { final "n"; }
        )").has_value(), "151B: reject naive h3 with tls12 fingerprint");

        auto invalid_header = config::parse_kdl(R"(
            inbounds { inbound "s" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds {
                outbound "n" type="naive" {
                    protocol "h2"; server host="127.0.0.1" port=8443
                    authentication username="u" password-file="/tmp/p"
                    tls { server-name "localhost"; ca-file "/etc/ca.pem"; verify #true; }
                    extra-header "Proxy-Authorization" "Basic abc"
                }
                outbound "direct" type="direct"
            }
            routing { final "n"; }
        )");
        bool has_client = invalid_header && invalid_header->tcp_proxy_outbounds.size() == 1 &&
                          invalid_header->tcp_proxy_outbounds.front().config.tls;
        expect(has_client, "reserved header reaches the role factory");
        if (has_client) {
            auto& cfg = invalid_header->tcp_proxy_outbounds.front().config;
            cfg.password_file = password;
            cfg.tls->ca_file = ca;
            relay::plugin::ConfigurationBatch batch;
            auto result = relay::validate_tcp_proxy(cfg, false, batch);
            expect(!result && result.error().contains("extra-header"), "plugin rejects Proxy-Authorization override");
        }
    }
}

auto main() -> int {
    test_naive_auth_and_headers();
    auto cert = naive_test::make_temp_cert();
    expect(cert.has_value(), "generate ephemeral TLS test cert");
    if (cert) {
        test_multi_alpn_server_handshake(*cert);
        test_kdl_configs(cert->cert_file);
    }
    if (failures) {
        std::cerr << "naive-padding-alpn-unit FAILED (" << failures << " checks)\n";
        return 1;
    }
    std::cout << "naive-padding-alpn-unit: ALL PASSED\n";
    return 0;
}
