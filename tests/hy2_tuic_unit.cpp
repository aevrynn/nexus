#include "../include/nexus/protocol_quic_profile.h"
#include "../include/nexus/protocol_keyed.h"
#include <cstring>
import std;
import platform.os_fs;
import plugin.hysteria2.wire;
import plugin.hysteria2.cover;
import plugin.hysteria2.profile;
import plugin.hysteria2.options;
import plugin.tuic.profile;
import plugin.tuic.wire;
import relay.plugin;
import relay.plugin_options;
import relay.quic_application_stream;
import relay.quic_application_profile;
import relay.quic_application_document;
import config;
import http.header;
import crypto;
import net.datagram_driver;
import ngtcp2;
import quic.datagram_port;
import quic.datagram_session;
import quic.retry_admission;
import quic.server_early_data;
import quic.tls_server;
import quic.transport_memory;
import tls.fingerprint;
import tls.psk;
import tls.psk_server_policy;
import tls.schedule;
import tls.server_credential;
import capy;
import corosio;

#include "support/tuic_port.hpp"
#include "support/hy2_cover.hpp"
namespace qa = relay::quic_app;
namespace h = hy2_plugin;
namespace io = ::corosio;
using Clock = std::chrono::steady_clock;

namespace {
    struct TempDir {
        std::filesystem::path dir;
        std::string cert, key, pass, uuid;
        TempDir(std::filesystem::path d, std::string c, std::string k, std::string p, std::string u)
            : dir(std::move(d)), cert(std::move(c)), key(std::move(k)), pass(std::move(p)), uuid(std::move(u)) {}
        TempDir(TempDir&& o) noexcept
            : dir(std::exchange(o.dir, {})), cert(std::move(o.cert)), key(std::move(o.key)), pass(std::move(o.pass)), uuid(std::move(o.uuid)) {}
        TempDir& operator=(TempDir&&) = delete;
        ~TempDir() { if (!dir.empty()) { std::error_code ec; std::filesystem::remove_all(dir, ec); } }
    };

    auto make_temp() -> std::optional<TempDir> {
        auto dir = std::filesystem::temp_directory_path() /
            ("nexus-w31-hy2-unit-" + std::to_string(Clock::now().time_since_epoch().count()));
        std::filesystem::create_directories(dir);
        TempDir out{dir, (dir / "cert.pem").string(), (dir / "key.pem").string(),
            (dir / "pass.txt").string(), (dir / "uuid.txt").string()};
        std::ofstream(out.cert) << "dummy\n";
        std::ofstream(out.key) << "dummy\n";
        std::ofstream(out.pass) << "test-secret-pass\n";
        std::ofstream(out.uuid) << "b7c2f3e8-1d44-4a5b-9e6c-0a1b2c3d4e5f\n";
        auto priv = std::filesystem::perms::owner_read | std::filesystem::perms::owner_write;
        std::filesystem::permissions(out.pass, priv, std::filesystem::perm_options::replace);
        std::filesystem::permissions(out.uuid, priv, std::filesystem::perm_options::replace);
        return out;
    }

    auto load_hy2(std::string_view text, bool server = true) -> std::expected<std::unique_ptr<h::Profile>,std::string> {
        auto parsed = config::parse_kdl(text);
        if (!parsed) return std::unexpected(parsed.error());
        auto& spec = server ? parsed->inbounds.at(0).quic_app.value().plugin : parsed->quic_app_outbounds.at(0).config.plugin;
        relay::plugin::Options options;
        nx_quic_settings settings{};
        if (!options.assign(spec)) return std::unexpected("invalid plugin options");
        auto* p = h::prepare(relay::plugin::host_services(),server ? NX_INBOUND : NX_OUTBOUND,options.get(),&settings);
        if (!p) return std::unexpected("Hysteria2 plugin rejected options");
        return std::unique_ptr<h::Profile>{static_cast<h::Profile*>(p)};
    }

    auto test_kdl_configs(TempDir const& tmp) -> int {
        auto make_hy2_in = [&](std::string_view masq_block) {
            return std::format(R"(
inbounds {{
    inbound "hy2-in" type="hysteria2" {{
        listen host="127.0.0.1" port=8443
        authentication {{ user "u1" password-file="{}" }}
        tls {{ certificate-file "{}"; private-key-file "{}" }}
        {}
    }}
}}
outbounds {{ outbound "direct" type="direct" }}
routing {{ final "direct" }}
)", tmp.pass, tmp.cert, tmp.key, masq_block);
        };
        auto c1 = load_hy2(make_hy2_in(R"(masquerade { type "string"; status 418; content "teapot"; header "X-Fake" "nginx"; header "Server" "decoy"; })"));
        if (!c1) { std::cerr << "c1 err: " << c1.error() << "\n"; return 10; }
        auto const& m1 = (*c1)->cover;
        h::Headers expected{{"x-fake","nginx"},{"server","decoy"},{"content-type","text/plain; charset=utf-8"}};
        if (m1.kind != h::Cover::Kind::content || m1.status != 418 ||
            m1.content != "teapot" || m1.headers != expected) return 11;
        if (load_hy2(make_hy2_in(R"(masquerade { type "string"; header "Hysteria-Auth" "bad"; })"))) return 12;
        if (load_hy2(make_hy2_in(R"(masquerade { type "string"; status 99; })"))) return 13;
        if (load_hy2(make_hy2_in(R"(masquerade { type "string"; status 199; })"))) return 13;

        auto c2 = load_hy2(make_hy2_in(std::format(R"(masquerade {{ type "file"; directory "{}"; }})", tmp.dir.string())));
        if (!c2) { std::cerr << "c2 err: " << c2.error() << "\n"; return 14; }
        if ((*c2)->cover.kind != h::Cover::Kind::file ||
            (*c2)->cover.root != tmp.dir.string()) return 14;
        if (load_hy2(make_hy2_in(R"(masquerade { type "file"; directory "relative/path"; })"))) return 15;

        auto c3 = load_hy2(make_hy2_in(R"(masquerade { type "proxy"; url "http://127.0.0.1:8080"; rewrite-host #false; })"));
        if (!c3) { std::cerr << "c3 err: " << c3.error() << "\n"; return 16; }
        if ((*c3)->cover.kind != h::Cover::Kind::proxy ||
            (*c3)->cover.rewrite) return 16;
        if (load_hy2(make_hy2_in(R"(masquerade { type "proxy"; url "ftp://127.0.0.1"; })"))) return 17;

        auto make_hy2_out = [&](std::string_view quic_block) {
            return std::format(R"(
inbounds {{ inbound "in" type="socks5" {{ listen host="127.0.0.1" port=1080; authentication "none" }} }}
outbounds {{
    outbound "direct" type="direct"
    outbound "hy2-out" type="hysteria2" {{
        server host="127.0.0.1" port=8443
        authentication {{ password-file "{}" }}
        tls {{ server-name "localhost"; ca-file "{}"; verify #true }}
        quic {{ {} }}
    }}
}}
routing {{ final "hy2-out" }}
)", tmp.pass, tmp.cert, quic_block);
        };
        auto ho1 = load_hy2(make_hy2_out(R"(ports "10000-10020"; hop-interval-ms 1000; hop-interval-max-ms 5000)"),false);
        if (!ho1) { std::cerr << "ho1 err: " << ho1.error() << "\n"; return 18; }
        if ((*ho1)->hop.minimum != 1000 || (*ho1)->hop.maximum != 5000) return 18;
        if (load_hy2(make_hy2_out(R"(hop-interval-max-ms 5000)"),false)) return 19;
        if (load_hy2(make_hy2_out(R"(ports "10000-10020"; hop-interval-ms 5000; hop-interval-max-ms 2000)"),false)) return 20;

        auto tuic_cfg = config::parse_kdl(std::format(R"(
inbounds {{
    inbound "tuic-in" type="tuic" {{
        listen host="127.0.0.1" port=8444
        authentication {{ user "u1" uuid-file="{}" password-file="{}" }}
        tls {{ certificate-file "{}"; private-key-file "{}" }}
        zero-rtt-handshake #true
    }}
}}
outbounds {{
    outbound "direct" type="direct"
    outbound "tuic-out" type="tuic" {{
        server host="127.0.0.1" port=8444
        authentication {{ uuid-file "{}"; password-file "{}" }}
        tls {{ server-name "localhost"; ca-file "{}"; verify #true }}
        zero-rtt-handshake #true
    }}
}}
routing {{ final "tuic-out" }}
)", tmp.uuid, tmp.pass, tmp.cert, tmp.key, tmp.uuid, tmp.pass, tmp.cert));
        if (!tuic_cfg) { std::cerr << "tuic_cfg err: " << tuic_cfg.error() << "\n"; return 21; }
        auto server = qa::Binding::load(tuic_cfg->inbounds.at(0).quic_app.value());
        auto client = qa::Binding::load(tuic_cfg->quic_app_outbounds.at(0).config);
        if (!server || !(*server)->has(NX_QUIC_ZERO_RTT)) return 21;
        if (!client || !(*client)->has(NX_QUIC_ZERO_RTT)) return 22;
        return 0;
    }

    auto test_explicit_quic(TempDir const& tmp) -> int {
        for (auto tuic : {true,false}) {
            auto type = tuic ? "tuic" : "hysteria2";
            auto id_in = tuic ? std::format(R"(uuid-file="{}")",tmp.uuid) : std::string{};
            auto id_out = tuic ? std::format(R"(uuid-file "{}";)",tmp.uuid) : std::string{};
            auto document = std::format(R"kdl(
libraries {{ library "sample" builtin="{}"; }}
inbounds {{
    sample "entry" {{
        transport "quic"
        listen host="127.0.0.1" port=8443
        tls {{ certificate-file "{}"; private-key-file "{}"; }}
        options {{ authentication {{ user "u1" {} password-file="{}"; }} }}
    }}
}}
outbounds {{
    direct
    sample "exit" {{
        transport "quic"
        server host="127.0.0.1" port=8444
        tls {{ server-name "localhost"; ca-file "{}"; verify #true; }}
        options {{ authentication {{ {} password-file "{}"; }} }}
    }}
}}
routing {{ final "exit"; }}
)kdl",type,tmp.cert,tmp.key,id_in,tmp.pass,tmp.cert,id_out,tmp.pass);
            auto parsed = config::parse_kdl(document);
            if (!parsed || parsed->inbounds.size() != 1 || !parsed->inbounds[0].quic_app ||
                parsed->quic_app_outbounds.size() != 1) return 23;
            auto& in = *parsed->inbounds[0].quic_app;
            auto& out = parsed->quic_app_outbounds[0].config;
            if (in.label != config::QuicAppInbound::Label::plugin || in.principals != std::vector<std::string>{"u1"} ||
                in.plugin.library != "builtin:" + std::string(type) || out.plugin.library != in.plugin.library ||
                !in.plugin.structured_options || !out.plugin.structured_options) return 24;
            // Only the application subtree is projected. The credential index
            // must preserve the order of properties and child arguments alike.
            std::array<std::string_view,2> files{tmp.uuid,tmp.pass};
            auto expected = std::span(files).subspan(tuic ? 0 : 1);
            for (auto const* plugin : {&in.plugin,&out.plugin}) {
                if (!plugin->options.empty() || plugin->structured_options.nodes().size() != 1 ||
                    !std::ranges::equal(plugin->structured_options.files(),expected)) return 27;
            }
            auto server = qa::Binding::load(in);
            auto client = qa::Binding::load(out);
            if (!server || !client || (*server)->has(NX_QUIC_HTTP3) != !tuic ||
                (*client)->has(NX_QUIC_HTTP3) != !tuic || (*server)->alpn() != "h3" ||
                (*client)->alpn() != "h3") return 25;
            if (qa::Binding::load(in.plugin,false,nullptr) || qa::Binding::load(out.plugin,true,nullptr)) return 26;
            auto mixed = out.plugin;
            mixed.options = "opaque";
            auto rejected = qa::Binding::load(mixed,false,nullptr);
            if (rejected || rejected.error() != config::PluginSpec::mixed_options_error) return 28;
        }
        return 0;
    }

    auto test_hop_jitter() -> int {
        h::Hop hop;
        if (!hop.parse("10000-10050,10010-10015") || hop.ranges.size() != 1 ||
            hop.index(10000) != 0 || hop.index(10050) != 50 || hop.index(10051)) return 30;
        hop.minimum = 1000;
        hop.maximum = 5000;
        std::set<std::uint32_t> seen;
        std::uint16_t previous = 443;
        for (int i = 0; i < 64; ++i) {
            std::uint32_t delay{};
            auto selected = hop.next(*relay::plugin::host_services(),previous,delay);
            if (delay < 1000 || delay > 5000) return 32;
            if (!hop.index(selected) || selected == previous) return 33;
            previous = selected;
            seen.insert(delay);
        }
        return seen.size() < 5 ? 35 : 0;
    }

    struct CidStubSession {
        using Failure = int;
        auto request_stop() noexcept -> void {} auto stop() noexcept -> void {} auto drain() noexcept -> void {}
        auto stopping() const noexcept -> bool { return false; }
        auto receive(io::endpoint const&, std::span<std::uint8_t const>, net::DatagramClock::time_point) -> std::expected<void, int> { return {}; }
        auto output(std::span<std::uint8_t>, net::DatagramClock::time_point) -> std::expected<std::optional<net::DatagramOutput>, int> { return std::nullopt; }
        auto transmitted(std::uint64_t, net::DatagramClock::time_point) -> std::expected<void, int> { return {}; }
        auto next_expiry() const noexcept -> net::DatagramDeadline { return {}; }
        auto expire(net::DatagramClock::time_point) -> std::expected<void, int> { return {}; }
    };

    struct CidStubFactory {
        using Session = CidStubSession; std::vector<std::uint8_t> seen_cid0;
        auto admit(auto const&, io::endpoint const&, net::DatagramClock::time_point) noexcept -> bool { return true; }
        auto create(auto, auto&, std::span<std::uint8_t const> source, auto const&, io::endpoint const&, net::DatagramClock::time_point) noexcept -> std::expected<Session*, int> {
            if (!source.empty()) seen_cid0.push_back(source[0]); return std::unexpected(-1);
        }
        auto application_drained(auto, Session const&) const noexcept -> bool { return true; }
        auto failed(auto, int) noexcept -> void {} auto destroy(auto, Session&) noexcept -> void {}
    };

    auto make_quic_v1_initial(std::uint8_t seed) -> std::array<std::uint8_t, 1200> {
        std::array<std::uint8_t, 1200> pkt{}; pkt[0] = 0xc3; pkt[4] = 0x01; pkt[5] = 8; pkt[14] = 8; pkt[23] = 0;
        for (std::size_t i = 0; i < 8; ++i) { pkt[6 + i] = static_cast<std::uint8_t>(seed + i); pkt[15 + i] = static_cast<std::uint8_t>(0xa0 + seed + i); }
        std::uint16_t const rem = static_cast<std::uint16_t>(pkt.size() - 26);
        pkt[24] = static_cast<std::uint8_t>(0x40 | (rem >> 8)); pkt[25] = static_cast<std::uint8_t>(rem & 0xff);
        return pkt;
    }

    auto test_cid_worker_count_256() -> int {
        // F3-L1: exact member-function type (no uint16_t->uint8_t narrowing) + observed worker-255 CID prefix.
        CidStubFactory fac; using Port = quic::DatagramPort<CidStubFactory, 2, 4, 8, false>;
        static_assert(std::same_as<decltype(&Port::set_cid_worker), void (Port::*)(std::uint8_t, std::uint16_t) noexcept>);
        static_assert(std::same_as<decltype(&quic::RetryAdmission<8>::set_cid_worker), void (quic::RetryAdmission<8>::*)(std::uint8_t, std::uint16_t) noexcept>);
        Port port(fac); port.set_cid_worker(255, 256);
        auto const now = net::DatagramClock::now(); io::endpoint const peer{io::ipv4_address::loopback(), 40000};
        for (std::uint8_t i = 0; i < 16; ++i) if (!port.receive(peer, make_quic_v1_initial(static_cast<std::uint8_t>(i + 1)), now)) return 36;
        if (fac.seen_cid0.size() != 16 || port.size() != 0) return 37;
        for (auto b : fac.seen_cid0) if (b != 255) return 38;
        quic::RetryAdmission<8> retry; if (!retry.initialize()) return 39; retry.set_cid_worker(255, 256);
        for (std::uint8_t i = 0; i < 4; ++i) {
            auto pkt = make_quic_v1_initial(static_cast<std::uint8_t>(0x40 + i));
            ngtcp2::ngtcp2_pkt_hd hd{}; std::array<std::uint8_t, 256> out{}; ngtcp2::ngtcp2_version_cid vc{};
            if (ngtcp2::ngtcp2_accept(&hd, pkt.data(), pkt.size()) != 0 || !retry.inspect(hd, peer, now, pkt.size())) return 39;
            auto r = retry.output(out, now);
            if (!r || !*r || ngtcp2::ngtcp2_pkt_decode_version_cid(&vc, out.data(), (*r)->size, 8) != 0 || vc.scidlen < 1 || vc.scid[0] != 255 || !retry.transmitted((*r)->token, now)) return 39;
        }
        return 0;
    }

    auto test_early_data_ticket_store_concurrency() -> int {
        // F3-M4: thread-safe shared EarlyDataTicketStore lookup & single-use atomic replay consumption.
        quic::EarlyDataTicketStore<64> store;
        tls::ServerTicketBinding binding{::crypto::Bytes{'l'}, ::crypto::Bytes{'h', '3'}, {}};
        std::vector<std::array<std::uint8_t, 32>> ids;
        for (std::uint8_t i = 0; i < 32; ++i) {
            std::array<std::uint8_t, 32> id{}; id[0] = i; id[31] = static_cast<std::uint8_t>(i ^ 0x5a);
            ::crypto::Bytes sec(32, static_cast<std::uint8_t>(0x10 + i));
            tls::ServerTicketEntry entry{tls::Secret(std::move(sec)), id, binding, ::crypto::Hash::sha256, 1000, 3600};
            if (!store.publish_with_suite(std::move(entry), 1000, 0x1301)) return 90;
            ids.push_back(id);
        }
        std::array<std::atomic<int>, 32> wins{};
        std::atomic<bool> copy_ok{true};
        std::vector<std::jthread> workers;
        for (int t = 0; t < 8; ++t) {
            workers.emplace_back([&] {
                for (std::size_t i = 0; i < ids.size(); ++i) {
                    auto copied = store.find_copy(ids[i], binding, ::crypto::Hash::sha256, 2000);
                    if (!copied || copied->view().size() != 32 || copied->view()[0] != static_cast<std::uint8_t>(0x10 + i))
                        copy_ok.store(false, std::memory_order_relaxed);
                    if (store.try_consume_early_for_suite(ids[i], 0x1302)) copy_ok.store(false, std::memory_order_relaxed);
                    if (store.try_consume_early_for_suite(ids[i], 0x1301)) wins[i].fetch_add(1, std::memory_order_relaxed);
                }
            });
        }
        workers.clear();
        if (!copy_ok.load()) return 91;
        for (std::size_t i = 0; i < ids.size(); ++i) if (wins[i].load() != 1) return 92;
        // P4A-M13: Earlier-clock worker lookup & publish must retain fresher tickets (now < created_ms) while pruning expired ones.
        std::array<std::uint8_t, 32> exp_id{}, fresh_id{}, old_id{};
        exp_id[0] = 0xe1; fresh_id[0] = 0xf1; old_id[0] = 0xd1;
        if (!store.publish_with_suite({tls::Secret(::crypto::Bytes(32, 0xaa)), exp_id, binding, ::crypto::Hash::sha256, 100, 1}, 100, 0x1301)) return 93;
        if (!store.publish_with_suite({tls::Secret(::crypto::Bytes(32, 0xbb)), fresh_id, binding, ::crypto::Hash::sha256, 5000, 3600}, 5000, 0x1301)) return 94;
        if (store.find_copy(fresh_id, binding, ::crypto::Hash::sha256, 4995).has_value()) return 95;
        if (!store.contains(fresh_id) || store.contains(exp_id)) return 96;
        if (!store.publish_with_suite({tls::Secret(::crypto::Bytes(32, 0xcc)), old_id, binding, ::crypto::Hash::sha256, 4990, 3600}, 4995, 0x1301)) return 97;
        if (!store.contains(fresh_id) || !store.find_copy(fresh_id, binding, ::crypto::Hash::sha256, 5000).has_value()) return 98;
        return 0;
    }

    auto test_masquerade_unit(TempDir const& tmp) -> int {
        using hy2_test::CoverExchange;
        using Kind = h::Cover::Kind;
        h::Cover content{.kind=Kind::content,.content="hello decoy",.status=418,.headers={{"x-custom","ok"}}};
        CoverExchange get, head;
        if (!get.start(content,"GET","/") || !get.end || get.fields[":status"] != "418" ||
            get.fields["x-custom"] != "ok" || get.body != "hello decoy") return 40;
        if (!head.start(content,"HEAD","/") || !head.end || !head.body.empty() || head.fields["content-length"] != "11") return 41;
        for (auto status : {204,304}) {
            content.status = status;
            CoverExchange no_body;
            if (!no_body.start(content,"GET","/") || !no_body.end || !no_body.body.empty() ||
                no_body.fields[":status"] != std::to_string(status)) return 42;
        }

        auto webroot = tmp.dir / "webroot";
        auto outside = tmp.dir / "outside";
        std::filesystem::create_directories(webroot / "sub");
        std::filesystem::create_directories(outside);
        std::ofstream(webroot / "index.html") << "<h1>Decoy</h1>";
        std::ofstream(webroot / "sub" / "data.json") << "{\"ok\":true}";
        std::ofstream(outside / "secret.txt") << "TOPSECRET";
        std::filesystem::create_symlink(outside / "secret.txt", webroot / "escape.txt");

        h::Cover file{.kind=Kind::file,.root=webroot.string()};
        auto local = [&](std::string_view path, std::string_view expected, std::string_view mime = {},
                         std::string_view body = {}) {
            CoverExchange req;
            if (!req.start(file,"GET",path)) return false;
            if (req.fetch && !req.finish(file,qa::document::read_file(file.root,req.request))) return false;
            return req.end && req.fields[":status"] == expected && req.body == body &&
                (mime.empty() || req.fields["content-type"] == mime);
        };
        if (!local("/","200","text/html; charset=utf-8","<h1>Decoy</h1>")) return 43;
        if (!local("/sub/data.json?v=1","200","application/json",R"({"ok":true})")) return 45;
        for (auto path : {"/missing.html","/../outside/secret.txt","/%2e%2e/outside/secret.txt",
                          "/sub/../../outside/secret.txt","/escape.txt","/index.html%00.txt"})
            if (!local(path,"404")) return 46;

        io::io_context ctx;
        io::tcp_acceptor acc(ctx);
        if (acc.open(io::family::v4) || acc.bind({io::ipv4_address::loopback(), 0}) || acc.listen()) return 52;
        auto port = acc.local_endpoint().port();
        std::string observed_host1, observed_host2;
        auto upstream = [&]() -> capy::task<> {
            for (int round = 0; round < 2; ++round) {
                io::tcp_socket s(ctx);
                auto [ec] = co_await acc.accept(s);
                if (ec) co_return;
                std::string req_buf;
                std::array<char, 2048> b{};
                while (!req_buf.contains("\r\n\r\n")) {
                    auto [rec, n] = co_await s.read_some(capy::mutable_buffer(b.data(), b.size()));
                    if (rec || !n) break;
                    req_buf.append(b.data(), n);
                }
                auto hpos = req_buf.find("Host: ");
                std::string host_val;
                if (hpos != std::string::npos) {
                    auto end = req_buf.find("\r\n", hpos);
                    host_val = req_buf.substr(hpos + 6, end - (hpos + 6));
                }
                if (round == 0) observed_host1 = host_val; else observed_host2 = host_val;
                std::string body = "proxied:" + host_val;
                std::string reply = std::format(
                    "HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nX-Decoy: yes\r\nHysteria-Auth: must-strip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.size(), body);
                std::size_t off = 0;
                while (off < reply.size()) {
                    auto [wec, n] = co_await s.write_some(capy::const_buffer(reply.data() + off, reply.size() - off));
                    if (wec || !n) break;
                    off += n;
                }
            }
        };
        int proxy_res = 53;
        auto run_proxy = [&]() -> capy::task<> {
            h::Cover proxy{.kind=Kind::proxy};
            if (!proxy.origin.parse(std::format("http://127.0.0.1:{}",port))) co_return;
            for (bool rewrite : {true,false}) {
                proxy.rewrite = rewrite;
                CoverExchange req;
                if (!req.start(proxy,"GET","/hello") || !req.fetch || req.request.request.contains("hysteria-auth")) co_return;
                auto reply = co_await qa::document::serve_proxy(ctx,req.request);
                if (!req.finish(proxy,reply) || req.fields[":status"] != "201" || req.fields.contains("hysteria-auth") ||
                    req.fields["x-decoy"] != "yes") co_return;
                if (rewrite && observed_host1 != std::format("127.0.0.1:{}",port)) co_return;
                if (!rewrite && observed_host2 != "client.example.com") co_return;
            }
            proxy_res = 0;
        };
        capy::run_async(ctx.get_executor())(upstream());
        capy::run_async(ctx.get_executor())(run_proxy());
        ctx.run_for(std::chrono::seconds(4));
        return proxy_res;
    }
}

#include "support/tuic_application.hpp"

auto main() -> int {
    auto tmp = make_temp();
    if (!tmp) return 1;
    if (int r = test_kdl_configs(*tmp); r) { std::println("KDL config test failed: {}", r); return r; }
    if (int r = test_explicit_quic(*tmp); r) { std::println("QUIC alias test failed: {}", r); return r; }
    if (int r = test_hop_jitter(); r) { std::println("Hop jitter test failed: {}", r); return r; }
    if (int r = test_cid_worker_count_256(); r) { std::println("CID worker 256 test failed: {}", r); return r; }
    if (int r = test_tuic_auth_deadline_on_receive(*tmp); r) { std::println("TUIC auth deadline receive test failed: {}", r); return r; }
    if (int r = test_early_data_ticket_store_concurrency(); r) { std::println("EarlyDataTicketStore concurrency test failed: {}", r); return r; }
    if (int r = test_masquerade_unit(*tmp); r) { std::println("Masquerade unit test failed: {}", r); return r; }
    std::println("Wave 31 Track 31D unit tests (KDL configs, hop-interval-max-ms jitter, masquerade string/file/proxy) passed");
    return 0;
}
