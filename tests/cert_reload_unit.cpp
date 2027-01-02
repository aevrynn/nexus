#include <cstdlib>

import std;
import capy;
import cli.cert_reloader;
import config;
import corosio;
import relay;
import tls.profiles;
import tls.server_credential;
import tls.client_handshake_io;
import tls.corosio_client;

namespace io = ::corosio;
namespace fs = std::filesystem;
using Clock = std::chrono::steady_clock;
using namespace std::chrono_literals;

namespace {
    auto require(bool ok, std::string_view msg) -> void {
        if (!ok) { std::cerr << "FAIL [cert-reload]: " << msg << '\n'; std::exit(1); }
    }

    struct TempDir {
        fs::path path;
        ~TempDir() { if (!path.empty()) { std::error_code ec; fs::remove_all(path, ec); } }
    };

    auto make_temp_dir(std::string_view prefix) -> TempDir {
        auto dir = fs::temp_directory_path() / (std::string(prefix) + "-" + std::to_string(Clock::now().time_since_epoch().count()));
        fs::create_directories(dir);
        return TempDir{dir};
    }

    auto write_file(fs::path const& file, std::string_view content, bool private_mode = false) -> void {
        { std::ofstream out(file, std::ios::binary | std::ios::trunc); require(bool(out), "open write"); out.write(content.data(), static_cast<std::streamsize>(content.size())); require(bool(out), "write"); }
        if (private_mode) { std::error_code ec; fs::permissions(file, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec); require(!ec, "chmod"); }
    }
    auto read_text(fs::path const& file) -> std::string { std::ifstream f(file, std::ios::binary); require(bool(f), "read"); return {std::istreambuf_iterator<char>(f), {}}; }
    auto make_cert(fs::path const& cert, fs::path const& key, std::string_view cn, std::string_view san) -> void {
        auto cmd = std::format("openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout '{}' -out '{}' -subj '/CN={}' -addext 'subjectAltName={}' -days 1 >/dev/null 2>&1", key.string(), cert.string(), cn, san);
        require(std::system(cmd.c_str()) == 0, "openssl cert gen");
        std::error_code ec; fs::permissions(key, fs::perms::owner_read | fs::perms::owner_write, fs::perm_options::replace, ec); require(!ec, "chmod key");
    }
    auto now_ms() noexcept -> std::uint64_t { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count()); }
    auto probe_tls_handshake(io::io_context& ctx, std::uint16_t port, std::string_view sni,
                             fs::path const& ca_file, std::span<std::string_view const> alpn,
                             std::string* negotiated_alpn_out = nullptr) -> bool {
        auto vtime = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
        auto prof = tls::ClientProfile::load(sni, ca_file.string(), 0x001d, false, alpn);
        if (!prof) return false;
        bool done = false, ok = false;
        auto task = [&]() -> capy::task<> {
            io::tcp_socket sock(ctx);
            if (!sock.open(io::family::v4)) {
                auto [ce] = co_await io::timeout(sock.connect(io::endpoint(io::ipv4_address::loopback(), port)), Clock::now() + 3s);
                if (!ce) {
                    if (auto hs = prof->handshake(now_ms(), now_ms() + 3000, vtime)) {
                        if (auto res = co_await tls::detail::corosio_handshake(sock, *hs)) {
                            if (negotiated_alpn_out && hs->negotiated() && hs->negotiated()->alpn) {
                                auto const& a = *hs->negotiated()->alpn;
                                negotiated_alpn_out->assign(reinterpret_cast<char const*>(a.data()), a.size());
                            }
                            ok = true;
                        }
                    }
                }
            }
            sock.close();
            done = true;
        };
        capy::run_async(ctx.get_executor())(task());
        auto dl = Clock::now() + 4s;
        while (!done && Clock::now() < dl) { ctx.restart(); ctx.run_for(10ms); }
        return ok;
    }

    auto test_atomic_credential_live_swap() -> void {
        auto tmp = make_temp_dir("nexus-live-cert");
        auto cert_a = tmp.path / "a.crt", key_a = tmp.path / "a.key";
        auto cert_b = tmp.path / "b.crt", key_b = tmp.path / "b.key";
        auto uuid_file = tmp.path / "user.uuid";
        make_cert(cert_a, key_a, "alpha.test", "DNS:alpha.test");
        make_cert(cert_b, key_b, "beta.test", "DNS:beta.test");
        write_file(uuid_file, "11111111-2222-3333-4444-555555555555\n", true);

        auto shared_io = relay::make_shared_io_context();
        require(shared_io.has_value(), "shared io");
        auto srv = relay::Server::create_shared(**shared_io);
        require(srv.has_value(), "create server");

        auto credential = std::make_shared<tls::AtomicServerCredential>();
        (*srv)->set_inbound_tls_runtime({std::static_pointer_cast<void>(credential), {"h2", "http/1.1"}, ""});
        auto options = config::PluginSpec::parse_options(std::format(
            R"(authentication {{ user "alice" uuid-file={:?}; }})", uuid_file.generic_string()));
        require(options.has_value(), options ? "" : options.error());
        config::PluginSpec plugin{.library="module:vless", .structured_options=std::move(*options)};
        config::StreamInbound settings{.certificate_provider="mesh-cert", .alpn={"h2", "http/1.1"}};
        auto prep = (*srv)->prepare_admission(plugin, settings, relay::TrafficProtocol::plugin, relay::TrafficProtocol::plugin_udp, nullptr);
        require(prep.has_value(), prep ? "" : prep.error());
        auto port = (*srv)->start(0, relay::Inbound::admission, 1, false);
        require(port.has_value(), "start vless server");

        std::array<std::string_view, 2> alpn{"h2", "http/1.1"};
        require(!probe_tls_handshake(**shared_io, *port, "alpha.test", cert_a, alpn), "empty credential rejects cleanly");
        require((*srv)->healthy(), "server healthy after empty cred");

        auto g1 = credential->update_pem(read_text(cert_a), read_text(key_a));
        require(g1 && *g1 == 1, "credential update gen 1");
        std::string neg;
        require(probe_tls_handshake(**shared_io, *port, "alpha.test", cert_a, alpn, &neg) && neg == "h2", "live cert A + alpn h2");

        auto g2 = credential->update_pem(read_text(cert_b), read_text(key_b));
        require(g2 && *g2 == 2, "credential update gen 2");
        require(!probe_tls_handshake(**shared_io, *port, "alpha.test", cert_a, alpn), "old cert A no longer served");
        require(probe_tls_handshake(**shared_io, *port, "beta.test", cert_b, alpn), "live handshake swapped to cert B");
        (*srv)->stop();
    }

    auto test_static_cert_hot_reload() -> void {
        auto tmp = make_temp_dir("nexus-w31-hotreload");
        auto live_cert = tmp.path / "live.crt", live_key = tmp.path / "live.key";
        auto cert_b = tmp.path / "b.crt", key_b = tmp.path / "b.key";
        auto pass_file = tmp.path / "alice.pass", cert_a_copy = tmp.path / "ca_a.crt";
        make_cert(live_cert, live_key, "static1.test", "DNS:static1.test");
        make_cert(cert_b, key_b, "static2.test", "DNS:static2.test");
        write_file(pass_file, "anytls-secret-pw\n", true);
        write_file(cert_a_copy, read_text(live_cert));

        auto reloader = cli::StaticCertReloader::create(live_cert.string(), live_key.string(), nullptr, 50ms, 50ms);
        require(reloader && (*reloader)->generation() == 1, "reloader initial gen 1");

        auto shared_io = relay::make_shared_io_context();
        require(shared_io.has_value(), "shared io reload");
        auto srv = relay::Server::create_shared(**shared_io);
        require(srv.has_value(), "server reload");
        (*srv)->set_inbound_tls_runtime({(*reloader)->credential_erased(), {"http/1.1"}, ""});
        config::StreamInbound settings{.users={{"alice", pass_file.string()}}, .alpn={"http/1.1"}, .cert_hot_reload=true};
        auto prep = (*srv)->prepare_admission({.library="module:anytls"}, settings,
            relay::TrafficProtocol::plugin, relay::TrafficProtocol::plugin_udp, nullptr);
        require(prep.has_value(), prep ? "" : prep.error());
        auto port = (*srv)->start(0, relay::Inbound::admission, 1, false);
        require(port.has_value(), "start anytls server");

        std::array<std::string_view, 1> alpn{"http/1.1"};
        require(probe_tls_handshake(**shared_io, *port, "static1.test", cert_a_copy, alpn), "initial static cert A works");

        write_file(live_cert, read_text(cert_b));
        require(!(*reloader)->check_now(true) && (*reloader)->generation() == 1 && (*reloader)->reload_failures() == 1,
            "mismatched cert/key rejected preserving gen 1");
        require(probe_tls_handshake(**shared_io, *port, "static1.test", cert_a_copy, alpn), "cert A still served after bad reload");

        write_file(live_key, read_text(key_b), true);
        require((*reloader)->check_now(true) && (*reloader)->generation() == 2, "valid cert+key reload bumped to gen 2");
        require(probe_tls_handshake(**shared_io, *port, "static2.test", cert_b, alpn), "live handshake serves cert B");
        (*srv)->stop();
    }

}

int main() {
    test_atomic_credential_live_swap();
    test_static_cert_hot_reload();
    std::println("TLS credential swaps and failed file replacement passed");
}
