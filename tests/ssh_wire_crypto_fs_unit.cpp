#include "../include/nexus/protocol_multiplex.h"
#include "../include/nexus/protocol_keyed.h"
import std;
import config;
import config.kdl_common;
import glaze;
import crypto;
import rules;
import plugin.ssh.wire;
import plugin.ssh.keys;
import plugin.ssh.cipher;
import plugin.ssh.kex;
import encoding.base64;
import relay.plugin;
import platform.os_fs;
import control_api.types;
#include "support/ssh_key_fixture.hpp"

namespace {
    int failures = 0;

    auto ssh_field(config::PluginSpec const& spec, std::string_view name, std::string_view expected) -> bool {
        if (spec.library != "module:ssh" || !spec.options.empty()) return false;
        auto nodes = spec.structured_options.nodes();
        auto it = std::ranges::find(nodes, name, &config::kdl::Node::name);
        auto value = it != nodes.end() ? config::kdl::scalar(*it) : nullptr;
        return value && *value == expected;
    }

    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) {
            std::cerr << "FAIL: " << msg << '\n';
            ++failures;
        }
    }

    auto test_wire_and_pins() -> void {
        ssh::Writer w;
        w.message(ssh::Message::kexinit).byte(1).u32(0x12345678u).string("hello");
        ssh::Reader r{w.buf};
        auto b = r.byte();
        auto bl = r.byte();
        auto u = r.u32();
        auto s = r.text();
        expect(b && *b == std::to_underlying(ssh::Message::kexinit) && bl && *bl && u && *u == 0x12345678u && s && *s == "hello" && r.empty(),
            "150A: SSH wire codec roundtrip");
        expect(!r.byte().has_value(), "150A: Reader rejects truncated read");

        constexpr std::string_view cipher = "chacha20-poly1305@openssh.com";
        ssh::KeyExchange exchange{ssh_test::services()};
        auto packet = exchange.offer(cipher, false);
        expect(packet && exchange.negotiate(cipher, *packet) && !exchange.strict(),
            "150A: KEXINIT encode and negotiate");
        expect(packet && !exchange.negotiate("aes128-gcm@openssh.com", *packet),
            "150A: KEXINIT rejects incompatible cipher");
        if (packet) {
            auto truncated = packet->first(packet->size() - 1);
            expect(!exchange.negotiate(cipher, truncated), "KEXINIT missing reserved byte");
        }

        auto pin_b64 = ssh::parse_pin("SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU");
        expect(pin_b64.has_value() && (*pin_b64)[0] == 0xe3 && (*pin_b64)[31] == 0x55, "150A: parse SHA256 base64 pin");
        expect(!ssh::parse_pin("SHA256:invalid").has_value(), "150A: reject short pin");
        expect(!ssh::parse_pin("").has_value(), "150A: reject empty pin");

        auto key_length = [](ssh::CipherKind kind) {
            ssh::DirectionKeys keys;
            keys.cipher = kind;
            return keys.key_bytes();
        };
        expect(ssh::parse_cipher_kind("chacha20-poly1305@openssh.com") == ssh::CipherKind::chacha20_poly1305 &&
               key_length(ssh::CipherKind::chacha20_poly1305) == 64 &&
               key_length(ssh::CipherKind::aes256_gcm) == 32 &&
               key_length(ssh::CipherKind::aes128_gcm) == 16 &&
               !ssh::parse_cipher_kind("aes256-ctr").has_value(),
            "150A: cipher table & key lengths");
    }

    auto test_crypto_ciphers_and_keys() -> void {
        std::array<std::uint8_t, 32> secret{};
        std::ranges::fill(secret, std::uint8_t{0x42});
        std::array<std::uint8_t, 4> kex_c{20, 1, 2, 3}, kex_s{20, 4, 5, 6};
        std::array<std::uint8_t, 32> qc{}, qs{}, hblob{};
        ssh::Writer transcript;
        transcript.string("SSH-2.0-Nexus_0.1").string("SSH-2.0-OpenSSH_10.0").string(kex_c)
                  .string(kex_s).string(hblob).string(qc).string(qs).mpint(secret);
        auto hash = ssh_test::sha256(transcript.buf);
        auto reference = crypto::digest(crypto::Hash::sha256, transcript.buf);
        expect(reference && std::ranges::equal(*reference, hash), "150A: exchange transcript digest");

        auto const& services = ssh_test::services();
        ssh::PacketPadding padding{services, nx_key_openssh_chacha20_poly1305(&services)};
        for (auto kind : {ssh::CipherKind::chacha20_poly1305, ssh::CipherKind::aes256_gcm, ssh::CipherKind::aes128_gcm}) {
            auto keys = [&]() { return ssh_test::direction(kind, secret, hash, hash, true); };
            ssh::PacketCipher enc(padding), dec(padding);
            expect(enc.activate(keys(), true) && dec.activate(keys(), true), "150A: activate cipher");
            ssh::Buffer packet;
            for (std::uint32_t seq = 0; seq < 3; ++seq) {
                ssh::Buffer payload(64 + seq * 17, static_cast<std::uint8_t>(0x30 + seq));
                auto peer = seq == 0 ? std::nullopt : std::optional<std::uint32_t>{seq - 1};
                auto encrypted = enc.seal(packet, payload, peer);
                expect(encrypted && packet.size() > payload.size(), "150A: AEAD encrypt");
                if (!encrypted) break;
                if (!seq) {
                    auto remaining = (std::size_t{1} << 30) - payload.size();
                    expect(!enc.needs_rekey(remaining) && enc.needs_rekey(remaining + 1),
                           "150A: rekey before crossing the 1 GiB boundary");
                }
                auto tampered = packet;
                std::size_t length{};
                auto prefix = dec.open_prefix(std::span(packet).first<4>(), length);
                expect(prefix && prefix->empty() && length == packet.size() && packet == tampered,
                       "150A: AEAD length from an untouched header");
                tampered.back() ^= 0x01;
                expect(!dec.open_prefix(tampered, length), "150A: reject tampered tag at the correct sequence number");
                if (kind == ssh::CipherKind::chacha20_poly1305) {
                    tampered.back() ^= 0x01;
                    expect(tampered == packet, "150A: authentication failure leaves the SSH ciphertext intact");
                }
                auto plain = dec.open_prefix(packet, length);
                expect(plain && length == packet.size(), "150A: consume one complete packet");
                if (peer) {
                    ssh::Writer frame;
                    frame.message(ssh::Message::data).u32(*peer).string(payload);
                    expect(plain && std::ranges::equal(*plain, frame.buf), "150A: direct channel packet bytes");
                } else expect(plain && std::ranges::equal(*plain, payload), "150A: AEAD decrypt roundtrip");
            }
        }

        // RFC 4253 retains the connection sequence across a non-strict
        // rekey. Its per-key packet count restarts independently.
        {
            auto keys = [&] {
                return ssh_test::direction(ssh::CipherKind::chacha20_poly1305, secret, hash, hash, true);
            };
            constexpr auto sequence = (1u << 30) + 42u;
            ssh::PacketCipher enc(padding, sequence), dec(padding, sequence), reset(padding, sequence);
            ssh::Buffer packet;
            auto payload = ssh::bytes_of("after rekey");
            bool active = enc.activate(keys(), false) && dec.activate(keys(), false) && reset.activate(keys(), true);
            expect(active && !enc.needs_rekey() && enc.seal(packet, payload), "non-strict rekey above 2^30");
            if (packet.size() >= 20) {
                auto copy = packet;
                std::size_t length{};
                expect(!reset.open_prefix(copy, length) && copy == packet, "strict rekey resets the nonce sequence");
                auto data = dec.open_prefix(packet, length);
                expect(data && length == packet.size() && std::ranges::equal(*data, payload),
                       "non-strict high sequence roundtrip");
            }
        }

        auto pk = ssh::PrivateKey::parse(ssh_test::services(), ssh_test::ed25519_pem(1));
        expect(pk && pk->algorithm() == "ssh-ed25519", "150A: parse Ed25519 OpenSSH key");
        if (!pk) return;
        auto sig = pk->sign(hash);
        expect(sig.has_value(), "150A: sign exchange hash with Ed25519");
        auto fingerprint = ssh_test::sha256(pk->pub_blob);
        auto pin = ssh::parse_pin("SHA256:" + encoding::encode_base64(fingerprint, false, false));
        expect(pin && *pin == fingerprint, "150A: OpenSSH fingerprint roundtrip");
        if (!pin || !sig) return;
        auto verify = [&](ssh::Fingerprint const& candidate, ssh::Bytes signature, std::string_view algorithm) {
            return ssh::verify_host_key(ssh_test::services(), pk->pub_blob, std::span{&candidate, 1}, hash, signature, algorithm).has_value();
        };
        expect(verify(*pin, *sig, pk->algorithm()), "150A: matching pin and signature");
        auto wrong_pin = *pin;
        wrong_pin[0] ^= 0xff;
        expect(!verify(wrong_pin, *sig, pk->algorithm()), "150A: reject mismatched pin");
        expect(!verify(*pin, *sig, "rsa-sha2-256"), "150A: reject mismatched host algorithm");
        sig->back() ^= 0xff;
        expect(!verify(*pin, *sig, pk->algorithm()), "150A: reject corrupted host signature");
    }

    auto test_kdl_ssh_outbound() -> void {
        auto dir = std::filesystem::temp_directory_path() /
            std::format("nexus-ssh-options-{}", std::chrono::steady_clock::now().time_since_epoch().count());
        std::filesystem::create_directories(dir);
        struct Cleanup {
            std::filesystem::path const& directory;
            ~Cleanup() { std::error_code ec; std::filesystem::remove_all(directory, ec); }
        } cleanup{dir};
        auto file = (dir / "key").string();
        { std::ofstream output(file); output << ssh_test::ed25519_pem(1); }
        auto load = [&](std::string document) -> std::expected<relay::plugin::Handle, std::string> {
            if (auto pos = document.find("/tmp/p"); pos != document.npos) document.replace(pos, 6, file);
            auto cfg = config::parse_kdl(document);
            if (!cfg) return std::unexpected(std::move(cfg.error()));
            if (cfg->tcp_proxy_outbounds.size() != 1 || !cfg->tcp_proxy_outbounds[0].config.plugin)
                return std::unexpected("missing plugin configuration");
            return relay::plugin::load(*cfg->tcp_proxy_outbounds[0].config.plugin, false, false);
        };
        std::string document = R"(
            dns { servers { server "boot" type="udp" host="1.1.1.1" port=53; }; final "boot"; }
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds {
                outbound "direct" type="direct"
                outbound "jump" type="ssh" {
                    server host="ssh.example.com" port=2222
                    user "alice"
                    private-key-file "/etc/nexus/id_ed25519"
                    host-key-sha256 "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
                    cipher "chacha20-poly1305@openssh.com"
                    keepalive-interval-ms 15000
                    max-sessions 8
                    domain-resolver "boot"
                    detour "direct"
                }
                outbound "pool" type="selector" { member "jump"; selected "jump"; }
            }
            routing { final "pool"; }
        )";
        constexpr std::string_view marker = "/etc/nexus/id_ed25519";
        document.replace(document.find(marker), marker.size(), file);
        auto ok = config::parse_kdl(document);
        expect(ok && ok->tcp_proxy_outbounds.size() == 1, "150B: parse valid SSH KDL");
        if (ok && ok->tcp_proxy_outbounds.size() == 1) {
            auto const& out = ok->tcp_proxy_outbounds.front().config;
            expect(out.plugin && ssh_field(*out.plugin, "user", "alice") &&
                   out.port == 2222 && out.bootstrap_index == 0 && out.detour_index == 0,
                   "150B: preserve SSH options and resolve the carrier");
        }
        auto loaded = load(document);
        expect(loaded && (*loaded)->multiplex && (*loaded)->limits.max_sessions == 8 &&
               (*loaded)->limits.max_streams == ssh::max_channels,
               loaded ? "150B: SSH configured pool limits" : loaded.error());

        expect(!load(R"(
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds { outbound "jump" type="ssh" { server host="127.0.0.1" port=22; user "a"; password-file "/tmp/p"; }; }
            routing { final "jump"; }
        )").has_value(), "150B: reject missing host-key-sha256");

        expect(!load(R"(
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds { outbound "jump" type="ssh" { server host="127.0.0.1" port=22; user "a"; host-key-sha256 "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"; }; }
            routing { final "jump"; }
        )").has_value(), "150B: reject ssh outbound without password-file or private-key-file");

        expect(!load(R"(
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds { outbound "jump" type="ssh" { server host="127.0.0.1" port=22; user "a"; password-file "rel/pw"; host-key-sha256 "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"; }; }
            routing { final "jump"; }
        )").has_value(), "150B: reject relative password-file");

        expect(!load(R"(
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds { outbound "jump" type="ssh" { server host="127.0.0.1" port=22; user "a"; password-file "/tmp/p"; cipher "aes256-ctr"; host-key-sha256 "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"; }; }
            routing { final "jump"; }
        )").has_value(), "150B: reject legacy non-AEAD cipher");

        expect(!load(R"(
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds { outbound "jump" type="ssh" { server host="127.0.0.1" port=22; user "a"; password-file "/tmp/p"; host-key-sha256 "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"; }; }
            routing { rule domain="example.com" network="udp" action="jump"; final "jump"; }
        )").has_value(), "150B: reject explicit UDP rule pointing to TCP-only ssh outbound");

        // Wave 8: SSH randomized banner, passphrase-file & client-version KDL, unbounded optimistic-cache-seconds,
        // VLESS per-user flow, REALITY+WS/gRPC combos, http-clients default max-redirects=10, and split TCP/UDP url-test!
        auto banner = ssh::client_banner(ssh_test::services());
        expect(banner.starts_with("SSH-2.0-OpenSSH_"), "Wave8: randomized OpenSSH client banner");
        auto ssh_ext = config::parse_kdl(R"(
            inbounds { inbound "local" type="socks5" { listen host="127.0.0.1" port=1080; authentication "none"; }; }
            outbounds {
                outbound "direct" type="direct"
                outbound "jump" type="ssh" {
                    server host="127.0.0.1" port=22
                    user "a"
                    private-key-file "/tmp/id_rsa"
                    private-key-passphrase-file "/tmp/id_rsa.pass"
                    client-version "SSH-2.0-OpenSSH_9.6"
                    host-key-sha256 "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU"
                }
                outbound "auto" type="url-test" {
                    member "jump"
                    member "direct"
                    probe-url "https://www.gstatic.com/generate_204"
                }
            }
            dns {
                servers { server "up" type="udp" host="127.0.0.1" port=5353; }
                final "up"
                optimistic-cache-seconds 10000000
            }
            http-clients { hc { outbound "direct"; domain-resolver "up"; ca-file "/etc/ssl/certs/ca-certificates.crt"; }; }
            routing { final "auto"; }
        )");
        expect(ssh_ext.has_value(), ssh_ext ? "" : ("Wave8 KDL failed: " + ssh_ext.error()));
        if (ssh_ext) {
            expect(ssh_ext->tcp_proxy_outbounds.size() == 1 && ssh_ext->tcp_proxy_outbounds[0].config.plugin &&
                   ssh_field(*ssh_ext->tcp_proxy_outbounds[0].config.plugin, "private-key-passphrase-file", "/tmp/id_rsa.pass") &&
                   ssh_field(*ssh_ext->tcp_proxy_outbounds[0].config.plugin, "client-version", "SSH-2.0-OpenSSH_9.6"),
                   "Wave8: SSH fields preserved for trusted plugin configuration");
            expect(ssh_ext->dns && ssh_ext->dns->optimistic_cache_seconds == 10000000u, "Wave8: >30d optimistic-cache accepted");
            expect(ssh_ext->http_clients.size() == 1 && ssh_ext->http_clients[0].max_redirects == 10u,
                   "Wave8: http-clients default max-redirects=10");
            expect(ssh_ext->selectors.size() == 1 && ssh_ext->selectors[0].selected == "jump" &&
                   ssh_ext->selectors[0].selected_udp == "direct" && ssh_ext->selectors[0].uses_split_udp,
                   "Wave8: url-test split TCP(jump)/UDP(direct) selection");
            auto dist = config::outbound_distribution(*ssh_ext);
            auto idx = config::distributed_outbound_index(*ssh_ext, "auto");
            expect(dist && idx && dist->choose(*idx, "example.com", false) != dist->choose(*idx, "example.com", true),
                   "Wave8: OutboundDistribution routes TCP and UDP to distinct leaves");
        }
    }

    auto test_os_fs_primitives() -> void {
        expect(platform::normalize_windows_pipe_name("nexus-control") == "\\\\.\\pipe\\nexus-control",
            "150C: normalize bare pipe name");
        expect(platform::normalize_windows_pipe_name("\\\\.\\PIPE\\NexusCtrl") == "\\\\.\\pipe\\NexusCtrl",
            "150C: normalize prefixed pipe name");
        expect(!platform::normalize_windows_pipe_name("\\\\remote\\pipe\\bad").has_value() &&
               !platform::normalize_windows_pipe_name("bad/slash").has_value() &&
               !platform::normalize_windows_pipe_name("..").has_value() &&
               !platform::normalize_windows_pipe_name("").has_value(),
            "150C: reject unsafe/remote pipe names");

        auto dir = std::filesystem::temp_directory_path() / std::format("nexus-ssh-osfs-{}-{}",
            std::chrono::steady_clock::now().time_since_epoch().count(), std::random_device{}());
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir);
        auto p1 = dir / "stage.tmp";
        auto p2 = dir / "final.dat";
        auto sl = dir / "sym.lnk";
        { std::ofstream f1(p1); f1 << "new-data"; }
        { std::ofstream f2(p2); f2 << "old"; }
        std::filesystem::create_symlink(p2, sl);

        auto r_reg = platform::is_reparse_or_symlink(p1);
        auto r_sym = platform::is_reparse_or_symlink(sl);
        auto r_miss = platform::is_reparse_or_symlink(dir / "missing");
        expect(r_reg && !*r_reg && r_sym && *r_sym && r_miss && !*r_miss, "150C: symlink detection");

        expect(!platform::atomic_replace_path(p1, p2), "150C: atomic_replace_path");
        std::string content;
        { std::ifstream in(p2); std::getline(in, content); }
        expect(content == "new-data", "150C: replaced file content matches");
        expect(platform::sync_native_handle(static_cast<std::uintptr_t>(-1)) < 0, "150C: invalid handle returns -1");
        std::filesystem::remove_all(dir, ec);
    }
}

auto main() -> int {
    test_wire_and_pins();
    test_crypto_ciphers_and_keys();
    test_kdl_ssh_outbound();
    test_os_fs_primitives();
    if (failures) {
        std::cerr << "ssh-wire-crypto-fs-unit FAILED (" << failures << " checks)\n";
        return 1;
    }
    std::cout << "ssh-wire-crypto-fs-unit: ALL PASSED\n";
    return 0;
}
