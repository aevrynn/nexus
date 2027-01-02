import std;
import crypto;
import crypto.mldsa;
import encoding.base64;
import reality.auth;
import reality.client;
import reality.server_auth;
import reality.server_credential;
import reality.server_profile;
import tls.certificate_verify;
import tls.client_session_handshake;
import tls.hello_config;
import tls.server_credential;
import tls.server_handshake_io;

namespace {
    auto hex_encode(std::span<std::uint8_t const> bytes) -> std::string {
        static constexpr char kHex[] = "0123456789abcdef";
        std::string out;
        out.reserve(bytes.size() * 2);
        for (auto b : bytes) {
            out.push_back(kHex[b >> 4]);
            out.push_back(kHex[b & 0x0f]);
        }
        return out;
    }

    auto write_private_temp(std::filesystem::path const& path, std::string_view content) -> bool {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out) return false;
        out.write(content.data(), static_cast<std::streamsize>(content.size()));
        out.close();
        std::error_code ec;
        std::filesystem::permissions(path,
            std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
            std::filesystem::perm_options::replace, ec);
        return !ec;
    }

    auto run_handshake(tls::ClientSessionHandshake& client, tls::ServerHandshakeIo& server,
        std::uint64_t now) -> bool {
        auto initial = client.initial_record();
        if (!initial) return false;
        if (!client.sent()) return false;

        // Feed ClientHello to server.
        std::size_t off = 0;
        while (off < initial->size()) {
            auto fed = server.feed(std::span(*initial).subspan(off), now);
            if (!fed) return false;
            if (!fed->consumed) break;
            off += fed->consumed;
        }
        if (off != initial->size()) return false;

        // Drain server flight (ServerHello + encrypted flight) into client.
        crypto::Bytes server_flight;
        while (!server.pending_output().empty()) {
            auto chunk = server.pending_output();
            server_flight.insert(server_flight.end(), chunk.begin(), chunk.end());
            if (!server.written(chunk.size(), now)) return false;
        }
        if (server_flight.empty()) return false;

        off = 0;
        crypto::Bytes client_finished;
        while (off < server_flight.size()) {
            auto fed = client.feed(std::span(server_flight).subspan(off));
            if (!fed) return false;
            if (fed->outbound) {
                client_finished.insert(client_finished.end(), fed->outbound->begin(), fed->outbound->end());
                if (!client.sent()) return false;
            }
            if (!fed->consumed) break;
            off += fed->consumed;
        }
        if (!client.complete() || client_finished.empty()) return false;

        // Feed client Finished into server.
        off = 0;
        while (off < client_finished.size()) {
            auto fed = server.feed(std::span(client_finished).subspan(off), now);
            if (!fed) return false;
            if (!fed->consumed) break;
            off += fed->consumed;
        }
        return server.complete();
    }
}

auto main() -> int {
    // 1. Direct crypto.mldsa sign/verify + seed round-trip.
    auto kp = crypto::Mldsa65Private::generate();
    if (!kp) return 1;
    auto from_seed = crypto::Mldsa65Private::from_seed(kp->seed.view());
    if (!from_seed) return 2;
    auto derived_pub = from_seed->public_key();
    if (!derived_pub || *derived_pub != kp->public_key) return 3;
    auto verifier = crypto::Mldsa65Public::from_bytes(kp->public_key);
    if (!verifier) return 4;
    std::array<std::uint8_t, 64> msg{};
    for (std::size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<std::uint8_t>(i * 3 + 1);
    auto sig = from_seed->sign(msg);
    if (!sig || !verifier->verify(msg, *sig)) return 5;
    auto bad_sig = *sig;
    bad_sig[17] ^= 0x80;
    if (verifier->verify(msg, bad_sig)) return 6;

    // 2. End-to-end REALITY TLS 1.3 handshake with ML-DSA-65 ServerProfile <-> Client.
    std::array<std::uint8_t, 32> x_seed{};
    for (std::size_t i = 0; i < x_seed.size(); ++i) x_seed[i] = static_cast<std::uint8_t>(0x20 + i);
    auto srv_x = crypto::X25519Private::from_bytes(x_seed);
    if (!srv_x) return 7;
    auto srv_pub = srv_x->public_key();
    if (!srv_pub) return 8;

    auto tmp_dir = std::filesystem::temp_directory_path() / std::format("nexus_reality_mldsa65_test_{}_{}",
        std::chrono::steady_clock::now().time_since_epoch().count(), std::random_device{}());
    std::error_code ec;
    std::filesystem::create_directories(tmp_dir, ec);
    struct Cleanup {
        std::filesystem::path dir;
        ~Cleanup() { std::error_code e; std::filesystem::remove_all(dir, e); }
    } cleanup{tmp_dir};

    auto x_file = tmp_dir / "x25519.key";
    auto x_b64url_file = tmp_dir / "x25519_b64url.key";
    auto seed_file = tmp_dir / "mldsa65.seed";
    if (!write_private_temp(x_file, hex_encode(x_seed))) return 9;
    if (!write_private_temp(x_b64url_file, encoding::encode_base64url(x_seed, false))) return 9;
    if (!write_private_temp(seed_file, encoding::encode_base64url(kp->seed.view(), false))) return 10;

    std::array<std::string, 1> names{"example.com"};
    std::array<std::array<std::uint8_t, 8>, 1> short_ids{{{1, 2, 3, 4, 5, 6, 7, 8}}};
    auto profile_pq = reality::ServerProfile::load(
        x_file.string(), {}, {}, names, short_ids, 60, seed_file.string());
    if (!profile_pq) return 11;
    // Sing-box/Xray parity: Base64URL private key & default max_time_difference == 0 (no clock skew rejection).
    auto profile_b64url = reality::ServerProfile::load(
        x_b64url_file.string(), {}, {}, names, short_ids, 0, seed_file.string());
    if (!profile_b64url) return 11;
    auto profile_plain = reality::ServerProfile::load(
        x_file.string(), {}, {}, names, short_ids, 60);
    if (!profile_plain) return 12;

    auto verify_shared = std::make_shared<crypto::Mldsa65Public>(std::move(*verifier));
    auto other_kp = crypto::Mldsa65Private::generate();
    if (!other_kp) return 13;
    auto wrong_pub = crypto::Mldsa65Public::from_bytes(other_kp->public_key);
    if (!wrong_pub) return 14;
    auto wrong_shared = std::make_shared<crypto::Mldsa65Public>(std::move(*wrong_pub));

    constexpr std::uint64_t now_ms = 1000000;
    constexpr std::uint64_t deadline_ms = now_ms + 30000;
    constexpr std::uint32_t ts_sec = 1000;

    auto run_pair = [&](reality::ServerProfile const& srv_profile,
                        std::shared_ptr<crypto::Mldsa65Public const> cli_verify,
                        std::uint32_t ts, std::uint32_t srv_ts = 0) -> bool {
        if (srv_ts == 0) srv_ts = ts;
        std::array<std::string_view, 1> alpn{"h2"};
        std::array<std::uint16_t, 1> groups{0x001d};
        auto hello = tls::make_client_hello("example.com", alpn, groups);
        if (!hello) return false;
        reality::Identity id{{1, 8, 24}, ts, short_ids[0]};
        auto cli = reality::create_client_session(std::move(*hello), groups, *srv_pub, id, std::move(cli_verify));
        if (!cli) return false;
        auto init = cli->initial_record();
        if (!init || init->size() <= 5) return false;
        auto ch_raw = std::span(*init).subspan(5);
        auto auth = reality::authenticate_server_hello(ch_raw, srv_profile.private_key(), srv_profile.policy(), srv_ts);
        if (!auth) return false;
        auto srv = srv_profile.handshake(auth->key, now_ms, deadline_ms);
        if (!srv) return false;
        return run_handshake(*cli, *srv, now_ms);
    };

    // Case A: ML-DSA-65 server + matching ML-DSA-65 verify client -> MUST succeed.
    if (!run_pair(*profile_pq, verify_shared, ts_sec)) return 15;
    // Case A2: Base64URL private key profile with max_time_difference == 0 allows large clock skew,
    // while profile_pq (max_time_difference == 60) rejects the same skew.
    if (!run_pair(*profile_b64url, verify_shared, ts_sec, ts_sec + 86400)) return 15;
    if (run_pair(*profile_pq, verify_shared, ts_sec, ts_sec + 86400)) return 15;
    // Case B: ML-DSA-65 server + legacy client (no mldsa65-verify) -> MUST succeed (Xray compatibility).
    if (!run_pair(*profile_pq, nullptr, ts_sec + 1)) return 16;
    // Case C: ML-DSA-65 server + wrong ML-DSA-65 verify key -> MUST fail.
    if (run_pair(*profile_pq, wrong_shared, ts_sec + 2)) return 17;
    // Case D: Plain server (no ML-DSA-65) + client requiring ML-DSA-65 -> MUST fail.
    if (run_pair(*profile_plain, verify_shared, ts_sec + 3)) return 18;

    // Case E: Tampered ML-DSA-65 extension directly rejected by verify_certificate_mldsa65.
    auto tmpl = tls::ServerCredential::generate_ed25519_template("0.0", 3309);
    if (!tmpl) return 19;
    std::array<std::uint8_t, 32> random_bytes{};
    auto dummy_x = crypto::X25519Private::generate();
    if (!dummy_x) return 20;
    auto dummy_auth = reality::AuthKey::derive(*dummy_x, *srv_pub, random_bytes);
    if (!dummy_auth) return 21;
    std::array<std::uint8_t, 12> fake_ch{1, 0, 0, 8, 3, 3, 1, 2, 3, 4, 5, 6};
    std::array<std::uint8_t, 12> fake_sh{2, 0, 0, 8, 3, 3, 7, 8, 9, 10, 11, 12};
    auto signed_cred = reality::make_server_credential_mldsa65(*dummy_auth, *from_seed, *tmpl, fake_ch, fake_sh);
    if (!signed_cred) return 22;
    if (!dummy_auth->verify_certificate_mldsa65(signed_cred->certificate(), *verify_shared, fake_ch, fake_sh)) return 23;
    auto wrong_sh = fake_sh;
    wrong_sh.back() ^= 1;
    if (dummy_auth->verify_certificate_mldsa65(signed_cred->certificate(), *verify_shared, fake_ch, wrong_sh)) return 24;

    std::println("REALITY ML-DSA-65 authentication & handshake tests passed");
    return 0;
}
