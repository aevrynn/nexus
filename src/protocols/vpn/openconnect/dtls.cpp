module openconnect.dtls;
import std;
import crypto;

namespace openconnect {
    namespace {
        constexpr std::uint8_t kCtChangeCipherSpec = 20;
        constexpr std::uint8_t kCtHandshake = 22;
        constexpr std::uint8_t kHsClientHello = 1;
        constexpr std::uint8_t kHsServerHello = 2;
        constexpr std::uint8_t kHsFinished = 20;
        constexpr std::uint16_t kDtls12WireVer = 0xfefdu;

        auto append_be16(std::vector<std::uint8_t>& out, std::uint16_t v) -> void {
            out.push_back(static_cast<std::uint8_t>(v >> 8)); out.push_back(static_cast<std::uint8_t>(v));
        }
        auto append_be24(std::vector<std::uint8_t>& out, std::uint32_t v) -> void {
            out.push_back(static_cast<std::uint8_t>(v >> 16)); out.push_back(static_cast<std::uint8_t>(v >> 8)); out.push_back(static_cast<std::uint8_t>(v));
        }
        auto append_be48(std::vector<std::uint8_t>& out, std::uint64_t v) -> void {
            for (int shift = 40; shift >= 0; shift -= 8) out.push_back(static_cast<std::uint8_t>(v >> shift));
        }
        auto read_be16(std::span<std::uint8_t const> s, std::size_t off) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t(s[off]) << 8) | s[off + 1]);
        }
        auto to_aead(DtlsCipher c) noexcept -> crypto::Aead {
            if (c == DtlsCipher::aes_128_gcm) return crypto::Aead::aes_128_gcm;
            if (c == DtlsCipher::chacha20_poly1305) return crypto::Aead::chacha20_poly1305;
            return crypto::Aead::aes_256_gcm;
        }
        auto key_length(DtlsCipher c) noexcept -> std::size_t { return c == DtlsCipher::aes_128_gcm ? 16u : 32u; }
        auto hash_for(DtlsCipher c) noexcept -> crypto::Hash { return c == DtlsCipher::aes_256_gcm ? crypto::Hash::sha384 : crypto::Hash::sha256; }
        auto cipher_suite_id(DtlsCipher c) noexcept -> std::uint16_t {
            if (c == DtlsCipher::aes_128_gcm) return 0xc02fu;
            if (c == DtlsCipher::chacha20_poly1305) return 0xcca8u;
            return 0xc030u;
        }

        auto tls12_prf(crypto::Hash hash, std::span<std::uint8_t const> secret,
                       std::string_view label, std::span<std::uint8_t const> seed,
                       std::size_t length) -> std::expected<crypto::Bytes, std::string> {
            crypto::Bytes input(label.begin(), label.end());
            input.insert(input.end(), seed.begin(), seed.end());
            auto a = crypto::hmac(hash, secret, input);
            if (!a) return std::unexpected("DTLS 1.2 PRF HMAC failed");
            crypto::Bytes out, buf; out.reserve(length);
            struct Wipe { crypto::Bytes& a_ref; crypto::Bytes& b_ref; ~Wipe() { crypto::cleanse(a_ref); crypto::cleanse(b_ref); } } wipe{*a, buf};
            while (out.size() < length) {
                buf.clear(); buf.insert(buf.end(), a->begin(), a->end()); buf.insert(buf.end(), input.begin(), input.end());
                auto block = crypto::hmac(hash, secret, buf);
                if (!block) return std::unexpected("DTLS 1.2 PRF expand failed");
                auto take = std::min(block->size(), length - out.size());
                out.insert(out.end(), block->begin(), block->begin() + static_cast<std::ptrdiff_t>(take));
                crypto::cleanse(*block);
                if (out.size() < length) {
                    auto next_a = crypto::hmac(hash, secret, *a);
                    if (!next_a) return std::unexpected("DTLS 1.2 PRF iterate failed");
                    crypto::cleanse(*a); *a = std::move(*next_a);
                }
            }
            return out;
        }

        auto build_dtls_plaintext_record(std::uint8_t content_type, std::uint16_t wire_ver,
                                         std::uint16_t epoch, std::uint64_t seq,
                                         std::span<std::uint8_t const> payload) -> std::vector<std::uint8_t> {
            std::vector<std::uint8_t> out; out.reserve(13 + payload.size());
            out.push_back(content_type); append_be16(out, wire_ver); append_be16(out, epoch); append_be48(out, seq);
            append_be16(out, static_cast<std::uint16_t>(payload.size()));
            out.insert(out.end(), payload.begin(), payload.end());
            return out;
        }

        auto build_dtls_handshake_msg(std::uint8_t msg_type, std::uint16_t msg_seq,
                                      std::span<std::uint8_t const> body) -> std::vector<std::uint8_t> {
            std::vector<std::uint8_t> out; out.reserve(12 + body.size());
            out.push_back(msg_type); append_be24(out, static_cast<std::uint32_t>(body.size()));
            append_be16(out, msg_seq); append_be24(out, 0); append_be24(out, static_cast<std::uint32_t>(body.size()));
            out.insert(out.end(), body.begin(), body.end());
            return out;
        }

        auto split_dtls12_records(std::span<std::uint8_t const> datagram)
            -> std::expected<std::vector<std::span<std::uint8_t const>>, std::string> {
            if (datagram.empty()) return std::unexpected("empty DTLS datagram");
            std::vector<std::span<std::uint8_t const>> records;
            std::size_t off = 0;
            while (off < datagram.size()) {
                if (datagram.size() - off < 13u) return std::unexpected("truncated DTLS 1.2 record header");
                if (read_be16(datagram, off + 1) != kDtls12WireVer)
                    return std::unexpected("invalid DTLS 1.2 record version");
                auto flen = read_be16(datagram, off + 11);
                if (datagram.size() - off < 13u + flen) return std::unexpected("truncated DTLS 1.2 record body");
                records.push_back(datagram.subspan(off, 13u + flen));
                off += 13u + flen;
            }
            return records;
        }
    }

    DtlsTransport::~DtlsTransport() { reset(); }

    auto DtlsTransport::reset() noexcept -> void {
        crypto::cleanse(master_secret_);
        crypto::cleanse(tx_key_); crypto::cleanse(rx_key_);
        crypto::cleanse(tx_iv_); crypto::cleanse(rx_iv_);
        crypto::cleanse(server_verify_data_);
        tx_aead_.clear(); rx_aead_.clear();
        tx_key_.clear(); rx_key_.clear(); tx_iv_.clear(); rx_iv_.clear();
        handshake_transcript_.clear(); session_id_.clear(); client_hello_hs_len_ = 0;
        last_flight_.clear(); peer_finished_record_.clear(); server_verify_data_.clear();
        tx_epoch_ = rx_epoch_ = 0; tx_seq_ = 0;
        rx_replay_.reset(); keys_ready_ = false; state_ = DtlsState::idle;
    }

    auto DtlsTransport::init(DtlsConfig const& config) -> std::expected<void, std::string> {
        reset();
        if (config.version != DtlsVersion::dtls1_2)
            return std::unexpected("unsupported DTLS version (DTLS 1.2 only)");
        if (config.session_id.empty() || config.session_id.size() > 32)
            return std::unexpected("invalid DTLS session ID length");
        version_ = DtlsVersion::dtls1_2; cipher_ = config.cipher; server_role_ = config.server_role;
        mtu_ = std::clamp<std::uint16_t>(config.mtu, 576, 9000);
        session_id_ = config.session_id; master_secret_ = config.master_secret;
        return {};
    }

    auto DtlsTransport::derive_traffic_keys() -> std::expected<void, std::string> {
        auto klen = key_length(cipher_); auto hash = hash_for(cipher_);
        std::size_t iv_len = (cipher_ == DtlsCipher::chacha20_poly1305) ? 12u : 4u;
        std::array<std::uint8_t, 64> seed{};
        std::ranges::copy(server_random_, seed.begin()); std::ranges::copy(client_random_, seed.begin() + 32);
        auto kb = tls12_prf(hash, master_secret_, "key expansion", seed, 2 * (klen + iv_len));
        if (!kb) return std::unexpected(kb.error());
        struct Wipe { crypto::Bytes& b; ~Wipe() { crypto::cleanse(b); } } wipe{*kb};
        auto c_key = std::span<std::uint8_t const>(*kb).subspan(0, klen);
        auto s_key = std::span<std::uint8_t const>(*kb).subspan(klen, klen);
        auto c_iv = std::span<std::uint8_t const>(*kb).subspan(2 * klen, iv_len);
        auto s_iv = std::span<std::uint8_t const>(*kb).subspan(2 * klen + iv_len, iv_len);
        tx_key_.assign(server_role_ ? s_key.begin() : c_key.begin(), server_role_ ? s_key.end() : c_key.end());
        rx_key_.assign(server_role_ ? c_key.begin() : s_key.begin(), server_role_ ? c_key.end() : s_key.end());
        tx_iv_.assign(server_role_ ? s_iv.begin() : c_iv.begin(), server_role_ ? s_iv.end() : c_iv.end());
        rx_iv_.assign(server_role_ ? c_iv.begin() : s_iv.begin(), server_role_ ? c_iv.end() : s_iv.end());
        if (!tx_aead_.reset(to_aead(cipher_), tx_key_) || !rx_aead_.reset(to_aead(cipher_), rx_key_)) {
            tx_aead_.clear(); rx_aead_.clear();
            return std::unexpected("DTLS 1.2 AEAD context init failed");
        }
        keys_ready_ = true;
        return {};
    }

    auto DtlsTransport::compute_verify_data(bool for_server) const
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        auto hash = hash_for(cipher_);
        auto th = crypto::digest(hash, handshake_transcript_);
        if (!th) return std::unexpected("DTLS transcript hash failed");
        return tls12_prf(hash, master_secret_, for_server ? "server finished" : "client finished", *th, 12);
    }

    auto DtlsTransport::build_client_hello() -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (server_role_ || state_ != DtlsState::idle) return std::unexpected("DTLS ClientHello invalid state");
        if (!crypto::random_bytes(client_random_)) return std::unexpected("DTLS RNG failure");
        std::vector<std::uint8_t> body;
        append_be16(body, kDtls12WireVer);
        body.insert(body.end(), client_random_.begin(), client_random_.end());
        body.push_back(static_cast<std::uint8_t>(session_id_.size()));
        body.insert(body.end(), session_id_.begin(), session_id_.end());
        body.push_back(0); // empty cookie
        append_be16(body, 2); append_be16(body, cipher_suite_id(cipher_));
        body.push_back(1); body.push_back(0);
        detail::append_supported_versions_ch(body, version_);
        auto hs = build_dtls_handshake_msg(kHsClientHello, 0, body);
        handshake_transcript_.assign(hs.begin(), hs.end());
        client_hello_hs_len_ = handshake_transcript_.size();
        state_ = DtlsState::client_hello_sent;
        return build_dtls_plaintext_record(kCtHandshake, kDtls12WireVer, 0, tx_seq_++, hs);
    }

    auto DtlsTransport::on_handshake_datagram(std::span<std::uint8_t const> datagram)
        -> std::expected<std::vector<std::vector<std::uint8_t>>, std::string> {
        auto parsed_recs = split_dtls12_records(datagram);
        if (!parsed_recs) return std::unexpected(parsed_recs.error());
        auto const& records = *parsed_recs;
        auto const expected_cs = cipher_suite_id(cipher_);

        struct TxRollback {
            DtlsTransport& t;
            DtlsState state;
            std::array<std::uint8_t, 32> client_random, server_random;
            std::vector<std::uint8_t> transcript, tx_key, rx_key, tx_iv, rx_iv, peer_fin, srv_vd;
            std::vector<std::vector<std::uint8_t>> last_flight;
            std::uint16_t tx_epoch, rx_epoch;
            std::uint64_t tx_seq;
            DtlsReplayWindow rx_replay;
            bool keys_ready, committed = false;

            explicit TxRollback(DtlsTransport& dt)
                : t(dt), state(dt.state_), client_random(dt.client_random_), server_random(dt.server_random_),
                  transcript(dt.handshake_transcript_), tx_key(dt.tx_key_), rx_key(dt.rx_key_),
                  tx_iv(dt.tx_iv_), rx_iv(dt.rx_iv_), peer_fin(dt.peer_finished_record_),
                  srv_vd(dt.server_verify_data_), last_flight(dt.last_flight_),
                  tx_epoch(dt.tx_epoch_), rx_epoch(dt.rx_epoch_), tx_seq(dt.tx_seq_),
                  rx_replay(dt.rx_replay_), keys_ready(dt.keys_ready_) {}
            ~TxRollback() {
                if (!committed) {
                    crypto::cleanse(t.tx_key_); crypto::cleanse(t.rx_key_);
                    crypto::cleanse(t.tx_iv_); crypto::cleanse(t.rx_iv_); crypto::cleanse(t.server_verify_data_);
                    t.state_ = state; t.client_random_ = client_random; t.server_random_ = server_random;
                    t.handshake_transcript_ = std::move(transcript);
                    t.tx_key_ = std::move(tx_key); t.rx_key_ = std::move(rx_key);
                    t.tx_iv_ = std::move(tx_iv); t.rx_iv_ = std::move(rx_iv);
                    t.peer_finished_record_ = std::move(peer_fin); t.server_verify_data_ = std::move(srv_vd);
                    t.last_flight_ = std::move(last_flight);
                    t.tx_epoch_ = tx_epoch; t.rx_epoch_ = rx_epoch; t.tx_seq_ = tx_seq;
                    t.rx_replay_ = rx_replay; t.keys_ready_ = keys_ready;
                    if (t.keys_ready_) { (void)t.tx_aead_.reset(to_aead(t.cipher_), t.tx_key_); (void)t.rx_aead_.reset(to_aead(t.cipher_), t.rx_key_); }
                    else { t.tx_aead_.clear(); t.rx_aead_.clear(); }
                } else {
                    crypto::cleanse(tx_key); crypto::cleanse(rx_key);
                    crypto::cleanse(tx_iv); crypto::cleanse(rx_iv); crypto::cleanse(srv_vd);
                }
            }
        } tx{*this};

        std::vector<std::vector<std::uint8_t>> replies;
        if (server_role_) {
            for (std::size_t idx = 0; idx < records.size(); ++idx) {
                auto rec = records[idx];
                if (state_ == DtlsState::idle) {
                    if (rec[0] != kCtHandshake || read_be16(rec, 3) != 0)
                        return std::unexpected("expected DTLS ClientHello");
                    auto hs = rec.subspan(13);
                    if (hs.size() < 12 + 35 || hs[0] != kHsClientHello) return std::unexpected("invalid DTLS ClientHello");
                    auto body = hs.subspan(12); auto sid_len = body[34];
                    if (body.size() < 35u + sid_len || sid_len != session_id_.size() ||
                        !crypto::constant_time_equal(body.subspan(35, sid_len), session_id_))
                        return std::unexpected("DTLS session ID mismatch");
                    if (auto vok = detail::validate_client_hello_version(body, 35u + sid_len, version_, expected_cs); !vok)
                        return std::unexpected(vok.error());
                    std::copy_n(body.begin() + 2, 32, client_random_.begin());
                    handshake_transcript_.assign(hs.begin(), hs.end());
                    if (!crypto::random_bytes(server_random_)) return std::unexpected("DTLS RNG failure");

                    std::vector<std::uint8_t> sh_body;
                    append_be16(sh_body, kDtls12WireVer);
                    sh_body.insert(sh_body.end(), server_random_.begin(), server_random_.end());
                    sh_body.push_back(static_cast<std::uint8_t>(session_id_.size()));
                    sh_body.insert(sh_body.end(), session_id_.begin(), session_id_.end());
                    append_be16(sh_body, expected_cs); sh_body.push_back(0);
                    detail::append_supported_versions_sh(sh_body, version_);
                    auto sh = build_dtls_handshake_msg(kHsServerHello, 0, sh_body);
                    handshake_transcript_.insert(handshake_transcript_.end(), sh.begin(), sh.end());
                    replies.push_back(build_dtls_plaintext_record(kCtHandshake, kDtls12WireVer, 0, tx_seq_++, sh));

                    if (auto derived = derive_traffic_keys(); !derived) return std::unexpected(derived.error());
                    std::array<std::uint8_t, 1> ccs{1};
                    replies.push_back(build_dtls_plaintext_record(kCtChangeCipherSpec, kDtls12WireVer, 0, tx_seq_++, ccs));
                    tx_epoch_ = 1; rx_epoch_ = 1; tx_seq_ = 0; rx_replay_.reset();
                    auto sfin_vd = compute_verify_data(true);
                    if (!sfin_vd) return std::unexpected(sfin_vd.error());
                    auto sfin = build_dtls_handshake_msg(kHsFinished, 1, *sfin_vd);
                    auto sfin_rec = seal_record(kCtHandshake, sfin);
                    if (!sfin_rec) return std::unexpected(sfin_rec.error());
                    handshake_transcript_.insert(handshake_transcript_.end(), sfin.begin(), sfin.end());
                    replies.push_back(std::move(*sfin_rec));
                    last_flight_ = replies;
                    state_ = DtlsState::server_hello_sent;
                } else if (state_ == DtlsState::server_hello_sent) {
                    if (rec[0] == kCtHandshake && read_be16(rec, 3) == 0) {
                        auto hs = rec.subspan(13);
                        if (records.size() == 1 && hs.size() >= 12u + 35u + session_id_.size() && hs[0] == kHsClientHello &&
                            crypto::constant_time_equal(hs.subspan(14, 32), client_random_) &&
                            hs[12 + 34] == session_id_.size() &&
                            crypto::constant_time_equal(hs.subspan(12 + 35, session_id_.size()), session_id_) &&
                            !last_flight_.empty()) {
                            tx.committed = true; return last_flight_;
                        }
                        return std::unexpected("unexpected plaintext DTLS handshake record");
                    }
                    if (rec[0] == kCtChangeCipherSpec) {
                        if (read_be16(rec, 3) != 0 || rec.size() != 14u || rec[13] != 1u)
                            return std::unexpected("invalid DTLS ChangeCipherSpec");
                        continue;
                    }
                    if (idx + 1 != records.size())
                        return std::unexpected("unexpected trailing DTLS record after Client Finished");
                    auto opened = open_record(rec);
                    if (!opened || opened->first != kCtHandshake || opened->second.size() < 12 || opened->second[0] != kHsFinished)
                        return std::unexpected("invalid DTLS Client Finished");
                    auto expected_cfin = compute_verify_data(false);
                    if (!expected_cfin) return std::unexpected(expected_cfin.error());
                    if (!crypto::constant_time_equal(std::span<std::uint8_t const>(opened->second).subspan(12), *expected_cfin))
                        return std::unexpected("DTLS Client Finished verification failed");
                    last_flight_.clear();
                    state_ = DtlsState::established;
                } else {
                    return std::unexpected("unexpected DTLS handshake datagram for current state");
                }
            }
            tx.committed = true;
            return replies;
        }

        if (state_ == DtlsState::established) {
            if (last_flight_.empty()) return std::unexpected("unexpected DTLS handshake datagram for current state");
            bool saw_server_finished = false;
            for (std::size_t idx = 0; idx < records.size(); ++idx) {
                auto rec = records[idx];
                if (rec[0] == kCtChangeCipherSpec) {
                    if (read_be16(rec, 3) != 0 || rec.size() != 14u || rec[13] != 1u)
                        return std::unexpected("invalid DTLS ChangeCipherSpec");
                    continue;
                }
                if (rec[0] == kCtHandshake && read_be16(rec, 3) == 0) {
                    auto hs = rec.subspan(13);
                    if (hs.size() >= 12 + 35 && hs[0] == kHsServerHello &&
                        crypto::constant_time_equal(hs.subspan(14, 32), server_random_))
                        continue;
                    return std::unexpected("unexpected plaintext DTLS handshake record");
                }
                if (idx + 1 != records.size())
                    return std::unexpected("unexpected trailing DTLS record after Server Finished");
                if (!peer_finished_record_.empty() && rec.size() == peer_finished_record_.size() &&
                    crypto::constant_time_equal(rec, peer_finished_record_)) {
                    saw_server_finished = true; continue;
                }
                auto opened = open_record(rec);
                if (!opened || opened->first != kCtHandshake || opened->second.size() < 12 || opened->second[0] != kHsFinished ||
                    !crypto::constant_time_equal(std::span<std::uint8_t const>(opened->second).subspan(12), server_verify_data_))
                    return std::unexpected("invalid retransmitted DTLS Server Finished");
                saw_server_finished = true;
            }
            if (!saw_server_finished) return std::unexpected("retransmitted server flight missing Finished");
            tx.committed = true;
            return last_flight_;
        }

        if (state_ != DtlsState::client_hello_sent)
            return std::unexpected("unexpected DTLS handshake datagram for current state");

        auto apply_server_hello = [&](std::span<std::uint8_t const> rec) -> std::expected<void, std::string> {
            auto hs = rec.subspan(13);
            if (hs.size() < 12 + 35 || hs[0] != kHsServerHello) return std::unexpected("invalid DTLS ServerHello");
            auto body = hs.subspan(12); auto sid_len = body[34];
            if (body.size() < 35u + sid_len || sid_len != session_id_.size() ||
                !crypto::constant_time_equal(body.subspan(35, sid_len), session_id_))
                return std::unexpected("DTLS ServerHello session ID mismatch");
            if (auto vok = detail::validate_server_hello_version(body, 35u + sid_len, version_, expected_cs); !vok)
                return std::unexpected(vok.error());
            if (keys_ready_ && crypto::constant_time_equal(body.subspan(2, 32), server_random_)) return {};
            handshake_transcript_.resize(client_hello_hs_len_);
            std::copy_n(body.begin() + 2, 32, server_random_.begin());
            handshake_transcript_.insert(handshake_transcript_.end(), hs.begin(), hs.end());
            if (auto derived = derive_traffic_keys(); !derived) return std::unexpected(derived.error());
            rx_epoch_ = 1; rx_replay_.reset();
            return {};
        };

        for (std::size_t idx = 0; idx < records.size(); ++idx) {
            auto rec = records[idx];
            if (!keys_ready_) {
                if (rec[0] != kCtHandshake || read_be16(rec, 3) != 0)
                    return std::unexpected("expected DTLS ServerHello");
                if (auto ok = apply_server_hello(rec); !ok) return std::unexpected(ok.error());
                continue;
            }
            if (rec[0] == kCtChangeCipherSpec) {
                if (read_be16(rec, 3) != 0 || rec.size() != 14u || rec[13] != 1u)
                    return std::unexpected("invalid DTLS ChangeCipherSpec");
                continue;
            }
            if (rec[0] == kCtHandshake && read_be16(rec, 3) == 0) {
                if (auto ok = apply_server_hello(rec); !ok) return std::unexpected(ok.error());
                continue;
            }
            if (idx + 1 != records.size())
                return std::unexpected("unexpected trailing DTLS record after Server Finished");
            auto opened = open_record(rec);
            if (!opened || opened->first != kCtHandshake || opened->second.size() < 12 || opened->second[0] != kHsFinished)
                return std::unexpected("invalid DTLS Server Finished");
            auto expected_sfin = compute_verify_data(true);
            if (!expected_sfin) return std::unexpected(expected_sfin.error());
            if (!crypto::constant_time_equal(std::span<std::uint8_t const>(opened->second).subspan(12), *expected_sfin))
                return std::unexpected("DTLS Server Finished verification failed");
            server_verify_data_ = *expected_sfin;
            peer_finished_record_.assign(rec.begin(), rec.end());
            handshake_transcript_.insert(handshake_transcript_.end(), opened->second.begin(), opened->second.end());
            std::array<std::uint8_t, 1> ccs{1};
            replies.push_back(build_dtls_plaintext_record(kCtChangeCipherSpec, kDtls12WireVer, 0, tx_seq_++, ccs));
            tx_epoch_ = 1; tx_seq_ = 0;
            auto cfin_vd = compute_verify_data(false);
            if (!cfin_vd) return std::unexpected(cfin_vd.error());
            auto cfin = build_dtls_handshake_msg(kHsFinished, 1, *cfin_vd);
            auto cfin_rec = seal_record(kCtHandshake, cfin);
            if (!cfin_rec) return std::unexpected(cfin_rec.error());
            replies.push_back(std::move(*cfin_rec));
            last_flight_ = replies;
            state_ = DtlsState::established;
        }
        tx.committed = true;
        return replies;
    }
}
