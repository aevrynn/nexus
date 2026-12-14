module openconnect.dtls;
import std;
import crypto;

namespace openconnect {
    auto DtlsReplayWindow::check_and_record(std::uint64_t seq) noexcept -> bool {
        if (!initialized_) {
            initialized_ = true;
            highest_ = seq;
            bitmap_ = 1;
            return true;
        }
        if (seq > highest_) {
            auto shift = seq - highest_;
            bitmap_ = (shift >= 64) ? std::uint64_t{1} : ((bitmap_ << shift) | std::uint64_t{1});
            highest_ = seq;
            return true;
        }
        auto delta = highest_ - seq;
        if (delta >= 64) return false;
        std::uint64_t bit = std::uint64_t{1} << delta;
        if (bitmap_ & bit) return false;
        bitmap_ |= bit;
        return true;
    }

    // RFC 9147 Section 4.2.2: reconstruct full 48-bit sequence number from 16-bit wire value.
    auto DtlsReplayWindow::reconstruct_seq16(std::uint16_t seq16) const noexcept -> std::uint64_t {
        if (!initialized_) return seq16;
        std::uint64_t expected = highest_ + 1;
        std::uint64_t win = std::uint64_t{1} << 16;
        std::uint64_t half = win >> 1;
        std::uint64_t candidate = (expected & ~(win - 1)) | seq16;
        if (candidate + half <= expected && candidate + win < (std::uint64_t{1} << 48)) {
            candidate += win;
        } else if (candidate > expected + half && candidate >= win) {
            candidate -= win;
        }
        return candidate;
    }

    DtlsFallbackController::DtlsFallbackController(std::uint64_t handshake_timeout_ms,
                                                   std::uint64_t dpd_interval_ms,
                                                   std::uint32_t max_missed_dpd,
                                                   std::uint32_t max_consecutive_errors) noexcept
        : handshake_timeout_ms_(handshake_timeout_ms),
          dpd_interval_ms_(dpd_interval_ms),
          max_missed_dpd_(max_missed_dpd),
          max_consecutive_errors_(max_consecutive_errors) {}

    auto DtlsFallbackController::begin_handshake(std::uint64_t now_ms) noexcept -> void {
        handshake_start_ms_ = now_ms;
        last_rx_ms_ = now_ms;
        last_dpd_tx_ms_ = now_ms;
        missed_dpd_ = 0;
        consecutive_errors_ = 0;
        active_ = true;
        established_ = false;
        reason_ = FallbackReason::none;
    }

    auto DtlsFallbackController::on_established(std::uint64_t now_ms) noexcept -> void {
        established_ = true;
        last_rx_ms_ = now_ms;
        last_dpd_tx_ms_ = now_ms;
        missed_dpd_ = 0;
        consecutive_errors_ = 0;
    }

    auto DtlsFallbackController::on_rx_valid(std::uint64_t now_ms) noexcept -> void {
        last_rx_ms_ = now_ms;
        missed_dpd_ = 0;
        consecutive_errors_ = 0;
    }

    auto DtlsFallbackController::on_dpd_response(std::uint64_t now_ms) noexcept -> void {
        on_rx_valid(now_ms);
    }

    auto DtlsFallbackController::on_invalid_datagram() noexcept -> FallbackAction {
        return FallbackAction::none;
    }

    auto DtlsFallbackController::on_transport_error(Session& session) noexcept -> FallbackAction {
        if (!active_) return FallbackAction::none;
        if (++consecutive_errors_ >= max_consecutive_errors_) {
            active_ = false;
            established_ = false;
            reason_ = FallbackReason::transport_error;
            session.fallback_to_cstp();
            return FallbackAction::fallback_to_cstp;
        }
        return FallbackAction::none;
    }

    auto DtlsFallbackController::poll(std::uint64_t now_ms, Session& session) noexcept -> FallbackAction {
        if (!active_) return FallbackAction::none;
        if (!established_) {
            if (now_ms >= handshake_start_ms_ && (now_ms - handshake_start_ms_) >= handshake_timeout_ms_) {
                active_ = false;
                reason_ = FallbackReason::handshake_timeout;
                session.fallback_to_cstp();
                return FallbackAction::fallback_to_cstp;
            }
            return FallbackAction::none;
        }
        if (dpd_interval_ms_ == 0) return FallbackAction::none;
        if (now_ms >= last_rx_ms_ && (now_ms - last_rx_ms_) >= dpd_interval_ms_ &&
            now_ms >= last_dpd_tx_ms_ && (now_ms - last_dpd_tx_ms_) >= dpd_interval_ms_) {
            last_dpd_tx_ms_ = now_ms;
            if (++missed_dpd_ > max_missed_dpd_) {
                active_ = false;
                established_ = false;
                reason_ = FallbackReason::dpd_timeout;
                session.fallback_to_cstp();
                return FallbackAction::fallback_to_cstp;
            }
            return FallbackAction::send_dpd_req;
        }
        return FallbackAction::none;
    }

    auto parse_dtls_cipher_name(std::string_view name) noexcept -> std::optional<DtlsCipher> {
        while (!name.empty() && (name.front() == ' ' || name.front() == '\t' || name.front() == '\r' || name.front() == '\n'))
            name.remove_prefix(1);
        while (!name.empty() && (name.back() == ' ' || name.back() == '\t' || name.back() == '\r' || name.back() == '\n'))
            name.remove_suffix(1);
        auto eq_ci = [](std::string_view a, std::string_view b) noexcept {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                auto ca = static_cast<unsigned char>(a[i]), cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                if (ca != cb) return false;
            }
            return true;
        };
        if (eq_ci(name, "ECDHE-RSA-AES256-GCM-SHA384") ||
            eq_ci(name, "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"))
            return DtlsCipher::aes_256_gcm;
        if (eq_ci(name, "ECDHE-RSA-AES128-GCM-SHA256") ||
            eq_ci(name, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"))
            return DtlsCipher::aes_128_gcm;
        if (eq_ci(name, "ECDHE-RSA-CHACHA20-POLY1305") ||
            eq_ci(name, "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256"))
            return DtlsCipher::chacha20_poly1305;
        return std::nullopt;
    }
}

namespace openconnect::detail {
    namespace {
        constexpr std::uint16_t kDtlsLegacy12 = 0xfefdu;
        constexpr std::uint16_t kExtSupportedVersions = 0x002bu;

        auto read_u16(std::span<std::uint8_t const> s, std::size_t off) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t(s[off]) << 8) | s[off + 1]);
        }
    }

    auto append_supported_versions_ch(std::vector<std::uint8_t>& body, DtlsVersion version) -> void {
        (void)body; (void)version;
    }

    auto append_supported_versions_sh(std::vector<std::uint8_t>& body, DtlsVersion version) -> void {
        (void)body; (void)version;
    }

    auto validate_client_hello_version(std::span<std::uint8_t const> body,
                                       std::size_t after_session_id,
                                       DtlsVersion expected,
                                       std::uint16_t expected_cipher_suite) noexcept -> std::expected<void, std::string> {
        if (expected != DtlsVersion::dtls1_2)
            return std::unexpected("unsupported DTLS version (DTLS 1.2 only)");
        if (body.size() < 2u || read_u16(body, 0) != kDtlsLegacy12)
            return std::unexpected("DTLS ClientHello legacy_version must be 0xfefd");
        std::size_t pos = after_session_id;
        if (pos >= body.size()) return std::unexpected("truncated DTLS ClientHello cookie");
        std::size_t cookie_len = body[pos++];
        if (pos + cookie_len + 2u > body.size()) return std::unexpected("truncated DTLS ClientHello cipher suites");
        pos += cookie_len;
        std::size_t cs_len = read_u16(body, pos);
        pos += 2u;
        if (cs_len < 2u || (cs_len % 2u) != 0u || pos + cs_len + 1u > body.size())
            return std::unexpected("invalid DTLS ClientHello cipher suites");
        bool offered_expected = false;
        for (std::size_t i = 0; i < cs_len; i += 2u) {
            if (read_u16(body, pos + i) == expected_cipher_suite) offered_expected = true;
        }
        if (!offered_expected) return std::unexpected("DTLS ClientHello missing expected cipher suite");
        pos += cs_len;
        std::size_t cm_len = body[pos++];
        if (cm_len == 0u || pos + cm_len > body.size())
            return std::unexpected("invalid DTLS ClientHello compression methods");
        pos += cm_len;

        bool saw_sv = false, has_12 = false;
        if (pos < body.size()) {
            if (pos + 2u > body.size()) return std::unexpected("truncated DTLS ClientHello extensions");
            std::size_t ext_total = read_u16(body, pos);
            pos += 2u;
            if (pos + ext_total != body.size()) return std::unexpected("invalid DTLS ClientHello extensions length");
            while (pos < body.size()) {
                if (pos + 4u > body.size()) return std::unexpected("truncated DTLS ClientHello extension header");
                auto ext_type = read_u16(body, pos);
                auto ext_len = read_u16(body, pos + 2u);
                pos += 4u;
                if (pos + ext_len > body.size()) return std::unexpected("truncated DTLS ClientHello extension body");
                if (ext_type == kExtSupportedVersions) {
                    if (saw_sv) return std::unexpected("duplicate DTLS ClientHello supported_versions");
                    saw_sv = true;
                    if (ext_len < 3u) return std::unexpected("invalid DTLS ClientHello supported_versions length");
                    std::size_t list_len = body[pos];
                    if (list_len < 2u || (list_len % 2u) != 0u || 1u + list_len != ext_len)
                        return std::unexpected("malformed DTLS ClientHello supported_versions list");
                    for (std::size_t i = 0; i < list_len; i += 2u) {
                        if (read_u16(body, pos + 1u + i) == kDtlsLegacy12) has_12 = true;
                    }
                }
                pos += ext_len;
            }
        }
        if (saw_sv && !has_12)
            return std::unexpected("DTLS 1.2 not offered in ClientHello supported_versions");
        return {};
    }

    auto validate_server_hello_version(std::span<std::uint8_t const> body,
                                       std::size_t after_session_id,
                                       DtlsVersion expected,
                                       std::uint16_t expected_cipher_suite) noexcept -> std::expected<void, std::string> {
        if (expected != DtlsVersion::dtls1_2)
            return std::unexpected("unsupported DTLS version (DTLS 1.2 only)");
        if (body.size() < 2u || read_u16(body, 0) != kDtlsLegacy12)
            return std::unexpected("DTLS ServerHello legacy_version must be 0xfefd");
        std::size_t pos = after_session_id;
        if (pos + 3u > body.size() || body[pos + 2u] != 0u)
            return std::unexpected("invalid DTLS ServerHello cipher or compression");
        if (read_u16(body, pos) != expected_cipher_suite)
            return std::unexpected("DTLS ServerHello cipher suite mismatch");
        pos += 3u;
        std::optional<std::uint16_t> selected;
        if (pos < body.size()) {
            if (pos + 2u > body.size()) return std::unexpected("truncated DTLS ServerHello extensions");
            std::size_t ext_total = read_u16(body, pos);
            pos += 2u;
            if (pos + ext_total != body.size()) return std::unexpected("invalid DTLS ServerHello extensions length");
            while (pos < body.size()) {
                if (pos + 4u > body.size()) return std::unexpected("truncated DTLS ServerHello extension header");
                auto ext_type = read_u16(body, pos);
                auto ext_len = read_u16(body, pos + 2u);
                pos += 4u;
                if (pos + ext_len > body.size()) return std::unexpected("truncated DTLS ServerHello extension body");
                if (ext_type == kExtSupportedVersions) {
                    if (selected) return std::unexpected("duplicate DTLS ServerHello supported_versions");
                    if (ext_len != 2u) return std::unexpected("invalid DTLS ServerHello supported_versions length");
                    selected = read_u16(body, pos);
                }
                pos += ext_len;
            }
        }
        if (selected && *selected != kDtlsLegacy12)
            return std::unexpected("DTLS 1.2 ServerHello supported_versions mismatch");
        return {};
    }
}

namespace openconnect {
    namespace {
        constexpr std::uint8_t kCtApplicationData = 23;
        constexpr std::uint16_t kDtls12WireVer = 0xfefdu;

        auto read_be16(std::span<std::uint8_t const> s, std::size_t off) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t(s[off]) << 8) | s[off + 1]);
        }
        auto read_be48(std::span<std::uint8_t const> s, std::size_t off) noexcept -> std::uint64_t {
            std::uint64_t v = 0; for (std::size_t i = 0; i < 6; ++i) v = (v << 8) | s[off + i]; return v;
        }
        auto xor_nonce12(std::span<std::uint8_t const> static_iv, std::uint16_t epoch,
                         std::uint64_t seq) noexcept -> std::array<std::uint8_t, 12> {
            std::array<std::uint8_t, 12> nonce{}; std::copy_n(static_iv.begin(), 12, nonce.begin());
            nonce[4] ^= static_cast<std::uint8_t>(epoch >> 8); nonce[5] ^= static_cast<std::uint8_t>(epoch);
            for (std::size_t i = 0; i < 6; ++i) nonce[6 + i] ^= static_cast<std::uint8_t>(seq >> ((5 - i) * 8));
            return nonce;
        }
    }

    auto DtlsTransport::seal_record_into(std::vector<std::uint8_t>& out, std::uint8_t content_type,
                                         std::optional<std::uint8_t> type_prefix,
                                         std::span<std::uint8_t const> payload) -> std::expected<void, std::string> {
        if (!keys_ready_ || !tx_aead_.valid()) return std::unexpected("DTLS keys not established");
        std::size_t const pt_len = (type_prefix ? 1u : 0u) + payload.size();
        if (pt_len > 16384u) return std::unexpected("DTLS plaintext exceeds 16384-byte record limit");
        if (tx_seq_ >= (std::uint64_t{1} << 48) - 1) return std::unexpected("DTLS sequence exhausted");
        std::uint64_t const seq = tx_seq_++;
        std::array<std::uint8_t, 13> aad{};
        aad[0] = static_cast<std::uint8_t>(tx_epoch_ >> 8); aad[1] = static_cast<std::uint8_t>(tx_epoch_);
        for (std::size_t i = 0; i < 6; ++i) aad[2 + i] = static_cast<std::uint8_t>(seq >> ((5 - i) * 8));
        aad[8] = content_type; aad[9] = 0xfe; aad[10] = 0xfd;
        aad[11] = static_cast<std::uint8_t>(pt_len >> 8); aad[12] = static_cast<std::uint8_t>(pt_len);
        std::array<std::uint8_t, 12> nonce{};
        bool const explicit_nonce = (cipher_ != DtlsCipher::chacha20_poly1305);
        if (explicit_nonce) { std::copy_n(tx_iv_.begin(), 4, nonce.begin()); std::copy_n(aad.begin(), 8, nonce.begin() + 4); }
        else nonce = xor_nonce12(tx_iv_, tx_epoch_, seq);
        std::size_t const nonce_wire = explicit_nonce ? 8u : 0u;
        std::size_t const frag_len = nonce_wire + pt_len + 16u;
        std::size_t const hdr_len = 13u + nonce_wire;
        out.resize(13u + frag_len);
        out[0] = content_type; out[1] = 0xfe; out[2] = 0xfd;
        std::copy_n(aad.begin(), 8, out.begin() + 3);
        out[11] = static_cast<std::uint8_t>(frag_len >> 8); out[12] = static_cast<std::uint8_t>(frag_len);
        if (explicit_nonce) std::copy_n(aad.begin(), 8, out.begin() + 13);
        std::size_t body_off = hdr_len;
        if (type_prefix) out[body_off++] = *type_prefix;
        if (!payload.empty()) std::memcpy(out.data() + body_off, payload.data(), payload.size());
        auto sealed = tx_aead_.seal_to(std::span(out).subspan(hdr_len), nonce, std::span(out).subspan(hdr_len, pt_len), aad);
        if (!sealed) { out.clear(); return std::unexpected("DTLS 1.2 AEAD seal failed"); }
        out.resize(hdr_len + *sealed);
        return {};
    }

    auto DtlsTransport::seal_record(std::uint8_t content_type, std::span<std::uint8_t const> plaintext)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::vector<std::uint8_t> out;
        if (auto r = seal_record_into(out, content_type, std::nullopt, plaintext); !r) return std::unexpected(std::move(r.error()));
        return out;
    }

    auto DtlsTransport::open_record_into(std::span<std::uint8_t const> datagram,
                                         std::vector<std::uint8_t>& out, std::size_t dst_offset)
        -> std::expected<std::pair<std::uint8_t, std::size_t>, std::string> {
        if (!keys_ready_ || !rx_aead_.valid()) return std::unexpected("DTLS keys not established");
        if (datagram.size() < 13) return std::unexpected("truncated DTLS 1.2 record");
        if (read_be16(datagram, 1) != kDtls12WireVer) return std::unexpected("invalid DTLS 1.2 record version");
        auto ct_type = datagram[0]; auto epoch = read_be16(datagram, 3); auto seq = read_be48(datagram, 5);
        auto frag_len = read_be16(datagram, 11);
        if (epoch != rx_epoch_ || datagram.size() != 13u + frag_len)
            return std::unexpected("invalid DTLS 1.2 epoch or length");
        auto frag = datagram.subspan(13, frag_len);
        bool explicit_nonce = (cipher_ != DtlsCipher::chacha20_poly1305);
        if (frag.size() < (explicit_nonce ? 8u : 0u) + 16u) return std::unexpected("truncated DTLS 1.2 ciphertext");
        std::array<std::uint8_t, 12> nonce{}; std::span<std::uint8_t const> ct = frag;
        if (explicit_nonce) { std::copy_n(rx_iv_.begin(), 4, nonce.begin()); std::copy_n(frag.begin(), 8, nonce.begin() + 4); ct = frag.subspan(8); }
        else nonce = xor_nonce12(rx_iv_, epoch, seq);
        std::size_t pt_len = ct.size() - 16u;
        std::array<std::uint8_t, 13> aad{}; std::copy_n(datagram.begin() + 3, 8, aad.begin());
        aad[8] = ct_type; aad[9] = datagram[1]; aad[10] = datagram[2];
        aad[11] = static_cast<std::uint8_t>(pt_len >> 8); aad[12] = static_cast<std::uint8_t>(pt_len);
        out.resize(dst_offset + pt_len);
        auto opened = rx_aead_.open_to(std::span(out).subspan(dst_offset, pt_len), nonce, ct, aad);
        if (!opened) { out.resize(dst_offset); return std::unexpected("DTLS 1.2 AEAD authentication failed"); }
        if (!rx_replay_.check_and_record(seq)) {
            crypto::cleanse(std::span(out).subspan(dst_offset, *opened));
            out.resize(dst_offset);
            return std::unexpected("DTLS 1.2 replay detected");
        }
        out.resize(dst_offset + *opened);
        return std::pair{ct_type, *opened};
    }

    auto DtlsTransport::open_record(std::span<std::uint8_t const> datagram)
        -> std::expected<std::pair<std::uint8_t, std::vector<std::uint8_t>>, std::string> {
        std::vector<std::uint8_t> pt;
        auto r = open_record_into(datagram, pt, 0);
        if (!r) return std::unexpected(std::move(r.error()));
        return std::pair{r->first, std::move(pt)};
    }

    auto DtlsTransport::seal_tunnel_frame_into(std::vector<std::uint8_t>& out, CstpType type,
                                               std::span<std::uint8_t const> payload) -> std::expected<void, std::string> {
        if (state_ != DtlsState::established) return std::unexpected("DTLS tunnel not established");
        if (payload.size() > 16383u) return std::unexpected("DTLS payload exceeds 16383-byte limit");
        return seal_record_into(out, kCtApplicationData, static_cast<std::uint8_t>(type), payload);
    }

    auto DtlsTransport::seal_tunnel_frame(CstpType type, std::span<std::uint8_t const> payload)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::vector<std::uint8_t> out;
        if (auto r = seal_tunnel_frame_into(out, type, payload); !r) return std::unexpected(std::move(r.error()));
        return out;
    }

    auto DtlsTransport::open_tunnel_frames_into(std::span<std::uint8_t const> datagram,
                                                std::vector<std::uint8_t>& scratch,
                                                std::vector<CstpFrameSlice>& slices) -> std::expected<void, std::string> {
        scratch.clear(); slices.clear();
        if (state_ != DtlsState::established) return std::unexpected("DTLS tunnel not established");
        if (datagram.empty()) return std::unexpected("empty DTLS datagram");
        DtlsReplayWindow const saved_replay = rx_replay_;
        auto rollback = [&](std::string msg) -> std::expected<void, std::string> {
            rx_replay_ = saved_replay;
            if (!scratch.empty()) crypto::cleanse(scratch);
            scratch.clear(); slices.clear();
            return std::unexpected(std::move(msg));
        };
        std::size_t off = 0;
        while (off < datagram.size()) {
            if (datagram.size() - off < 13u) return rollback("truncated DTLS 1.2 record header");
            if (read_be16(datagram, off + 1) != kDtls12WireVer) return rollback("invalid DTLS 1.2 record version");
            auto flen = read_be16(datagram, off + 11);
            if (datagram.size() - off < 13u + flen) return rollback("truncated DTLS 1.2 record body");
            std::size_t const base = scratch.size();
            auto opened = open_record_into(datagram.subspan(off, 13u + flen), scratch, base);
            if (!opened) return rollback(std::move(opened.error()));
            if (opened->first != kCtApplicationData || opened->second == 0) return rollback("expected DTLS application data");
            auto raw_type = scratch[base];
            if (raw_type != 0x00 && raw_type != 0x03 && raw_type != 0x04 && raw_type != 0x05 && raw_type != 0x07 && raw_type != 0x08)
                return rollback("unknown OpenConnect DTLS frame type");
            slices.push_back(CstpFrameSlice{static_cast<CstpType>(raw_type), base + 1, opened->second - 1});
            off += 13u + flen;
        }
        last_flight_.clear(); peer_finished_record_.clear();
        return {};
    }

    auto DtlsTransport::open_tunnel_frames(std::span<std::uint8_t const> datagram)
        -> std::expected<std::vector<CstpFrame>, std::string> {
        std::vector<std::uint8_t> scratch;
        std::vector<CstpFrameSlice> slices;
        if (auto r = open_tunnel_frames_into(datagram, scratch, slices); !r) return std::unexpected(std::move(r.error()));
        std::vector<CstpFrame> frames; frames.reserve(slices.size());
        for (auto const& s : slices)
            frames.push_back(CstpFrame{s.type, std::vector<std::uint8_t>(scratch.begin() + static_cast<std::ptrdiff_t>(s.offset),
                scratch.begin() + static_cast<std::ptrdiff_t>(s.offset + s.length))});
        return frames;
    }

    auto DtlsTransport::open_tunnel_frame(std::span<std::uint8_t const> datagram)
        -> std::expected<CstpFrame, std::string> {
        if (state_ != DtlsState::established) return std::unexpected("DTLS tunnel not established");
        if (datagram.empty()) return std::unexpected("empty DTLS datagram");
        if (datagram.size() < 13u) return std::unexpected("truncated DTLS 1.2 record header");
        if (read_be16(datagram, 1) != kDtls12WireVer) return std::unexpected("invalid DTLS 1.2 record version");
        auto flen = read_be16(datagram, 11);
        if (datagram.size() < 13u + flen) return std::unexpected("truncated DTLS 1.2 record body");
        if (datagram.size() != 13u + flen) return std::unexpected("expected single DTLS application record");
        auto frames = open_tunnel_frames(datagram);
        return frames ? std::expected<CstpFrame, std::string>(std::move(frames->front())) : std::unexpected(frames.error());
    }
}
