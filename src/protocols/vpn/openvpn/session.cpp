module openvpn.session;
import std;
import crypto;
import crypto.aead_context;

namespace openvpn {
    namespace {
        [[nodiscard]] auto to_crypto_aead(Cipher c) noexcept -> crypto::Aead {
            switch (c) {
            case Cipher::aes_128_gcm: return crypto::Aead::aes_128_gcm;
            case Cipher::chacha20_poly1305: return crypto::Aead::chacha20_poly1305;
            case Cipher::aes_256_gcm: return crypto::Aead::aes_256_gcm;
            }
            return crypto::Aead::aes_256_gcm;
        }

        auto make_nonce(std::uint32_t pid, std::span<std::uint8_t const, 8> iv) noexcept -> std::array<std::uint8_t, 12> {
            std::array<std::uint8_t, 12> nonce{};
            nonce[0] = static_cast<std::uint8_t>((pid >> 24) & 0xffu);
            nonce[1] = static_cast<std::uint8_t>((pid >> 16) & 0xffu);
            nonce[2] = static_cast<std::uint8_t>((pid >> 8) & 0xffu);
            nonce[3] = static_cast<std::uint8_t>(pid & 0xffu);
            std::ranges::copy(iv, nonce.begin() + 4);
            return nonce;
        }
    }

    auto DataChannel::KeySlot::clear() noexcept -> void {
        tx_aead.clear();
        rx_aead.clear();
        crypto::cleanse(tx_iv);
        crypto::cleanse(rx_iv);
        rx_replay.reset();
        tx_packet_id = 0;
        activated_ms = 0;
        expires_ms = 0;
        tx_bytes = 0;
        rx_bytes = 0;
        tx_packets = 0;
        rx_packets = 0;
        key_id = 0;
        valid = false;
    }

    auto DataChannel::KeySlot::init(Cipher c, KeyMaterial const& keys, std::uint8_t kid, std::uint64_t now_ms) -> bool {
        auto const alg = to_crypto_aead(c);
        auto const klen = cipher_key_size(c);
        auto tx_key = std::span<std::uint8_t const>(keys.tx_key).first(klen);
        auto rx_key = std::span<std::uint8_t const>(keys.rx_key).first(klen);
        if (!tx_aead.reset(alg, tx_key) || !rx_aead.reset(alg, rx_key)) {
            clear();
            return false;
        }
        cipher = c;
        key_id = kid;
        tx_iv = keys.tx_iv;
        rx_iv = keys.rx_iv;
        rx_replay.reset();
        tx_packet_id = 0;
        activated_ms = now_ms;
        expires_ms = 0;
        tx_bytes = 0;
        rx_bytes = 0;
        tx_packets = 0;
        rx_packets = 0;
        valid = true;
        return true;
    }

    auto DataChannel::init(Cipher cipher, KeyMaterial const& keys,
                           std::uint32_t peer_id, std::uint8_t key_id,
                           std::uint64_t now_ms) -> std::expected<void, std::string> {
        if (key_id > 7 || (peer_id & 0xff000000u) != 0) {
            return std::unexpected("invalid OpenVPN key_id or 24-bit peer_id");
        }
        slots_[0].clear();
        slots_[1].clear();
        active_idx_ = 0;
        secondary_idx_.reset();
        secondary_is_staged_ = false;
        if (!slots_[0].init(cipher, keys, key_id, now_ms)) {
            ready_ = false;
            return std::unexpected("failed to initialize OpenVPN AEAD contexts");
        }
        peer_id_ = peer_id;
        use_data_v2_ = true;
        ready_ = true;
        return {};
    }

    auto DataChannel::init_v1(Cipher cipher, KeyMaterial const& keys,
                              std::uint8_t key_id, std::uint64_t now_ms) -> std::expected<void, std::string> {
        if (key_id > 7) return std::unexpected("invalid OpenVPN key_id");
        slots_[0].clear();
        slots_[1].clear();
        active_idx_ = 0;
        secondary_idx_.reset();
        secondary_is_staged_ = false;
        if (!slots_[0].init(cipher, keys, key_id, now_ms)) {
            ready_ = false;
            return std::unexpected("failed to initialize OpenVPN AEAD contexts");
        }
        peer_id_ = 0;
        use_data_v2_ = false;
        ready_ = true;
        return {};
    }

    auto DataChannel::rotate_key(Cipher cipher, KeyMaterial const& keys,
                                 std::uint8_t new_key_id, std::uint64_t now_ms,
                                 std::optional<std::uint64_t> transition_window_ms) -> std::expected<void, std::string> {
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        if (new_key_id > 7) return std::unexpected("invalid OpenVPN key_id");
        if (new_key_id == active_slot().key_id)
            return std::unexpected("new key_id must differ from active key_id");

        std::size_t const next_idx = 1u - active_idx_;
        if (!slots_[next_idx].init(cipher, keys, new_key_id, now_ms)) {
            return std::unexpected("failed to initialize rotated OpenVPN AEAD contexts");
        }

        std::size_t const prev_idx = active_idx_;
        active_idx_ = next_idx;
        secondary_is_staged_ = false;
        auto const window = transition_window_ms.value_or(policy_.transition_window_ms);
        if (window > 0) {
            slots_[prev_idx].expires_ms = (now_ms <= std::numeric_limits<std::uint64_t>::max() - window)
                ? (now_ms + window)
                : std::numeric_limits<std::uint64_t>::max();
            secondary_idx_ = prev_idx;
        } else {
            slots_[prev_idx].clear();
            secondary_idx_.reset();
        }
        return {};
    }

    auto DataChannel::stage_key(Cipher cipher, KeyMaterial const& keys,
                                std::uint8_t new_key_id, std::uint64_t now_ms) -> std::expected<void, std::string> {
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        if (new_key_id > 7) return std::unexpected("invalid OpenVPN key_id");
        if (new_key_id == active_slot().key_id)
            return std::unexpected("staged key_id must differ from active key_id");

        std::size_t const next_idx = 1u - active_idx_;
        if (!slots_[next_idx].init(cipher, keys, new_key_id, now_ms)) {
            return std::unexpected("failed to initialize staged OpenVPN AEAD contexts");
        }
        secondary_idx_ = next_idx;
        secondary_is_staged_ = true;
        return {};
    }

    auto DataChannel::promote_staged_key(std::uint64_t now_ms,
                                         std::optional<std::uint64_t> transition_window_ms) -> std::expected<void, std::string> {
        if (!ready_ || !secondary_idx_ || !secondary_is_staged_ || !slots_[*secondary_idx_].valid) {
            return std::unexpected("no staged OpenVPN data key available");
        }
        std::size_t const prev_idx = active_idx_;
        active_idx_ = *secondary_idx_;
        slots_[active_idx_].activated_ms = now_ms;
        slots_[active_idx_].expires_ms = 0;
        secondary_is_staged_ = false;

        auto const window = transition_window_ms.value_or(policy_.transition_window_ms);
        if (window > 0) {
            slots_[prev_idx].expires_ms = (now_ms <= std::numeric_limits<std::uint64_t>::max() - window)
                ? (now_ms + window)
                : std::numeric_limits<std::uint64_t>::max();
            secondary_idx_ = prev_idx;
        } else {
            slots_[prev_idx].clear();
            secondary_idx_.reset();
        }
        return {};
    }

    auto DataChannel::abort_staged_key() noexcept -> void {
        if (secondary_idx_ && secondary_is_staged_) {
            slots_[*secondary_idx_].clear();
            secondary_idx_.reset();
            secondary_is_staged_ = false;
        }
    }

    auto DataChannel::expire_grace(std::uint64_t now_ms) noexcept -> void {
        if (!secondary_idx_ || secondary_is_staged_) return;
        auto& grace = slots_[*secondary_idx_];
        if (!grace.valid || (grace.expires_ms > 0 && now_ms >= grace.expires_ms)) {
            grace.clear();
            secondary_idx_.reset();
        }
    }

    auto DataChannel::seal_data_v2_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> plaintext)
        -> std::expected<std::size_t, std::string> {
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        auto& slot = active_slot();
        if (!slot.valid) return std::unexpected("OpenVPN active key slot invalid");
        if (plaintext.size() > std::numeric_limits<std::size_t>::max() - kDataV2Overhead)
            return std::unexpected("OpenVPN P_DATA_V2 plaintext too large");
        std::size_t const total = kDataV2Overhead + plaintext.size();
        if (out.size() < total) return std::unexpected("OpenVPN P_DATA_V2 output buffer too small");
        if (slot.tx_packet_id == std::numeric_limits<std::uint32_t>::max()) {
            ready_ = false;
            return std::unexpected("OpenVPN packet_id wrapped; rekey required");
        }
        std::uint32_t const pid = ++slot.tx_packet_id;

        out[0] = static_cast<std::uint8_t>((static_cast<std::uint8_t>(Opcode::data_v2) << 3) | (slot.key_id & 0x07u));
        out[1] = static_cast<std::uint8_t>((peer_id_ >> 16) & 0xffu);
        out[2] = static_cast<std::uint8_t>((peer_id_ >> 8) & 0xffu);
        out[3] = static_cast<std::uint8_t>(peer_id_ & 0xffu);
        out[4] = static_cast<std::uint8_t>((pid >> 24) & 0xffu);
        out[5] = static_cast<std::uint8_t>((pid >> 16) & 0xffu);
        out[6] = static_cast<std::uint8_t>((pid >> 8) & 0xffu);
        out[7] = static_cast<std::uint8_t>(pid & 0xffu);

        auto nonce = make_nonce(pid, slot.tx_iv);
        auto aad = out.first(8);
        auto body = out.subspan(8, plaintext.size() + 16u);
        auto written = slot.tx_aead.seal_to(body, nonce, plaintext, aad);
        if (!written || *written != plaintext.size() + 16u) return std::unexpected("OpenVPN AEAD seal failed");
        std::array<std::uint8_t, 16> tag{};
        std::memcpy(tag.data(), body.data() + plaintext.size(), 16u);
        if (!plaintext.empty()) std::memmove(body.data() + 16u, body.data(), plaintext.size());
        std::memcpy(body.data(), tag.data(), 16u);
        slot.tx_bytes += total;
        ++slot.tx_packets;
        return total;
    }

    auto DataChannel::seal_data_v2(std::span<std::uint8_t const> plaintext)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        if (plaintext.size() > std::numeric_limits<std::size_t>::max() - kDataV2Overhead)
            return std::unexpected("OpenVPN P_DATA_V2 plaintext too large");
        std::vector<std::uint8_t> out(kDataV2Overhead + plaintext.size());
        auto n = seal_data_v2_to(out, plaintext);
        if (!n) return std::unexpected(std::move(n.error()));
        out.resize(*n);
        return out;
    }

    auto DataChannel::open_data_v2_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> frame,
                                      std::uint64_t now_ms) -> std::expected<std::size_t, std::string> {
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        if (frame.size() < kDataV2Overhead) return std::unexpected("truncated OpenVPN P_DATA_V2 frame");
        std::size_t const plain_len = frame.size() - kDataV2Overhead;
        if (out.size() < plain_len) return std::unexpected("OpenVPN P_DATA_V2 output buffer too small");
        if (now_ms > 0) expire_grace(now_ms);

        auto const op = static_cast<std::uint8_t>((frame[0] >> 3) & 0x1fu);
        auto const kid = static_cast<std::uint8_t>(frame[0] & 0x07u);
        std::uint32_t const pid_peer = (static_cast<std::uint32_t>(frame[1]) << 16) |
                                       (static_cast<std::uint32_t>(frame[2]) << 8) |
                                       static_cast<std::uint32_t>(frame[3]);
        if (op != static_cast<std::uint8_t>(Opcode::data_v2) || pid_peer != peer_id_) {
            return std::unexpected("OpenVPN P_DATA_V2 header mismatch");
        }

        KeySlot* slot = nullptr;
        if (active_slot().valid && active_slot().key_id == kid) {
            slot = &active_slot();
        } else if (secondary_idx_ && slots_[*secondary_idx_].valid && slots_[*secondary_idx_].key_id == kid) {
            slot = &slots_[*secondary_idx_];
        } else {
            return std::unexpected("OpenVPN P_DATA_V2 key_id mismatch");
        }

        std::uint32_t const pkt_id = (static_cast<std::uint32_t>(frame[4]) << 24) |
                                     (static_cast<std::uint32_t>(frame[5]) << 16) |
                                     (static_cast<std::uint32_t>(frame[6]) << 8) |
                                     static_cast<std::uint32_t>(frame[7]);
        auto nonce = make_nonce(pkt_id, slot->rx_iv);
        auto aad = frame.first(8);
        auto tag_first = frame.subspan(8);

        std::array<std::uint8_t, 4096> stack_reordered{};
        std::vector<std::uint8_t> heap_reordered;
        std::span<std::uint8_t> reordered;
        if (tag_first.size() <= stack_reordered.size()) {
            reordered = std::span(stack_reordered).first(tag_first.size());
        } else {
            heap_reordered.resize(tag_first.size());
            reordered = heap_reordered;
        }
        if (plain_len > 0) std::memcpy(reordered.data(), tag_first.data() + 16u, plain_len);
        std::memcpy(reordered.data() + plain_len, tag_first.data(), 16u);

        auto dst = out.first(plain_len);
        auto n = slot->rx_aead.open_to(dst, nonce, reordered, aad);
        if (!n) return std::unexpected("OpenVPN AEAD authentication failed");
        if (!slot->rx_replay.check_and_accept(pkt_id)) {
            crypto::cleanse(dst.first(*n));
            return std::unexpected("OpenVPN replayed packet_id rejected");
        }
        slot->rx_bytes += frame.size();
        ++slot->rx_packets;
        return *n;
    }

    auto DataChannel::open_data_v2(std::span<std::uint8_t const> frame, std::uint64_t now_ms)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        if (frame.size() < kDataV2Overhead) return std::unexpected("truncated OpenVPN P_DATA_V2 frame");
        std::vector<std::uint8_t> plain(frame.size() - kDataV2Overhead);
        auto n = open_data_v2_to(plain, frame, now_ms);
        if (!n) return std::unexpected(std::move(n.error()));
        plain.resize(*n);
        return plain;
    }

    auto DataChannel::seal_data_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> plaintext)
        -> std::expected<std::size_t, std::string> {
        if (use_data_v2_) return seal_data_v2_to(out, plaintext);
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        auto& slot = active_slot();
        if (!slot.valid) return std::unexpected("OpenVPN active key slot invalid");
        if (plaintext.size() > std::numeric_limits<std::size_t>::max() - kDataV1Overhead)
            return std::unexpected("OpenVPN P_DATA_V1 plaintext too large");
        std::size_t const total = kDataV1Overhead + plaintext.size();
        if (out.size() < total) return std::unexpected("OpenVPN P_DATA_V1 output buffer too small");
        if (slot.tx_packet_id == std::numeric_limits<std::uint32_t>::max()) {
            ready_ = false;
            return std::unexpected("OpenVPN packet_id wrapped; rekey required");
        }
        std::uint32_t const pid = ++slot.tx_packet_id;
        out[0] = static_cast<std::uint8_t>((static_cast<std::uint8_t>(Opcode::data_v1) << 3) | (slot.key_id & 0x07u));
        out[1] = static_cast<std::uint8_t>((pid >> 24) & 0xffu);
        out[2] = static_cast<std::uint8_t>((pid >> 16) & 0xffu);
        out[3] = static_cast<std::uint8_t>((pid >> 8) & 0xffu);
        out[4] = static_cast<std::uint8_t>(pid & 0xffu);
        auto nonce = make_nonce(pid, slot.tx_iv);
        auto aad = out.subspan(1, 4); // P_DATA_V1 AEAD AAD is the 4-byte packet_id only.
        auto body = out.subspan(5, plaintext.size() + 16u);
        auto written = slot.tx_aead.seal_to(body, nonce, plaintext, aad);
        if (!written || *written != plaintext.size() + 16u) return std::unexpected("OpenVPN AEAD seal failed");
        std::array<std::uint8_t, 16> tag{};
        std::memcpy(tag.data(), body.data() + plaintext.size(), 16u);
        if (!plaintext.empty()) std::memmove(body.data() + 16u, body.data(), plaintext.size());
        std::memcpy(body.data(), tag.data(), 16u);
        slot.tx_bytes += total;
        ++slot.tx_packets;
        return total;
    }

    auto DataChannel::seal_data(std::span<std::uint8_t const> plaintext)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        auto const ovh = overhead();
        if (plaintext.size() > std::numeric_limits<std::size_t>::max() - ovh)
            return std::unexpected("OpenVPN plaintext too large");
        std::vector<std::uint8_t> out(ovh + plaintext.size());
        auto n = seal_data_to(out, plaintext);
        if (!n) return std::unexpected(std::move(n.error()));
        out.resize(*n);
        return out;
    }

    auto DataChannel::open_data_to(std::span<std::uint8_t> out, std::span<std::uint8_t const> frame,
                                   std::uint64_t now_ms) -> std::expected<std::size_t, std::string> {
        if (use_data_v2_) return open_data_v2_to(out, frame, now_ms);
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        if (frame.size() < kDataV1Overhead) return std::unexpected("truncated OpenVPN P_DATA_V1 frame");
        std::size_t const plain_len = frame.size() - kDataV1Overhead;
        if (out.size() < plain_len) return std::unexpected("OpenVPN P_DATA_V1 output buffer too small");
        if (now_ms > 0) expire_grace(now_ms);
        auto const op = static_cast<std::uint8_t>((frame[0] >> 3) & 0x1fu);
        auto const kid = static_cast<std::uint8_t>(frame[0] & 0x07u);
        if (op != static_cast<std::uint8_t>(Opcode::data_v1))
            return std::unexpected("OpenVPN P_DATA_V1 header mismatch");
        KeySlot* slot = nullptr;
        if (active_slot().valid && active_slot().key_id == kid) slot = &active_slot();
        else if (secondary_idx_ && slots_[*secondary_idx_].valid && slots_[*secondary_idx_].key_id == kid) slot = &slots_[*secondary_idx_];
        else return std::unexpected("OpenVPN P_DATA_V1 key_id mismatch");
        std::uint32_t const pkt_id = (static_cast<std::uint32_t>(frame[1]) << 24) |
                                     (static_cast<std::uint32_t>(frame[2]) << 16) |
                                     (static_cast<std::uint32_t>(frame[3]) << 8) |
                                     static_cast<std::uint32_t>(frame[4]);
        auto nonce = make_nonce(pkt_id, slot->rx_iv);
        auto aad = frame.subspan(1, 4);
        auto tag_first = frame.subspan(5);
        std::array<std::uint8_t, 4096> stack_reordered{};
        std::vector<std::uint8_t> heap_reordered;
        std::span<std::uint8_t> reordered;
        if (tag_first.size() <= stack_reordered.size()) reordered = std::span(stack_reordered).first(tag_first.size());
        else { heap_reordered.resize(tag_first.size()); reordered = heap_reordered; }
        if (plain_len > 0) std::memcpy(reordered.data(), tag_first.data() + 16u, plain_len);
        std::memcpy(reordered.data() + plain_len, tag_first.data(), 16u);
        auto dst = out.first(plain_len);
        auto n = slot->rx_aead.open_to(dst, nonce, reordered, aad);
        if (!n) return std::unexpected("OpenVPN AEAD authentication failed");
        if (!slot->rx_replay.check_and_accept(pkt_id)) {
            crypto::cleanse(dst.first(*n));
            return std::unexpected("OpenVPN replayed packet_id rejected");
        }
        slot->rx_bytes += frame.size();
        ++slot->rx_packets;
        return *n;
    }

    auto DataChannel::open_data(std::span<std::uint8_t const> frame, std::uint64_t now_ms)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!ready_) return std::unexpected("OpenVPN data channel not initialized");
        auto const ovh = overhead();
        if (frame.size() < ovh) return std::unexpected("truncated OpenVPN data frame");
        std::vector<std::uint8_t> plain(frame.size() - ovh);
        auto n = open_data_to(plain, frame, now_ms);
        if (!n) return std::unexpected(std::move(n.error()));
        plain.resize(*n);
        return plain;
    }

    auto DataChannel::needs_renegotiation(std::uint64_t now_ms) const noexcept -> bool {
        if (!ready_) return false;
        auto const& slot = active_slot();
        if (!slot.valid) return false;
        if (slot.tx_packet_id >= kPacketIdWrapTrigger) return true;
        if (policy_.interval_ms > 0 && now_ms >= slot.activated_ms &&
            (now_ms - slot.activated_ms) >= policy_.interval_ms) {
            return true;
        }
        if (policy_.max_bytes > 0 && (slot.tx_bytes + slot.rx_bytes) >= policy_.max_bytes) {
            return true;
        }
        if (policy_.max_packets > 0 && (slot.tx_packets + slot.rx_packets) >= policy_.max_packets) {
            return true;
        }
        return false;
    }

    auto DataChannel::grace_key_id() const noexcept -> std::optional<std::uint8_t> {
        if (secondary_idx_ && !secondary_is_staged_ && slots_[*secondary_idx_].valid) {
            return slots_[*secondary_idx_].key_id;
        }
        return std::nullopt;
    }

    auto DataChannel::staged_key_id() const noexcept -> std::optional<std::uint8_t> {
        if (secondary_idx_ && secondary_is_staged_ && slots_[*secondary_idx_].valid) {
            return slots_[*secondary_idx_].key_id;
        }
        return std::nullopt;
    }
}
