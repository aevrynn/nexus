module;
#include <nexus/protocol_keyed.h>
module plugin.openvpn.session;
import std;

namespace ovpn {
    namespace {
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
        tx_aead.reset();
        rx_aead.reset();
        cleanse(tx_iv);
        cleanse(rx_iv);
        rx_replay.reset();
        usage = {};
    }

    auto DataChannel::KeySlot::init(Services const& api, Cipher c, KeyMaterial const& keys) -> bool {
        auto const alg = c == Cipher::aes_128_gcm ? NX_AES_128_GCM :
            c == Cipher::aes_256_gcm ? NX_AES_256_GCM : NX_CHACHA20_POLY1305;
        auto const klen = cipher_key_size(c);
        auto tx_key = std::span(keys.tx_key).first(klen);
        auto rx_key = std::span(keys.rx_key).first(klen);
        auto const& ops = *api.host->crypto;
        Key tx(ops.create(alg, tx_key.data(), klen), ops.destroy);
        Key rx(ops.create(alg, rx_key.data(), klen), ops.destroy);
        if (!tx || !rx) return false;
        tx_aead = std::move(tx);
        rx_aead = std::move(rx);
        cipher = c;
        tx_iv = keys.tx_iv;
        rx_iv = keys.rx_iv;
        rx_replay.reset();
        usage = {};
        return true;
    }

    auto DataChannel::init(Cipher cipher, KeyMaterial const& keys,
                           std::optional<std::uint32_t> peer_id, std::uint64_t now) -> bool {
        if (peer_id && *peer_id > 0xffffffu) return false;
        keys_ = {.activated = now};
        peer_id_ = peer_id.value_or(0);
        use_data_v2_ = peer_id.has_value();
        ready_ = slots_[0].init(api_, cipher, keys);
        return ready_;
    }

    auto DataChannel::stage_key(Cipher cipher, KeyMaterial const& material, std::uint8_t id) -> bool {
        if (!ready_ || id > 7 || id == active_key_id()) return false;
        auto next = 1u - keys_.active;
        if (!slots_[next].init(api_, cipher, material)) return false;
        keys_.ids[next] = id;
        keys_.secondary = Secondary::staged;
        keys_.expires = 0;
        return true;
    }

    auto DataChannel::promote_staged_key(std::uint64_t now) -> bool {
        if (!ready_ || keys_.secondary != Secondary::staged) return false;
        auto grace = policy_.transition_window_ms;
        if (!grace) slots_[keys_.active].clear();
        keys_.active ^= 1;
        keys_.activated = now;
        keys_.secondary = grace ? Secondary::grace : Secondary::empty;
        keys_.expires = after(now, grace);
        return true;
    }

    auto DataChannel::abort_staged_key() noexcept -> void {
        if (keys_.secondary != Secondary::staged) return;
        slots_[1 - keys_.active].clear();
        keys_.secondary = Secondary::empty;
    }

    auto DataChannel::expire_grace(std::uint64_t now) noexcept -> void {
        if (keys_.secondary != Secondary::grace || now < keys_.expires) return;
        slots_[1 - keys_.active].clear();
        keys_.secondary = Secondary::empty;
    }

    auto DataChannel::seal_data_to(std::span<std::uint8_t> out, Packet plaintext) -> std::optional<std::size_t> {
        if (!ready_) return std::nullopt;
        auto const v2 = use_data_v2_;
        auto const overhead = this->overhead();
        if (out.size() < overhead || out.size() - overhead < plaintext.size())
            return std::nullopt;
        auto& slot = active_slot();
        if (slot.usage.tx_id == UINT32_MAX) {
            ready_ = false;
            return std::nullopt;
        }
        auto op = std::to_underlying(v2 ? Opcode::data_v2 : Opcode::data_v1);
        auto label = static_cast<std::uint8_t>((op << 3) | active_key_id());
        if (v2) write_be(out, (std::uint32_t{label} << 24) | peer_id_);
        else out[0] = label;
        write_be(out.subspan(v2 ? 4 : 1), ++slot.usage.tx_id);
        auto nonce = make_nonce(slot.usage.tx_id, slot.tx_iv);
        auto aad = v2 ? out.first(8) : out.subspan(1, 4);
        auto* body = out.data() + overhead;
        if (api_.seal_detached(slot.tx_aead.get(), view(nonce), view(plaintext), view(aad), body, body - 16))
            return std::nullopt;
        slot.usage.tx_bytes += plaintext.size() + overhead;
        ++slot.usage.tx_packets;
        return plaintext.size() + overhead;
    }

    auto DataChannel::open_data_to(std::span<std::uint8_t> out, Packet frame, std::uint64_t now)
        -> std::optional<std::size_t> {
        if (!ready_) return std::nullopt;
        auto const v2 = use_data_v2_;
        auto const overhead = this->overhead();
        if (frame.size() < overhead) return std::nullopt;
        std::size_t const plain_len = frame.size() - overhead;
        if (out.size() < plain_len) return std::nullopt;
        if (now) expire_grace(now);
        if ((frame.front() >> 3) != std::to_underlying(v2 ? Opcode::data_v2 : Opcode::data_v1) ||
            (v2 && (read_be<std::uint32_t>(frame) & 0xffffffu) != peer_id_))
            return std::nullopt;
        auto kid = frame.front() & 7;
        auto id = read_be<std::uint32_t>(frame.subspan(v2 ? 4 : 1));
        unsigned index = keys_.active;
        if (kid != keys_.ids[index]) {
            index = 1 - index;
            if (keys_.secondary == Secondary::empty || kid != keys_.ids[index])
                return std::nullopt;
        }
        auto& slot = slots_[index];
        auto nonce = make_nonce(id, slot.rx_iv);
        auto aad = v2 ? frame.first(8) : frame.subspan(1, 4);
        auto dst = out.first(plain_len);
        auto body = frame.subspan(overhead);
        if (api_.open_detached(slot.rx_aead.get(), view(nonce), view(body), view(aad), dst.data(), body.data() - 16))
            return std::nullopt;
        if (!slot.rx_replay.check_and_accept(id)) {
            cleanse(dst);
            return std::nullopt;
        }
        slot.usage.rx_bytes += frame.size();
        ++slot.usage.rx_packets;
        return plain_len;
    }

    auto DataChannel::needs_renegotiation(std::uint64_t now_ms) const noexcept -> bool {
        if (!ready_) return false;
        auto const& u = active_slot().usage;
        auto reached = [](std::uint64_t tx, std::uint64_t rx, std::uint64_t limit) {
            return limit && (tx >= limit || rx >= limit - tx);
        };
        return u.tx_id >= 0xff000000u ||
            (policy_.interval_ms && now_ms >= keys_.activated && now_ms - keys_.activated >= policy_.interval_ms) ||
            reached(u.tx_bytes, u.rx_bytes, policy_.max_bytes) ||
            reached(u.tx_packets, u.rx_packets, policy_.max_packets);
    }

    auto DataChannel::staged_key_id() const noexcept -> std::optional<std::uint8_t> {
        if (keys_.secondary == Secondary::staged) return keys_.ids[1 - keys_.active];
        return std::nullopt;
    }
}
