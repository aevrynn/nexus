module plugin.openvpn.tunnel;
import std;
import plugin.openvpn.profile;
import plugin.openvpn.mssfix;

namespace ovpn {
    auto Tunnel::open(Packet wire, std::span<std::uint8_t> storage, std::uint64_t now, Outcome& out) -> Packet {
        if (!established() || wire.size() < data_.overhead()) return {};
        if (now >= deadline_) abort(now);
        auto n = data_.open_data_to(storage, wire, now);
        if (!n) return {};
        out.authenticated = true;
        if (auto candidate = data_.staged_key_id(); candidate && *candidate == (wire[0] & 7u)) promote(now, out);
        auto plain = storage.first(*n);
        auto kind = inner(compression_, plain);
        if (kind == Inner::invalid) return {};
        last_rx_ = now;
        if (kind == Inner::exit) { out.exit = true; close(); return {}; }
        if (kind != Inner::ip) return {};
        if (pool_) {
            if (!lease_) return {};
            auto valid = lease_->verify(plain);
            if (!valid) { out.invalid_source = true; return {}; }
            plain = plain.first(*valid);
        }
        if (cfg_.mss_cap) (void)mssfix_clamp_for_ipv4_budget(plain, cfg_.mss_cap);
        return plain;
    }

    auto Tunnel::seal(std::span<std::uint8_t> out, Packet ip, std::uint64_t now) -> std::optional<std::size_t> {
        if (!established() || ip.empty()) return std::nullopt;
        auto prefix = compression_ == CompressionFraming::stub_v1_fa ? 1u :
            compression_ == CompressionFraming::stub_v2 && ip.front() == 0x50 ? 2u : 0u;
        auto tcp = transport_ == Transport::tcp;
        auto n = ip.size() + prefix + data_.overhead();
        if ((tcp && n > 65535) || out.size() < n + (tcp ? 2u : 0u)) return std::nullopt;
        if (tcp) {
            write_be(out, static_cast<std::uint16_t>(n));
            out = out.subspan(2);
        }
        // Only copy on mutation. The authenticated body already has room for
        // an in-place seal, so MSS and compression framing share that span.
        bool mss = cfg_.mss_cap && is_tcp_syn_packet(ip);
        if (mss || prefix) {
            auto target = out.subspan(data_.overhead(), prefix + ip.size());
            if (prefix == 1) target[0] = 0xfa;
            else if (prefix) { target[0] = 0x50; target[1] = 0; }
            std::ranges::copy(ip, target.subspan(prefix).begin());
            if (mss) (void)mssfix_clamp_for_ipv4_budget(target.subspan(prefix), cfg_.mss_cap);
            ip = target;
        }
        auto written = data_.seal_data_to(out, ip);
        if (!written) return std::nullopt;
        last_tx_ = now;
        return *written + (tcp ? 2u : 0u);
    }

    auto Tunnel::seal_notice(Packet payload) -> std::optional<Bytes> {
        // Keepalive and OCC exit use the data channel's compression framing.
        // Neither magic starts with the stub-v2 escape octet.
        auto prefix = compression_ == CompressionFraming::stub_v1_fa ? 1u : 0u;
        auto offset = data_.overhead();
        Bytes wire(offset + prefix + payload.size());
        if (prefix) {
            wire[offset] = 0xfa;
            std::ranges::copy(payload, wire.begin() + static_cast<std::ptrdiff_t>(offset + 1));
            payload = Packet(wire).subspan(offset);
        }
        if (!data_.seal_data_to(wire, payload)) return std::nullopt;
        return wire;
    }

    auto Tunnel::request_reset(std::uint64_t now, Outcome& out) -> void {
        if (!established() || phase_ != Phase::up) return;
        auto reset = control_.begin_next_soft_reset(now);
        if (!reset) return;
        phase_ = Phase::soft_reset;
        deadline_ = now + (pool_ ? 15000u : std::max(cfg_.client->timeout_ms, 5000u));
        if ((pool_ && !start_tls(now)) || !emit(*reset, out)) abort(now);
    }

    auto Tunnel::rekey(std::uint64_t now) -> Outcome {
        Outcome out;
        request_reset(now, out);
        return out;
    }

    auto Tunnel::tick(std::uint64_t now) -> Outcome {
        Outcome out;
        if (closed()) return out;
        data_.expire_grace(now);
        if (now >= deadline_) abort(now);
        if (closed()) return out;
        if (phase_ == Phase::staged && !exchange_ && now >= staged_ + 300) promote(now, out);
        if (transport_ == Transport::udp && control_.has_unacked()) {
            auto write = [&](ControlPacket const& packet) { return emit(packet, out); };
            if (!control_.retransmit_due(now, write)) { abort(now); return out; }
        }
        if (established()) {
            if (restart_s_ && now >= last_rx_ + std::uint64_t{restart_s_} * 1000) {
                close();
                return out;
            }
            if (control_.should_trigger_soft_reset(data_, now)) request_reset(now, out);
            if (ping_s_ && now >= last_tx_ + std::uint64_t{ping_s_} * 1000) {
                auto ping = seal_notice(ping_magic);
                if (!ping) { close(); return out; }
                last_tx_ = now;
                out.wire.push_back(std::move(*ping));
            }
        }
        return out;
    }

    auto Tunnel::deadline(std::uint64_t now) const -> std::uint64_t {
        if (closed()) return never;
        auto next = std::min(deadline_, data_.grace_deadline());
        if (transport_ == Transport::udp) {
            if (auto retry = control_.retransmit_at()) next = std::min(next, *retry);
        }
        if (phase_ == Phase::staged && !exchange_) next = std::min(next, staged_ + 300);
        if (!established()) return next;
        if (ping_s_) next = std::min(next, last_tx_ + std::uint64_t{ping_s_} * 1000);
        if (restart_s_) next = std::min(next, last_rx_ + std::uint64_t{restart_s_} * 1000);
        if (phase_ == Phase::up) {
            if (control_.retry_at() > now) next = std::min(next, control_.retry_at());
            else if (data_.needs_renegotiation(now)) return now;
            else if (cfg_.rekey.interval_ms) next = std::min(next, activated_ + cfg_.rekey.interval_ms);
        }
        return next;
    }

    auto Tunnel::exit_packets() -> std::vector<Bytes> {
        std::vector<Bytes> result;
        if (transport_ == Transport::udp && established() && exit_count_) {
            std::array<std::uint8_t, 17> exit;
            std::ranges::copy(occ_magic, exit.begin());
            exit[16] = 5;
            for (unsigned i = 0; i < std::min<unsigned>(exit_count_, 5); ++i)
                if (auto wire = seal_notice(exit)) result.push_back(std::move(*wire));
        }
        return result;
    }
}
