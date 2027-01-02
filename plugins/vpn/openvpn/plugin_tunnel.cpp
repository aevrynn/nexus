module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_tls_memory.h>
module plugin.openvpn.tunnel;
import std;
import plugin.openvpn.profile;

namespace ovpn {
    Tunnel::Tunnel(Profile const& profile, nx_tls_memory_v1 const& tls, Transport transport, std::uint16_t mtu,
                   std::uint64_t sid, std::uint64_t now, std::uint64_t deadline,
                   LeasePool* pool, Attempt* attempt)
        : cfg_(profile), tls_(tls), transport_(transport), mtu_(mtu ? mtu : profile.handshake.tun_mtu),
          pool_(pool), attempt_(attempt),
          control_(sid, pool != nullptr), data_(profile.api),
          epoch_(static_cast<std::uint32_t>(nx_key_wall_seconds(&profile.api))),
          restart_s_(profile.restart_s), ping_s_(profile.ping_s),
          exit_count_(profile.client ? profile.client->exit_count : 0), deadline_(deadline),
          last_tx_(now), last_rx_(now) {
        data_.set_renegotiation_policy(cfg_.rekey);
        if (!init_wrapper()) close();
    }

    Tunnel::~Tunnel() {
        if (lease_) pool_->release(*lease_);
        cleanse(token_);
        cleanse(token_user_);
    }

    auto Tunnel::init_wrapper() -> bool {
        auto& api = cfg_.api;
        switch (cfg_.protection) {
        case Protection::none: return true;
        case Protection::tls_auth:
            return cfg_.static_key && wrapper_.emplace<TlsAuthCodec>(api).init(*cfg_.static_key, cfg_.direction, cfg_.sha1);
        case Protection::tls_crypt:
            return cfg_.static_key && wrapper_.emplace<TlsCryptCodec>(api).init(*cfg_.static_key, pool_ != nullptr);
        case Protection::tls_crypt_v2:
            if (pool_) return cfg_.server->v2 && wrapper_.emplace<TlsCryptV2ServerCodec>(api).init(*cfg_.server->v2);
            return cfg_.client->v2 && wrapper_.emplace<TlsCryptV2ClientCodec>(api).init(*cfg_.client->v2);
        }
        return false;
    }

    auto Tunnel::emit(ControlPacket const& packet, Outcome& out) -> bool {
        auto wire = encode_control_packet(packet);
        if (!wire) return false;
        std::visit([&](auto& codec) {
            if constexpr (requires { codec.wrap(*wire, epoch_); }) wire = codec.wrap(*wire, epoch_);
        }, wrapper_);
        if (!wire) return false;
        out.wire.push_back(std::move(*wire));
        return true;
    }

    auto Tunnel::decode(Packet wire) -> std::expected<ControlPacket, std::string> {
        return std::visit([&](auto& codec) -> std::expected<ControlPacket, std::string> {
            if constexpr (requires { codec.unwrap(wire); }) {
                auto plain = codec.unwrap(wire);
                if (!plain) return std::unexpected(plain.error());
                return decode_control_packet(*plain);
            } else return decode_control_packet(wire);
        }, wrapper_);
    }

    auto Tunnel::begin(std::uint64_t now) -> Outcome {
        Outcome out;
        if (closed()) return out;
        auto reset = cfg_.protection == Protection::tls_crypt_v2
            ? control_.begin_client_reset_v3(now) : control_.begin_client_reset(now);
        if (!emit(reset, out)) close();
        return out;
    }

    auto Tunnel::close() -> void {
        exchange_.reset();
        active_ = false;
        phase_ = Phase::closed;
    }

    auto Tunnel::abort(std::uint64_t now) -> void {
        if (!active_ || !control_.soft_reset_in_progress()) { close(); return; }
        exchange_.reset();
        data_.abort_staged_key();
        control_.abort_soft_reset(now);
        renewed_token_ = false;
        staged_ = 0;
        deadline_ = never;
        phase_ = Phase::up;
    }

    auto Tunnel::promote(std::uint64_t now, Outcome& out) -> void {
        if (!data_.promote_staged_key(now)) { abort(now); return; }
        control_.complete_soft_reset();
        out.rekeyed = true;
        out.token = std::exchange(renewed_token_, false);
        activated_ = now;
        staged_ = 0;
        deadline_ = never;
        phase_ = Phase::up;
        if (!pool_) {
            if (auto ping = seal_notice(ping_magic)) {
                out.wire.push_back(std::move(*ping));
                last_tx_ = now;
            }
        }
    }

    auto Tunnel::start_tls(std::uint64_t now) -> bool {
        if (deadline_ <= now) return false;
        auto* state = tls_.open(tls_.context, now, deadline_);
        if (!state) return false;
        exchange_ = std::make_unique<Exchange>(state, tls_);
        phase_ = Phase::tls;
        return true;
    }

    auto Tunnel::send(Packet plain) -> bool {
        return exchange_ && !tls_.send(exchange_->handle.get(), {plain.data(), plain.size()});
    }

    auto Tunnel::flush(std::uint64_t now, Outcome& out) -> bool {
        if (!exchange_) return true;
        auto* state = exchange_->handle.get();
        for (;;) {
            auto wire = tls_.output(state);
            if (!wire.size) return true;
            if (!wire.data) return false;
            auto n = std::min(wire.size, control_.available_tx_bytes());
            if (!n) return true;
            auto write = [&](ControlPacket const& packet) { return emit(packet, out); };
            if (!control_.enqueue_tls_bytes({wire.data, n}, now, write)) return false;
            if (tls_.written(state, n, now)) return false;
        }
    }

    auto Tunnel::pump(std::uint64_t now, Outcome& out) -> bool {
        while (exchange_) {
            if (!flush(now, out)) return false;
            auto& ex = *exchange_;
            auto* state = ex.handle.get();
            if (tls_.output(state).size) return true; // Wait for the next ACK window.
            if (phase_ == Phase::closing) {
                if (ex.rollback) abort(now);
                else close();
                return true;
            }
            if (phase_ == Phase::staged || phase_ == Phase::up) {
                if (phase_ == Phase::staged) staged_ = now;
                exchange_.reset();
                return true;
            }
            if (ex.connected && !ex.plain.empty()) {
                auto before = ex.plain.size();
                if (!(pool_ ? server_step(now, out) : client_step(now, out))) return false;
                if (phase_ != Phase::keys && phase_ != Phase::push) continue;
                if (ex.plain.size() != before || tls_.output(state).size) continue;
            }
            if (ex.connected && ex.records.empty()) break;
            nx_tls_bytes plain{};
            std::size_t consumed{};
            auto status = tls_.feed(state, {ex.records.data(), ex.records.size()}, now, &consumed, &plain);
            if (status < 0) {
                ex.rollback = active_ && status != NX_TLS_REJECTED;
                phase_ = Phase::closing;
                continue; // Drain the authenticated fatal alert, including across windows.
            }
            if (status == NX_TLS_PEER_CLOSED || consumed > ex.records.size()) return false;
            if (consumed) ex.records.erase(ex.records.begin(), ex.records.begin() + static_cast<std::ptrdiff_t>(consumed));
            if (plain.size) {
                if (!plain.data || plain.size > 16384u - ex.plain.size()) return false;
                ex.plain.append_range(Packet(plain.data, plain.size));
            }
            if (status == NX_TLS_ESTABLISHED && !ex.connected) {
                ex.connected = true;
                phase_ = Phase::keys;
                if (pool_) {
                    nx_option_text cn{};
                    auto verified = tls_.peer(state, &cn);
                    if (verified < 0 || (verified && !cn.data && cn.size)) return false;
                    if (verified) certificate_.emplace(cn.data ? cn.data : "", cn.size);
                } else if (!client_hello()) return false;
                continue;
            }
            if (!consumed && !plain.size && !tls_.output(state).size) break;
        }
        return true;
    }

    auto Tunnel::process(ControlPacket packet, std::uint64_t now, Outcome& out) -> bool {
        if (phase_ == Phase::reset && pool_) {
            auto v3 = packet.opcode == Opcode::control_hard_reset_client_v3;
            if (packet.key_id || (!v3 && (packet.opcode != Opcode::control_hard_reset_client_v2 ||
                cfg_.protection == Protection::tls_crypt_v2))) return true;
        }
        if (active_ && now >= deadline_) {
            auto expired = control_.key_id();
            abort(now);
            if (packet.key_id == expired) return true;
        }
        auto op = packet.opcode;
        auto kid = packet.key_id;
        auto chunk = control_.on_packet(std::move(packet), phase_ == Phase::up);
        if (!chunk) return pool_ || active_;
        if (pool_) last_rx_ = now;
        if (phase_ == Phase::reset && control_.handshake_started()) {
            if (pool_ && !emit(control_.make_server_reset(now), out)) return false;
            if (!start_tls(now)) return false;
        }
        if (auto ack = control_.take_ack(); ack && !emit(*ack, out)) return false;
        if (control_.consume_peer_soft_reset()) {
            auto reply = control_.make_soft_reset_reply(now);
            deadline_ = now + (pool_ ? 15000u : std::max(cfg_.client->timeout_ms, 5000u));
            if (!reply || !emit(*reply, out) || !start_tls(now)) return false;
        } else if (phase_ == Phase::soft_reset && kid == control_.key_id() &&
                   (op == Opcode::control_soft_reset_v1 || (op == Opcode::ack_v1 && !control_.has_unacked()))) {
            if (!start_tls(now)) return false;
        }
        if (exchange_ && !chunk->empty() && phase_ != Phase::closing) {
            auto& records = exchange_->records;
            if (chunk->size() > 65536u - records.size()) return false;
            if (records.empty()) records = std::move(*chunk);
            else records.append_range(*chunk);
        }
        return pump(now, out);
    }

    auto Tunnel::input(Packet wire, std::uint64_t now) -> Outcome {
        Outcome out;
        if (closed()) return out;
        if (!active_ && now >= deadline_) { close(); return out; }
        auto packet = decode(wire);
        if (packet && !process(std::move(*packet), now, out)) abort(now);
        return out;
    }
}
