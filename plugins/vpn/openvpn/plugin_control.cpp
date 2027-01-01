module plugin.openvpn.control;
import std;
import plugin.openvpn.session;

namespace ovpn {
    auto ControlChannel::retire_acks(ControlPacket const& pkt) -> void {
        if (pkt.acks.empty() || unacked_.empty() || !handshake_started_ || pkt.session_id != remote_sid_ ||
            pkt.remote_session_id != local_sid_ || pkt.key_id != key_id_) return;

        // A flight is ordered by packet ID within a single key epoch. Only
        // newly acknowledged slots count, even if the peer repeats an ACK.
        unsigned higher{};
        auto next = disarmed;
        for (auto& entry : unacked_ | std::views::reverse) {
            auto& id = entry.pkt.packet_id;
            if (entry.pkt.key_id != pkt.key_id) {
                next = std::min(next, entry.deadline);
                continue;
            }
            if (id && std::ranges::contains(pkt.acks, *id)) {
                id.reset();
                ++higher;
                continue;
            }
            entry.higher_acks += higher;
            if (entry.higher_acks >= 3) entry.deadline = 0;
            next = std::min(next, entry.deadline);
        }
        if (higher) std::erase_if(unacked_, [](Unacked const& entry) { return !entry.pkt.packet_id; });
        retransmit_at_ = next;
    }

    auto ControlChannel::reset_epoch(std::uint8_t new_key_id) -> void {
        key_id_ = new_key_id;
        next_tx_pid_ = 1;
        expected_rx_pid_ = 1;
        pending_acks_.clear();
        unacked_.clear();
        retransmit_at_ = disarmed;
        rx_reorder_.clear();
        rx_reorder_bytes_ = 0;
    }

    auto ControlChannel::begin_client_reset(std::uint64_t now_ms) -> ControlPacket {
        ControlPacket pkt{
            .opcode = Opcode::control_hard_reset_client_v2,
            .key_id = 0,
            .session_id = local_sid_,
            .packet_id = 0,
        };
        if (unacked_.size() < window) track(pkt, now_ms);
        return pkt;
    }

    auto ControlChannel::begin_client_reset_v3(std::uint64_t now_ms) -> ControlPacket {
        client_used_v3_ = true;
        ControlPacket pkt{
            .opcode = Opcode::control_hard_reset_client_v3,
            .key_id = 0,
            .session_id = local_sid_,
            .packet_id = 0,
        };
        if (unacked_.size() < window) track(pkt, now_ms);
        return pkt;
    }

    auto ControlChannel::make_server_reset(std::uint64_t now_ms) -> ControlPacket {
        ControlPacket pkt{
            .opcode = Opcode::control_hard_reset_server_v2,
            .key_id = 0,
            .session_id = local_sid_,
            .acks = std::exchange(pending_acks_, {}),
            .remote_session_id = remote_sid_,
            .packet_id = 0,
        };
        if (unacked_.size() < window) track(pkt, now_ms);
        return pkt;
    }

    auto ControlChannel::begin_soft_reset(std::uint8_t new_key_id, std::uint64_t now_ms)
        -> std::expected<ControlPacket, std::string> {
        if (now_ms < retry_at_) return std::unexpected("OpenVPN renegotiation retry pending");
        if (!handshake_started_ || remote_sid_ == 0)
            return std::unexpected("cannot soft-reset before OpenVPN handshake is established");
        if (new_key_id == 0 || new_key_id > 7)
            return std::unexpected("OpenVPN soft-reset key_id must be in 1..7");
        if (new_key_id == key_id_)
            return std::unexpected("OpenVPN soft-reset key_id must advance past current key_id");

        reset_epoch(new_key_id);
        soft_reset_in_progress_ = true;
        peer_soft_reset_key_id_.reset();
        ControlPacket pkt{
            .opcode = Opcode::control_soft_reset_v1,
            .key_id = new_key_id,
            .session_id = local_sid_,
            .remote_session_id = remote_sid_,
            .packet_id = 0,
        };
        track(pkt, now_ms);
        return pkt;
    }

    auto ControlChannel::begin_next_soft_reset(std::uint64_t now_ms) -> std::expected<ControlPacket, std::string> {
        return begin_soft_reset(next_key_id(key_id_), now_ms);
    }

    auto ControlChannel::make_soft_reset_reply(std::uint64_t now_ms) -> std::expected<ControlPacket, std::string> {
        if (!handshake_started_ || remote_sid_ == 0 || !soft_reset_in_progress_ || key_id_ == 0)
            return std::unexpected("no active OpenVPN soft-reset to acknowledge");
        ControlPacket pkt{
            .opcode = Opcode::control_soft_reset_v1,
            .key_id = key_id_,
            .session_id = local_sid_,
            .acks = std::exchange(pending_acks_, {}),
            .remote_session_id = remote_sid_,
            .packet_id = 0,
        };
        if (unacked_.size() < window) track(pkt, now_ms);
        return pkt;
    }

    auto ControlChannel::complete_soft_reset() noexcept -> void {
        retry_at_ = 0;
        failures_ = 0;
        soft_reset_in_progress_ = false;
        peer_soft_reset_key_id_.reset();
    }

    auto ControlChannel::abort_soft_reset(this ControlChannel& self, std::uint64_t now_ms) noexcept -> void {
        if (!self.soft_reset_in_progress_) return;
        // Only discard the failed exchange. Leave the live data key usable,
        // and allow the remote to initiate a new epoch during our backoff.
        self.reset_epoch(self.key_id_);
        self.soft_reset_in_progress_ = false;
        self.peer_soft_reset_key_id_.reset();
        self.retry_at_ = after(now_ms, std::uint64_t{1000} << self.failures_);
        if (self.failures_ < 5) ++self.failures_;
    }

    auto ControlChannel::should_trigger_soft_reset(DataChannel const& dc, std::uint64_t now_ms) const noexcept -> bool {
        return handshake_started_ && !soft_reset_in_progress_ && now_ms >= retry_at_ && dc.needs_renegotiation(now_ms);
    }

    auto ControlChannel::on_packet(ControlPacket pkt, bool allow_new_soft_reset)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (pkt.session_id == 0) return std::unexpected("invalid zero OpenVPN session_id");
        auto record_ack = [&](std::uint32_t pid) {
            if (std::ranges::contains(pending_acks_, pid)) return;
            if (pending_acks_.size() >= 255) pending_acks_.erase(pending_acks_.begin());
            pending_acks_.push_back(pid);
        };
        if (pkt.opcode == Opcode::ack_v1) {
            retire_acks(pkt);
            return std::vector<std::uint8_t>{};
        }

        if (!server_role_ && pkt.opcode == Opcode::control_hard_reset_server_v2) {
            if (!handshake_started_) {
                remote_sid_ = pkt.session_id;
                handshake_started_ = true;
            } else if (pkt.session_id != remote_sid_) {
                return std::unexpected("OpenVPN server session_id mismatch");
            }
            retire_acks(pkt);
            if (pkt.key_id == key_id_ && pkt.packet_id) record_ack(*pkt.packet_id);
            return std::vector<std::uint8_t>{};
        }

        if (server_role_ && (pkt.opcode == Opcode::control_hard_reset_client_v2 ||
                             pkt.opcode == Opcode::control_hard_reset_client_v3)) {
            if (!handshake_started_) {
                remote_sid_ = pkt.session_id;
                handshake_started_ = true;
                client_used_v3_ = (pkt.opcode == Opcode::control_hard_reset_client_v3);
            } else if (pkt.session_id != remote_sid_) {
                return std::unexpected("OpenVPN client session_id mismatch");
            }
            retire_acks(pkt);
            if (pkt.key_id == key_id_ && pkt.packet_id) record_ack(*pkt.packet_id);
            return std::vector<std::uint8_t>{};
        }

        if (pkt.opcode == Opcode::control_soft_reset_v1) {
            if (!handshake_started_ || pkt.session_id != remote_sid_ || !pkt.packet_id)
                return std::unexpected("unexpected OpenVPN P_CONTROL_SOFT_RESET_V1 packet");
            if (!pkt.acks.empty() && pkt.remote_session_id != local_sid_)
                return std::unexpected("OpenVPN soft-reset remote_session_id mismatch");
            if (pkt.key_id == 0 || pkt.key_id > 7)
                return std::unexpected("invalid OpenVPN soft-reset key_id");
            if (pkt.key_id != key_id_) {
                if (!allow_new_soft_reset || soft_reset_in_progress_)
                    return std::unexpected("OpenVPN soft-reset rejected in current phase");
                if (key_id_ != 0) {
                    std::uint8_t const fwd = (pkt.key_id >= key_id_)
                        ? static_cast<std::uint8_t>(pkt.key_id - key_id_)
                        : static_cast<std::uint8_t>(7u - key_id_ + pkt.key_id);
                    if (fwd > 3u) return std::vector<std::uint8_t>{}; // ignore stale retired key_id
                }
                reset_epoch(pkt.key_id);
                soft_reset_in_progress_ = true;
                peer_soft_reset_key_id_ = pkt.key_id;
            } else {
                retire_acks(pkt);
            }
            record_ack(*pkt.packet_id);
            return std::vector<std::uint8_t>{};
        }

        if (pkt.opcode == Opcode::control_v1 || pkt.opcode == Opcode::control_wkc_v1) {
            if (!handshake_started_ || pkt.session_id != remote_sid_ || !pkt.packet_id)
                return std::unexpected("unexpected OpenVPN P_CONTROL_V1 packet");
            if (pkt.key_id != key_id_) {
                // Ignore stale control packets belonging to a previous key epoch.
                return std::vector<std::uint8_t>{};
            }
            retire_acks(pkt);
            if (pkt.payload.size() > kMaxReorderBytes)
                return std::unexpected("OpenVPN control payload exceeds byte cap");
            std::uint32_t pid = *pkt.packet_id;
            std::vector<std::uint8_t> delivered;
            if (pid == expected_rx_pid_) {
                delivered = std::move(pkt.payload);
                ++expected_rx_pid_;
            } else if (pid > expected_rx_pid_) {
                auto pos = std::ranges::lower_bound(rx_reorder_, pid, {}, [](auto const& e) { return e.first; });
                if (pos == rx_reorder_.end() || pos->first != pid) {
                    if (rx_reorder_.size() >= 32)
                        return std::unexpected("OpenVPN control reorder buffer full");
                    if (pkt.payload.size() > kMaxReorderBytes - rx_reorder_bytes_)
                        return std::unexpected("OpenVPN control reorder buffer byte cap exceeded");
                    rx_reorder_bytes_ += pkt.payload.size();
                    rx_reorder_.emplace(pos, pid, std::move(pkt.payload));
                }
            }
            record_ack(pid);
            auto first = rx_reorder_.begin();
            while (first != rx_reorder_.end() && first->first == expected_rx_pid_) {
                rx_reorder_bytes_ -= first->second.size();
                delivered.append_range(first->second);
                ++first;
                ++expected_rx_pid_;
            }
            rx_reorder_.erase(rx_reorder_.begin(), first);
            return delivered;
        }
        return std::vector<std::uint8_t>{};
    }

    auto ControlChannel::take_ack() -> std::optional<ControlPacket> {
        if (pending_acks_.empty() || remote_sid_ == 0) return std::nullopt;
        return ControlPacket{
            .opcode = Opcode::ack_v1,
            .key_id = key_id_,
            .session_id = local_sid_,
            .acks = std::exchange(pending_acks_, {}),
            .remote_session_id = remote_sid_,
        };
    }

    auto ControlChannel::server_accept_key_method2(Services const& api, KeyMethod2Client const& cli,
                                                    ServerHandshakeConfig const& cfg, std::uint16_t mtu) const
        -> std::expected<ServerHandshakeResult, std::string> {
        if (!server_role_ || !handshake_started_ || !remote_sid_)
            return std::unexpected("OpenVPN server session not initialized");
        auto negotiated = negotiate_cipher(cfg.data_ciphers, cli.peer_info, cli.options);
        if (!negotiated) return std::unexpected(negotiated.error());

        KeyMethod2Server srv;
        if (!random(api, srv.random1) || !random(api, srv.random2))
            return std::unexpected("failed to generate OpenVPN server key-method2 randomness");
        srv.options = build_options_string(cfg.transport, *negotiated, mtu, true, cfg.tls_auth_enabled);
        srv.peer_info = build_server_peer_info(cfg.data_ciphers);
        auto srv_wire = encode_key_method2_server(srv);
        if (!srv_wire) return std::unexpected(srv_wire.error());
        auto keys = derive_key_method2_keys(api, cli.pre_master, cli.random1, srv.random1,
                                             cli.random2, srv.random2, remote_sid_, local_sid_, true);
        if (!keys) return std::unexpected(keys.error());
        return ServerHandshakeResult{*negotiated, std::move(*srv_wire), std::move(*keys)};
    }

    auto parse_static_key_v1(std::string_view pem) -> std::expected<std::array<std::uint8_t, 256>, std::string> {
        constexpr std::string_view begin_mark = "-----BEGIN OpenVPN Static key V1-----";
        constexpr std::string_view end_mark = "-----END OpenVPN Static key V1-----";
        auto bpos = pem.find(begin_mark);
        if (bpos == std::string_view::npos) return std::unexpected("missing OpenVPN Static key V1 begin marker");
        bpos += begin_mark.size();
        auto epos = pem.find(end_mark, bpos);
        if (epos == std::string_view::npos) return std::unexpected("missing OpenVPN Static key V1 end marker");
        std::array<std::uint8_t, 256> out{};
        Wipe wipe{out};
        std::size_t n{};
        for (char c : pem.substr(bpos, epos - bpos)) {
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') continue;
            unsigned digit;
            if (c >= '0' && c <= '9') digit = c - '0';
            else if (c >= 'a' && c <= 'f') digit = c - 'a' + 10;
            else if (c >= 'A' && c <= 'F') digit = c - 'A' + 10;
            else return std::unexpected("invalid hex character in OpenVPN Static key V1");
            if (n >= out.size() * 2) return std::unexpected("OpenVPN Static key V1 too long");
            out[n/2] = static_cast<std::uint8_t>((out[n/2] << 4) | digit);
            ++n;
        }
        if (n != out.size() * 2) return std::unexpected("OpenVPN Static key V1 must be 512 hex chars");
        return out;
    }
}
