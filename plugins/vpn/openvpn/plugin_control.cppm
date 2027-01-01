export module plugin.openvpn.control;
import std;
export import plugin.openvpn.wire;
import plugin.openvpn.session;

export namespace ovpn {
    struct ServerHandshakeConfig {
        std::vector<Cipher> data_ciphers;
        std::uint16_t tun_mtu = 1400;
        Transport transport = Transport::udp;
        bool tls_auth_enabled = false;
    };

    struct ServerHandshakeResult {
        Cipher negotiated_cipher = Cipher::aes_256_gcm;
        std::vector<std::uint8_t> server_km_wire;
        KeyMaterial keys{};
    };

    class ControlChannel {
        static constexpr std::uint32_t retry_ms = 350;
        static constexpr std::uint32_t retry_cap_ms = 60'000;
        static constexpr std::size_t window = 64;
        static constexpr auto disarmed = std::numeric_limits<std::uint64_t>::max();

        struct Unacked {
            ControlPacket pkt;
            std::uint64_t deadline;
            std::uint32_t interval = retry_ms;
            unsigned higher_acks = 0;
        };

        std::uint64_t retransmit_at_ = disarmed;
        std::uint8_t failures_ = 0;
        std::uint64_t retry_at_ = 0;
        std::uint64_t local_sid_;
        std::uint64_t remote_sid_ = 0;
        bool server_role_;
        bool handshake_started_ = false;
        bool client_used_v3_ = false;
        std::uint8_t key_id_ = 0;
        bool soft_reset_in_progress_ = false;
        std::optional<std::uint8_t> peer_soft_reset_key_id_;
        std::uint32_t next_tx_pid_ = 1;
        std::uint32_t expected_rx_pid_ = 1;
        std::vector<std::uint32_t> pending_acks_;
        static constexpr std::size_t kMaxReorderBytes = 65536u;
        std::vector<Unacked> unacked_;
        std::vector<std::pair<std::uint32_t, Bytes>> rx_reorder_;
        std::size_t rx_reorder_bytes_ = 0;

        auto track(ControlPacket packet, std::uint64_t now) -> ControlPacket const& {
            auto deadline = after(now, retry_ms);
            retransmit_at_ = std::min(retransmit_at_, deadline);
            return unacked_.emplace_back(std::move(packet), deadline).pkt;
        }
        auto retire_acks(ControlPacket const& pkt) -> void;
        auto reset_epoch(std::uint8_t new_key_id) -> void;
    public:
        explicit ControlChannel(std::uint64_t local_sid, bool server_role = false) noexcept
            : local_sid_(local_sid), server_role_(server_role) {}

        [[nodiscard]] auto begin_client_reset(std::uint64_t now_ms) -> ControlPacket;
        [[nodiscard]] auto begin_client_reset_v3(std::uint64_t now_ms) -> ControlPacket;
        [[nodiscard]] auto make_server_reset(std::uint64_t now_ms) -> ControlPacket;

        // Live key renegotiation (CONTROL_SOFT_RESET_V1) for both client & server.
        [[nodiscard]] auto begin_soft_reset(std::uint8_t new_key_id, std::uint64_t now_ms)
            -> std::expected<ControlPacket, std::string>;
        [[nodiscard]] auto begin_next_soft_reset(std::uint64_t now_ms)
            -> std::expected<ControlPacket, std::string>;
        [[nodiscard]] auto make_soft_reset_reply(std::uint64_t now_ms)
            -> std::expected<ControlPacket, std::string>;
        auto complete_soft_reset() noexcept -> void;
        [[nodiscard]] auto should_trigger_soft_reset(DataChannel const& dc, std::uint64_t now_ms) const noexcept -> bool;

        [[nodiscard]] auto on_packet(ControlPacket pkt,
                                     bool allow_new_soft_reset = true)
            -> std::expected<std::vector<std::uint8_t>, std::string>;
        [[nodiscard]] auto available_tx_bytes() const noexcept -> std::size_t {
            return (window - unacked_.size()) * 1000u;
        }
        // The window owns each payload from its initial send through the
        // last retransmission. Encoding borrows it only during the callback.
        template<std::predicate<ControlPacket const&> Emit>
        [[nodiscard]] auto enqueue_tls_bytes(Packet data, std::uint64_t now_ms, Emit&& emit) -> bool {
            if (data.empty() || data.size() > available_tx_bytes()) return false;
            while (!data.empty()) {
                auto chunk = data.first(std::min<std::size_t>(data.size(), 1000));
                auto const& packet = track(ControlPacket{
                    .opcode = Opcode::control_v1,
                    .key_id = key_id_,
                    .session_id = local_sid_,
                    .acks = std::exchange(pending_acks_, {}),
                    .remote_session_id = remote_sid_,
                    .packet_id = next_tx_pid_++,
                    .payload = Bytes(chunk.begin(), chunk.end()),
                }, now_ms);
                if (!emit(packet)) return false;
                data = data.subspan(chunk.size());
            }
            return true;
        }
        [[nodiscard]] auto take_ack() -> std::optional<ControlPacket>;
        template<std::predicate<ControlPacket const&> Emit>
        [[nodiscard]] auto retransmit_due(std::uint64_t now, Emit&& emit) -> bool {
            if (now < retransmit_at_) return true;
            auto next = disarmed;
            for (auto& entry : unacked_) {
                if (now < entry.deadline) {
                    next = std::min(next, entry.deadline);
                    continue;
                }
                auto& packet = entry.pkt;
                if (!pending_acks_.empty() && remote_sid_ && packet.key_id == key_id_ &&
                    packet.opcode != Opcode::control_hard_reset_client_v2 &&
                    packet.opcode != Opcode::control_hard_reset_client_v3) {
                    packet.acks = std::exchange(pending_acks_, {});
                    packet.remote_session_id = remote_sid_;
                }
                if (!emit(std::as_const(packet))) return false;
                entry.higher_acks = 0;
                entry.interval = std::min(entry.interval * 2, retry_cap_ms);
                entry.deadline = after(now, entry.interval);
                next = std::min(next, entry.deadline);
            }
            retransmit_at_ = next;
            return true;
        }

        [[nodiscard]] auto server_accept_key_method2(Services const& api, KeyMethod2Client const& client,
                                                     ServerHandshakeConfig const& cfg, std::uint16_t mtu) const
            -> std::expected<ServerHandshakeResult, std::string>;
        [[nodiscard]] auto retry_at(this ControlChannel const& self) noexcept -> std::uint64_t { return self.retry_at_; }
        [[nodiscard]] auto retransmit_at(this ControlChannel const& self) noexcept -> std::optional<std::uint64_t> {
            if (self.unacked_.empty()) return std::nullopt;
            return self.retransmit_at_;
        }
        auto abort_soft_reset(this ControlChannel& self, std::uint64_t now_ms) noexcept -> void;
        [[nodiscard]] auto local_session_id() const noexcept -> std::uint64_t { return local_sid_; }
        [[nodiscard]] auto remote_session_id() const noexcept -> std::uint64_t { return remote_sid_; }
        [[nodiscard]] auto server_role() const noexcept -> bool { return server_role_; }
        [[nodiscard]] auto handshake_started() const noexcept -> bool { return handshake_started_; }
        [[nodiscard]] auto client_used_v3_reset() const noexcept -> bool { return client_used_v3_; }
        [[nodiscard]] auto key_id() const noexcept -> std::uint8_t { return key_id_; }
        [[nodiscard]] auto soft_reset_in_progress() const noexcept -> bool { return soft_reset_in_progress_; }
        [[nodiscard]] auto consume_peer_soft_reset() noexcept -> std::optional<std::uint8_t> {
            return std::exchange(peer_soft_reset_key_id_, std::nullopt);
        }
        [[nodiscard]] auto has_unacked() const noexcept -> bool { return !unacked_.empty(); }
    };

    [[nodiscard]] auto parse_static_key_v1(std::string_view pem)
        -> std::expected<std::array<std::uint8_t, 256>, std::string>;
}
