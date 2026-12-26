module tcp.connection;
import packet;
import tcp.handshake;
import tcp.receive;
import tcp.send;
import std;

namespace tcp {
    namespace {
        auto compute_wscale(std::size_t capacity) noexcept -> std::uint8_t {
            std::uint8_t shift = 0;
            while (shift < 14 && (capacity >> shift) > 65535) ++shift;
            return shift;
        }
        auto to_send_slice(SendView const& view) -> SendSlice {
            std::vector<std::uint8_t> bytes;
            bytes.reserve(view.size());
            bytes.insert(bytes.end(), view.head.begin(), view.head.end());
            bytes.insert(bytes.end(), view.tail.begin(), view.tail.end());
            return {view.sequence, std::move(bytes)};
        }
    }
    PassiveConnection::PassiveConnection(PassiveHandshake handshake, ReceiveBuffer receive, TimedSend send, std::uint64_t now)
        : handshake_(std::move(handshake)), timer_(now), receive_(std::move(receive)), send_(std::move(send)),
          now_(now), effective_mss_(handshake_.peer_mss()) {}
    auto PassiveConnection::advance(std::uint64_t now) const noexcept -> bool {
        if (now < now_) return false;
        now_ = now;
        return true;
    }
    auto PassiveConnection::accept(packet::Tcp4View syn, std::uint32_t iss, std::size_t capacity, std::uint64_t now,
                                   std::uint16_t default_mss)
        -> std::expected<PassiveConnection, ConnectionError> {
        constexpr std::size_t kMaxBufferCapacity = 4u * 1024u * 1024u;
        if (!capacity || capacity > kMaxBufferCapacity) return std::unexpected(ConnectionError::invalid_capacity);
        auto handshake = PassiveHandshake::accept(syn, iss, default_mss, compute_wscale(capacity));
        if (!handshake) return std::unexpected(ConnectionError::invalid_packet);
        auto receive = ReceiveBuffer::create(handshake->receive_next(), capacity);
        if (!receive) return std::unexpected(ConnectionError::invalid_capacity);
        auto send = TimedSend::create(handshake->send_next(), capacity);
        if (!send) return std::unexpected(ConnectionError::invalid_capacity);
        auto connection = PassiveConnection(std::move(*handshake), std::move(*receive), std::move(*send), now);
        connection.max_peer_window_ = syn.window;
        connection.initial_dscp_ = syn.dscp;
        return connection;
    }
    auto PassiveConnection::syn_ack() const -> packet::Tcp4View {
        // RFC 7323 §2.2: window in SYN-ACK itself is unscaled, clamped to 65535.
        return handshake_.syn_ack(static_cast<std::uint16_t>(std::min<std::size_t>(65535, receive_.window())));
    }
    namespace {
        auto core_segment(packet::Tcp6View v) -> packet::Tcp4View {
            return {.source_port=v.source_port,.destination_port=v.destination_port,.sequence=v.sequence,
                    .acknowledgement=v.acknowledgement,.flags=v.flags,.window=v.window,.urgent=v.urgent,
                    .options=v.options,.payload=v.payload,.dscp=v.dscp};
        }
    }
    auto PassiveConnection6::accept(packet::Tcp6View syn, std::uint32_t iss, std::size_t capacity, std::uint64_t now)
        -> std::expected<PassiveConnection6, ConnectionError> {
        auto core=PassiveConnection::accept(core_segment(syn),iss,capacity,now,1220);
        if (!core) return std::unexpected(core.error());
        return PassiveConnection6(syn,std::move(*core));
    }
    auto PassiveConnection6::as_ipv6(packet::Tcp4View v) const -> packet::Tcp6View {
        return {.source=local_,.destination=remote_,.source_port=v.source_port,.destination_port=v.destination_port,
                .sequence=v.sequence,.acknowledgement=v.acknowledgement,.flags=v.flags,.window=v.window,.urgent=v.urgent,
                .options=v.options,.payload=v.payload};
    }
    auto PassiveConnection6::input(packet::Tcp6View segment,std::uint64_t now) -> std::expected<bool,ConnectionError> {
        if (segment.source!=remote_ || segment.destination!=local_ || segment.source_port!=remote_port_ ||
            segment.destination_port!=local_port_) return std::unexpected(ConnectionError::wrong_peer);
        return core_.input(core_segment(segment),now);
    }
    auto PassiveConnection::input(packet::Tcp4View segment, std::uint64_t now) -> std::expected<bool, ConnectionError> {
        if (state_ == ConnectionState::expired) return std::unexpected(ConnectionError::expired);
        if (state_ == ConnectionState::reset) return std::unexpected(ConnectionError::reset);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        if (time_wait_deadline_ && now < time_wait_time_) return std::unexpected(ConnectionError::time_reversed);
        if (retired_) return std::unexpected(ConnectionError::expired);
        if (time_wait_deadline_ && now >= *time_wait_deadline_) {
            time_wait_time_ = now; retired_ = true;
            return std::unexpected(ConnectionError::expired);
        }
        auto outgoing = syn_ack();
        if (segment.source != outgoing.destination || segment.destination != outgoing.source ||
            segment.source_port != outgoing.destination_port || segment.destination_port != outgoing.source_port)
            return std::unexpected(ConnectionError::wrong_peer);
        if (state_ == ConnectionState::handshake) {
            auto event = timer_.poll(now);
            if (!event) return std::unexpected(ConnectionError::time_reversed);
            if (*event == HandshakeTimerEvent::expired) {
                state_ = ConnectionState::expired;
                return std::unexpected(ConnectionError::expired);
            }
        } else {
            if (fin_sent_ && now < fin_time_) return std::unexpected(ConnectionError::time_reversed);
            if (!send_.due_view(now, 0)) return std::unexpected(ConnectionError::time_reversed);
        }
        if (segment.flags & 0x04) {
            auto next = receive_.next();
            if (segment.sequence == next) {
                timer_.stop(); state_ = ConnectionState::reset;
                return std::unexpected(ConnectionError::reset);
            }
            if (static_cast<std::uint32_t>(segment.sequence - next) < receive_.window())
                return std::unexpected(ConnectionError::challenge_ack);
            return std::unexpected(ConnectionError::unacceptable);
        }
        // An unexpected SYN on a synchronized tuple cannot replace or mutate
        // the current connection. Challenge it before processing ACK or data.
        if (state_ != ConnectionState::handshake && (segment.flags & 0x02))
            return std::unexpected(ConnectionError::challenge_ack);
        bool duplicate_fin = false;
        if (state_ == ConnectionState::handshake) {
            auto result = handshake_.input(segment, receive_.window());
            if (!result) return std::unexpected(result.error() == HandshakeError::invalid_ack ? ConnectionError::invalid_ack
                : result.error() == HandshakeError::invalid_sequence ? ConnectionError::unacceptable : ConnectionError::invalid_packet);
            if (!*result) return false;
            timer_.stop(); state_ = ConnectionState::established;
            auto scaled_win = static_cast<std::uint32_t>(segment.window) << handshake_.peer_window_scale();
            peer_window_ = scaled_win;
            max_peer_window_ = std::max(max_peer_window_, scaled_win);
            window_sequence_ = segment.sequence; window_ack_ = segment.acknowledgement;
            send_.set_peer_window(scaled_win);
            (void)send_.due_view(now, 0);
        } else {
            if (segment.flags != 0x10 && segment.flags != 0x18 && segment.flags != 0x11 && segment.flags != 0x19)
                return std::unexpected(ConnectionError::unsupported);
            if (!packet::parse_tcp_options(segment.options)) return std::unexpected(ConnectionError::invalid_packet);
            // Validate sequence space before accepting ACK or window updates.
            if (segment.payload.size() > 65535) return std::unexpected(ConnectionError::unacceptable);
            auto length = static_cast<std::uint32_t>(segment.payload.size()) + ((segment.flags & 1) ? 1u : 0u);
            auto next = receive_.next();
            auto window = receive_.window();
            auto in_window = [&](std::uint32_t sequence) { return static_cast<std::uint32_t>(sequence - next) < window; };
            bool acceptable = length == 0 ? (window ? in_window(segment.sequence) : segment.sequence == next)
                : window && (in_window(segment.sequence) || in_window(segment.sequence + length - 1));
            // The retransmission may include the data that originally preceded FIN.
            if (!acceptable && state_ == ConnectionState::peer_closed && (segment.flags & 1) &&
                segment.sequence + static_cast<std::uint32_t>(segment.payload.size()) + 1 == next) {
                acceptable = true; duplicate_fin = true;
            }
            if (!acceptable) return std::unexpected(ConnectionError::unacceptable);
            auto ack_before = [](std::uint32_t a, std::uint32_t b) {
                return a != b && static_cast<std::uint32_t>(b - a) < 0x80000000u;
            };
            auto una = fin_acked_ ? fin_sequence_ + 1 : send_.una();
            if (ack_before(segment.acknowledgement, una) &&
                static_cast<std::uint32_t>(una - segment.acknowledgement) > max_peer_window_)
                return std::unexpected(ConnectionError::invalid_ack);
            auto stale_ack = ack_before(segment.acknowledgement, send_.una());
            if (!stale_ack && fin_sent_ && segment.acknowledgement == fin_sequence_ + 1) {
                fin_time_ = now; fin_acked_ = true; fin_retries_ = 0;
                if (reader_detached_ && !receive_.finished() && !detach_deadline_)
                    detach_deadline_ = now > std::numeric_limits<std::uint64_t>::max() - kFinWait2TimeoutMs
                        ? std::numeric_limits<std::uint64_t>::max() : now + kFinWait2TimeoutMs;
            } else if (!stale_ack) {
                auto scaled_win = static_cast<std::uint32_t>(segment.window) << handshake_.peer_window_scale();
                bool carries_data_or_ctrl = !segment.payload.empty() || ((segment.flags & 0x03u) != 0);
                auto acknowledged = send_.acknowledge(segment.acknowledgement, now, carries_data_or_ctrl, scaled_win);
                if (!acknowledged) return std::unexpected(acknowledged.error() == SendError::time_reversed
                    ? ConnectionError::time_reversed : ConnectionError::invalid_ack);
            }
            auto newer_sequence = ack_before(window_sequence_, segment.sequence);
            auto same_sequence = window_sequence_ == segment.sequence;
            if (!stale_ack && (newer_sequence || (same_sequence && !ack_before(segment.acknowledgement, window_ack_)))) {
                auto scaled_win = static_cast<std::uint32_t>(segment.window) << handshake_.peer_window_scale();
                peer_window_ = scaled_win;
                max_peer_window_ = std::max(max_peer_window_, scaled_win);
                window_sequence_ = segment.sequence; window_ack_ = segment.acknowledgement;
                if (peer_window_) { probe_deadline_.reset(); probe_rto_ = 1000; probe_retries_ = 0; }
            }
        }
        (void)receive_.insert(segment.sequence, segment.payload);
        if (segment.flags & 1) {
            auto fin_sequence = segment.sequence + static_cast<std::uint32_t>(segment.payload.size());
            (void)receive_.insert_fin(fin_sequence);
        }
        if (reader_detached_) drain_receive();
        if (receive_.finished()) state_ = ConnectionState::peer_closed;
        update_close(now, duplicate_fin);
        return true;
    }
    auto PassiveConnection::drain_receive() noexcept -> void {
        if (receive_.ready() == 0) return;
        std::array<std::uint8_t, 512> sink;
        while (receive_.read(sink) > 0) {}
    }
    auto PassiveConnection::detach_reader() noexcept -> void {
        reader_detached_ = true;
        drain_receive();
        if (fin_acked_ && receive_.finished() && send_.queued() == 0) {
            receive_.release_storage();
            send_.release_storage();
        } else if (fin_acked_ && !receive_.finished() && !detach_deadline_) {
            detach_deadline_ = now_ > std::numeric_limits<std::uint64_t>::max() - kFinWait2TimeoutMs
                ? std::numeric_limits<std::uint64_t>::max() : now_ + kFinWait2TimeoutMs;
        }
    }
    auto PassiveConnection::poll(std::uint64_t now) -> std::expected<HandshakeTimerEvent, ConnectionError> {
        if (state_ == ConnectionState::expired) return std::unexpected(ConnectionError::expired);
        if (state_ != ConnectionState::handshake) return std::unexpected(ConnectionError::unsupported);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        auto event = timer_.poll(now);
        if (!event) return std::unexpected(ConnectionError::time_reversed);
        if (*event == HandshakeTimerEvent::expired) state_ = ConnectionState::expired;
        return *event;
    }
    auto PassiveConnection::retransmitted(std::uint64_t now) -> std::expected<void, ConnectionError> {
        if (state_ != ConnectionState::handshake) return std::unexpected(ConnectionError::unsupported);
        auto event = poll(now);
        if (!event) return std::unexpected(event.error());
        if (*event == HandshakeTimerEvent::expired) return std::unexpected(ConnectionError::expired);
        if (*event != HandshakeTimerEvent::retransmit) return std::unexpected(ConnectionError::unsupported);
        auto result = timer_.retransmitted(now);
        if (!result) return std::unexpected(result.error() == HandshakeTimerError::time_reversed
            ? ConnectionError::time_reversed : ConnectionError::unsupported);
        return {};
    }
    auto PassiveConnection::ack(std::size_t max_options) const -> packet::Tcp4View {
        auto result = syn_ack();
        result.sequence = send_.next() + (fin_sent_ ? 1u : 0u);
        result.acknowledgement = receive_.next();
        result.flags = 0x10;
        result.window = static_cast<std::uint16_t>(std::min<std::size_t>(65535, receive_.window() >> handshake_.local_window_scale()));
        result.options = {};
        if (handshake_.sack_permitted() && receive_.has_gaps())
            result.options = receive_.sack_options(std::span(ack_opts_).first(std::min(ack_opts_.size(), max_options)));
        return result;
    }
    auto PassiveConnection::abort(std::uint64_t now) noexcept -> std::expected<void, ConnectionError> {
        if (state_ != ConnectionState::established && state_ != ConnectionState::peer_closed)
            return std::unexpected(ConnectionError::unsupported);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        state_ = ConnectionState::reset;
        return {};
    }
    auto PassiveConnection::enqueue(std::span<std::uint8_t const> data) -> std::expected<void, ConnectionError> {
        if ((state_ != ConnectionState::established && state_ != ConnectionState::peer_closed) || close_requested_)
            return std::unexpected(ConnectionError::unsupported);
        if (!send_.enqueue(data)) return std::unexpected(ConnectionError::capacity);
        return {};
    }
    auto PassiveConnection::unsent_view(std::size_t maximum) const noexcept -> SendView {
        if (state_ != ConnectionState::established && state_ != ConnectionState::peer_closed) return send_.unsent_view(0);
        auto allowance = peer_window_ > send_.in_flight() ? peer_window_ - send_.in_flight() : 0;
        return send_.unsent_view(std::min({maximum, allowance, static_cast<std::size_t>(effective_mss_)}));
    }
    auto PassiveConnection::unsent(std::size_t maximum) const -> SendSlice {
        return to_send_slice(unsent_view(maximum));
    }
    auto PassiveConnection::sent(std::size_t count, std::uint64_t now) -> std::expected<void, ConnectionError> {
        if (state_ != ConnectionState::established && state_ != ConnectionState::peer_closed) return std::unexpected(ConnectionError::unsupported);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        auto allowance = peer_window_ > send_.in_flight() ? peer_window_ - send_.in_flight() : 0;
        auto available = std::min({allowance, send_.queued() - send_.in_flight(),
                                   static_cast<std::size_t>(effective_mss_)});
        if (count > available) return std::unexpected(ConnectionError::unsupported);
        auto result = send_.sent(count, now);
        if (!result) return std::unexpected(result.error() == SendError::time_reversed ? ConnectionError::time_reversed : ConnectionError::unsupported);
        return {};
    }
    auto PassiveConnection::send_due_view(std::uint64_t now, std::size_t maximum) noexcept -> std::expected<std::optional<SendView>, ConnectionError> {
        if (state_ == ConnectionState::expired) return std::unexpected(ConnectionError::expired);
        if (state_ != ConnectionState::established && state_ != ConnectionState::peer_closed) return std::unexpected(ConnectionError::unsupported);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        if (send_.expired(now)) {
            state_ = ConnectionState::expired;
            drain_receive(); receive_.release_storage(); send_.release_storage();
            return std::unexpected(ConnectionError::expired);
        }
        auto result = send_.due_view(now, std::min({maximum, static_cast<std::size_t>(peer_window_),
                                                    static_cast<std::size_t>(effective_mss_)}));
        if (!result) return std::unexpected(ConnectionError::time_reversed);
        return *result;
    }
    auto PassiveConnection::send_due(std::uint64_t now, std::size_t maximum) -> std::expected<std::optional<SendSlice>, ConnectionError> {
        auto view = send_due_view(now, maximum);
        if (!view) return std::unexpected(view.error());
        if (!*view) return std::optional<SendSlice>{};
        return std::optional<SendSlice>{to_send_slice(**view)};
    }
    auto PassiveConnection::send_retransmitted(std::uint64_t now) -> std::expected<void, ConnectionError> {
        if (state_ == ConnectionState::expired) return std::unexpected(ConnectionError::expired);
        if (state_ != ConnectionState::established && state_ != ConnectionState::peer_closed) return std::unexpected(ConnectionError::unsupported);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        if (!peer_window_) return std::unexpected(ConnectionError::unsupported);
        auto result = send_.retransmitted(now);
        if (!result) return std::unexpected(result.error() == SendError::time_reversed ? ConnectionError::time_reversed : ConnectionError::unsupported);
        return {};
    }
    auto PassiveConnection::probe_due_view(std::uint64_t now) noexcept -> std::expected<std::optional<SendView>, ConnectionError> {
        if (state_ == ConnectionState::expired) return std::unexpected(ConnectionError::expired);
        if (state_ != ConnectionState::established && state_ != ConnectionState::peer_closed)
            return std::unexpected(ConnectionError::unsupported);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        if (!send_.due_view(now, 0)) return std::unexpected(ConnectionError::time_reversed);
        if (probe_deadline_ && now < probe_time_) return std::unexpected(ConnectionError::time_reversed);
        if (peer_window_ || (!send_.queued() && (!close_requested_ || fin_sent_))) {
            probe_deadline_.reset(); probe_rto_ = 1000; probe_retries_ = 0;
            return std::optional<SendView>{};
        }
        probe_time_ = now;
        if (!probe_deadline_) {
            probe_deadline_ = now > std::numeric_limits<std::uint64_t>::max() - probe_rto_
                ? std::numeric_limits<std::uint64_t>::max() : now + probe_rto_;
            return std::optional<SendView>{};
        }
        if (now < *probe_deadline_) return std::optional<SendView>{};
        if (probe_retries_ >= kMaxProbeRetries) {
            state_ = ConnectionState::expired;
            drain_receive(); receive_.release_storage(); send_.release_storage();
            return std::unexpected(ConnectionError::expired);
        }
        if (send_.in_flight()) return std::optional<SendView>{send_.retransmit_view(1)};
        if (send_.queued()) return std::optional<SendView>{send_.unsent_view(1)};
        return std::optional<SendView>{SendView{send_.next() - 1, {}, {}}};
    }
    auto PassiveConnection::probe_due(std::uint64_t now) -> std::expected<std::optional<SendSlice>, ConnectionError> {
        auto view = probe_due_view(now);
        if (!view) return std::unexpected(view.error());
        if (!*view) return std::optional<SendSlice>{};
        return std::optional<SendSlice>{to_send_slice(**view)};
    }
    auto PassiveConnection::probe_sent(std::uint64_t now) -> std::expected<void, ConnectionError> {
        auto probe = probe_due_view(now);
        if (!probe) return std::unexpected(probe.error());
        if (!*probe) return std::unexpected(ConnectionError::unsupported);
        if (!send_.in_flight() && !(**probe).empty()) {
            if (!send_.sent(1, now)) return std::unexpected(ConnectionError::time_reversed);
        }
        ++probe_retries_;
        probe_rto_ = std::min<std::uint64_t>(probe_rto_ * 2, 60000);
        probe_deadline_ = now > std::numeric_limits<std::uint64_t>::max() - probe_rto_
            ? std::numeric_limits<std::uint64_t>::max() : now + probe_rto_;
        return {};
    }
    auto PassiveConnection::close_send() noexcept -> std::expected<void, ConnectionError> {
        if (state_ != ConnectionState::established && state_ != ConnectionState::peer_closed)
            return std::unexpected(ConnectionError::unsupported);
        close_requested_ = true;
        return {};
    }
    auto PassiveConnection::fin_ready() const noexcept -> bool {
        return (state_ == ConnectionState::established || state_ == ConnectionState::peer_closed) &&
               close_requested_ && !fin_sent_ && send_.queued() == 0 && peer_window_ != 0;
    }
    auto PassiveConnection::fin(std::size_t max_options) const -> packet::Tcp4View {
        auto result = ack(max_options); result.sequence = fin_sent_ ? fin_sequence_ : send_.next(); result.flags = 0x11;
        return result;
    }
    auto PassiveConnection::fin_sent(std::uint64_t now) noexcept -> std::expected<void, ConnectionError> {
        if (!fin_ready()) return std::unexpected(ConnectionError::unsupported);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        if (!send_.due_view(now, 0)) return std::unexpected(ConnectionError::time_reversed);
        fin_sequence_ = send_.next(); active_close_ = !receive_.finished(); fin_sent_ = true; fin_time_ = now; fin_retries_ = 0;
        fin_deadline_ = now > std::numeric_limits<std::uint64_t>::max() - fin_rto_
            ? std::numeric_limits<std::uint64_t>::max() : now + fin_rto_;
        return {};
    }
    auto PassiveConnection::fin_due(std::uint64_t now) const noexcept -> std::expected<bool, ConnectionError> {
        if (state_ == ConnectionState::expired) return std::unexpected(ConnectionError::expired);
        if (!fin_sent_ || fin_acked_ || state_ == ConnectionState::reset) return std::unexpected(ConnectionError::unsupported);
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        if (now < fin_time_) return std::unexpected(ConnectionError::time_reversed);
        if (now >= fin_deadline_ && fin_retries_ >= kMaxFinRetries) return std::unexpected(ConnectionError::expired);
        return now >= fin_deadline_;
    }
    auto PassiveConnection::fin_retransmitted(std::uint64_t now) noexcept -> std::expected<void, ConnectionError> {
        auto due = fin_due(now);
        if (!due) return std::unexpected(due.error());
        if (!*due) return std::unexpected(ConnectionError::unsupported);
        ++fin_retries_;
        fin_time_ = now; fin_rto_ = std::min<std::uint64_t>(fin_rto_ * 2, 60000);
        fin_deadline_ = now > std::numeric_limits<std::uint64_t>::max() - fin_rto_
            ? std::numeric_limits<std::uint64_t>::max() : now + fin_rto_;
        return {};
    }
    auto PassiveConnection::update_close(std::uint64_t now, bool duplicate_fin) noexcept -> void {
        if (!active_close_ || !fin_acked_ || !receive_.finished()) return;
        if (!time_wait_deadline_ || duplicate_fin) {
            constexpr std::uint64_t wait_ms = 120000;
            time_wait_deadline_ = now > std::numeric_limits<std::uint64_t>::max() - wait_ms
                ? std::numeric_limits<std::uint64_t>::max() : now + wait_ms;
        }
        time_wait_time_ = now;
        if (receive_.ready() == 0 && send_.queued() == 0) {
            receive_.release_storage();
            send_.release_storage();
        }
    }
    auto PassiveConnection::reclaimable(std::uint64_t now) noexcept -> std::expected<bool, ConnectionError> {
        if (!advance(now)) return std::unexpected(ConnectionError::time_reversed);
        if (time_wait_deadline_) {
            if (now < time_wait_time_) return std::unexpected(ConnectionError::time_reversed);
            time_wait_time_ = now;
        }
        if (reader_detached_ && fin_acked_ && !receive_.finished() && !detach_deadline_)
            detach_deadline_ = now > std::numeric_limits<std::uint64_t>::max() - kFinWait2TimeoutMs
                ? std::numeric_limits<std::uint64_t>::max() : now + kFinWait2TimeoutMs;
        bool timed_out = (state_ == ConnectionState::established || state_ == ConnectionState::peer_closed) &&
            (send_.expired(now) ||
             (probe_retries_ >= kMaxProbeRetries && probe_deadline_ && now >= *probe_deadline_) ||
             (fin_sent_ && !fin_acked_ && fin_retries_ >= kMaxFinRetries && now >= fin_deadline_) ||
             (reader_detached_ && fin_acked_ && !receive_.finished() && detach_deadline_ && now >= *detach_deadline_));
        if (timed_out) {
            state_ = ConnectionState::expired;
            drain_receive(); receive_.release_storage(); send_.release_storage();
            retired_ = true;
            return true;
        }
        if (reader_detached_) drain_receive();
        if (!fin_acked_ || !receive_.finished() || receive_.ready()) return false;
        bool ready = !active_close_ || (time_wait_deadline_ && now >= *time_wait_deadline_);
        if (ready) retired_ = true;
        return ready;
    }
}
