export module tuic.application;
import std;
import crypto;
import tuic.wire;
export import tuic.transport_options;
import quic.connection;
import ngtcp2;
export import tuic.stream_output;
import tuic.stream_input;
import tuic.early_data;

export namespace tuic {
    struct UserCredential {
        std::array<std::uint8_t, 16> uuid{}; std::string password; std::string name;
        UserCredential() = default;
        UserCredential(std::array<std::uint8_t, 16> u, std::string p, std::string n = {}) : uuid(u), password(std::move(p)), name(std::move(n)) {}
        UserCredential(UserCredential const&) = default;
        UserCredential(UserCredential&& o) noexcept : uuid(o.uuid), password(std::move(o.password)), name(std::move(o.name)) { crypto::cleanse(o.uuid); }
        auto operator=(UserCredential const& o) -> UserCredential& { if (this != &o) { cleanse(); uuid = o.uuid; password = o.password; name = o.name; } return *this; }
        auto operator=(UserCredential&& o) noexcept -> UserCredential& { if (this != &o) { cleanse(); uuid = o.uuid; password = std::move(o.password); name = std::move(o.name); crypto::cleanse(o.uuid); } return *this; }
        ~UserCredential() { cleanse(); }
    private:
        auto cleanse() noexcept -> void { crypto::cleanse(uuid); if (!password.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(password.data()), password.size()}); }
    };
    struct StreamHandle { std::uint32_t slot = 0; std::uint64_t generation = 0; auto operator==(StreamHandle const&) const noexcept -> bool = default; };
    struct IncomingUdpPacket { std::uint16_t assoc_id = 0; TargetAddress destination{}; std::vector<std::uint8_t> payload; bool over_stream = false; };

    template<class Tls, class Hooks, std::size_t Streams = 64, std::size_t Window = 32768>
    class Application {
        static_assert((Streams == 0 || Streams <= 65535) && Window >= 4096);
        static constexpr bool kDynamicStreams = (Streams == 0);
    public:
        using Transport = quic::Connection<Tls, Application>;
        static constexpr std::size_t max_streams = Streams, initial_max_streams = Streams ? Streams : std::size_t{1024}, stream_window = Window, max_datagram_queue = 256;
        static constexpr std::size_t buffer_capacity = Window * 2;
        static constexpr std::size_t rx_buffer_capacity = Window >= 262144 ? std::size_t{2 * 1024 * 1024} : Window * 2;

        enum class Phase : std::uint8_t { header, ready, closed };

        static constexpr std::uint32_t kNoTx = std::numeric_limits<std::uint32_t>::max();
        struct StreamState {
            std::int64_t id = -1;
            std::uint64_t generation = 0;
            std::uint32_t slot = 0, active_pos = 0, tx_prev = kNoTx, tx_next = kNoTx;
            bool uni = false, local = false, window_expanded = false, tx_queued = false;
            Phase phase = Phase::ready;
            detail::StreamRx<rx_buffer_capacity> rx;
            detail::StreamOutput<buffer_capacity> tx;
            std::size_t deferred_rx_credit = 0; std::uint64_t pre_auth_max_offset = 0;
            bool local_fin = false, fin_queued = false, peer_fin = false, reset_flag = false;
            bool accepted_connect = false, pending_connect = false, uni_done = false, released = false, needs_reopen = false;
            TargetAddress target{};
            StreamState(std::int64_t sid, std::uint64_t gen, std::uint32_t sl, bool u, bool loc, Phase ph) noexcept
                : id(sid), generation(gen), slot(sl), uni(u), local(loc), phase(ph) {}
        };

    private:
        using StreamStorage = std::conditional_t<kDynamicStreams, std::vector<std::unique_ptr<StreamState>>, std::array<std::unique_ptr<StreamState>, Streams ? Streams : 1>>;
        using ActiveStorage = std::conditional_t<kDynamicStreams, std::vector<std::uint32_t>, std::array<std::uint32_t, Streams ? Streams : 1>>;
        Tls& tls_; Hooks& hooks_; Transport* transport_ = nullptr; bool server_ = false;
        std::array<std::uint8_t, 16> client_uuid_{}; std::string client_password_;
        std::span<UserCredential const> server_users_; detail::UserIndex const* server_user_index_ = nullptr;
        StreamStorage streams_{}; ActiveStorage active_slots_{}; std::vector<std::uint32_t> free_slots_{};
        std::deque<std::vector<std::uint8_t>> datagrams_{};
        std::uint16_t next_pkt_id_ = 1;
        std::uint64_t next_gen_ = 1, time_ = 0, auth_timeout_ns_ = 5'000'000'000ULL, auth_deadline_ns_ = 0;
        std::uint32_t tx_head_ = kNoTx, tx_tail_ = kNoTx;
        std::size_t active_count_ = 0, tx_count_ = 0, pre_auth_rx_bytes_ = 0, deferred_conn_credit_ = 0, pre_auth_freed_bidi_ = 0, pre_auth_freed_uni_ = 0;
        bool handshake_ = false, authenticated_ = false, auth_failed_ = false, auth_flushed_ = false, stopping_ = false, joined_ = false, issue_tickets_ = false, tickets_issued_ = false;
        std::int64_t auth_stream_id_ = -1; std::deque<std::vector<std::uint8_t>> early_datagrams_{};
        std::vector<std::int64_t> dataless_peer_resets_{};
        static inline char credited_stream_sentinel_ = 0, dataless_reset_sentinel_ = 0;
        detail::EarlyDataState early_{};
        std::optional<std::size_t> auth_user_;
        std::uint16_t max_udp_payload_ = 0;
        UdpDefragmenter defrag_{};
        auto update_max_udp_payload() noexcept -> void {
            if (!transport_ || !transport_->active()) return;
            auto* peer = ngtcp2::ngtcp2_conn_get_remote_transport_params2(transport_->native());
            max_udp_payload_ = (peer && peer->max_datagram_frame_size > 16)
                ? static_cast<std::uint16_t>(std::min<std::uint64_t>(peer->max_datagram_frame_size - 16, 1136)) : std::uint16_t{0};
        }
        auto datagram_budget(std::size_t out_size) const noexcept -> std::size_t {
            if (!max_udp_payload_ || !transport_ || !transport_->active()) return 0;
            auto limit = std::min(out_size, ngtcp2::ngtcp2_conn_get_path_max_tx_udp_payload_size2(transport_->native()));
            return limit > 64 ? std::min<std::size_t>(max_udp_payload_, limit - 64) : 0;
        }
        auto signal() noexcept -> void { static_assert(noexcept(hooks_.changed())); hooks_.changed(); }
        auto credit(std::int64_t id, std::size_t n, StreamState* st = nullptr) -> int {
            if (!transport_ || !transport_->active() || !n) return 0;
            if (server_ && !authenticated_) { deferred_conn_credit_ += n; if (st) st->deferred_rx_credit += n; return 0; }
            auto err = ngtcp2::ngtcp2_conn_extend_max_stream_offset(transport_->native(), id, n);
            if (!err) ngtcp2::ngtcp2_conn_extend_max_offset(transport_->native(), n);
            return err;
        }
        auto find(std::int64_t id) noexcept -> StreamState* { for (std::size_t i = 0; i < active_count_; ++i) if (auto& s = streams_[active_slots_[i]]; s->id == id) return s.get(); return nullptr; }
        auto resolve(std::int64_t id, void* owner) noexcept -> StreamState* {
            if (owner == &credited_stream_sentinel_ || owner == &dataless_reset_sentinel_) return nullptr;
            auto* s = static_cast<StreamState*>(owner); return s && s->id == id ? s : find(id);
        }
        auto set_user_data(std::int64_t id, void* ptr) noexcept -> void { if (transport_ && transport_->native() && id >= 0) (void)ngtcp2::ngtcp2_conn_set_stream_user_data(transport_->native(), id, ptr); }
        auto clear_user_data(std::int64_t id) noexcept -> void { set_user_data(id, nullptr); }
        auto is_peer_initiated(std::int64_t id) const noexcept -> bool { return id >= 0 && (server_ ? ((id & 1) == 0) : ((id & 1) == 1)); }
        auto credit_peer_stream(bool uni) noexcept -> void {
            if (!transport_ || !transport_->active()) return;
            if (server_ && !authenticated_) { if (uni) ++pre_auth_freed_uni_; else ++pre_auth_freed_bidi_; }
            else if (uni) ngtcp2::ngtcp2_conn_extend_max_streams_uni(transport_->native(), 1);
            else ngtcp2::ngtcp2_conn_extend_max_streams_bidi(transport_->native(), 1);
        }
        auto get(StreamHandle h) noexcept -> StreamState* { return (h.slot < streams_.size() && streams_[h.slot] && !streams_[h.slot]->released && streams_[h.slot]->generation == h.generation) ? streams_[h.slot].get() : nullptr; }
        auto get(StreamHandle h) const noexcept -> StreamState const* { return (h.slot < streams_.size() && streams_[h.slot] && !streams_[h.slot]->released && streams_[h.slot]->generation == h.generation) ? streams_[h.slot].get() : nullptr; }
        auto allocate_slot(std::int64_t id, bool uni, bool local, Phase phase) noexcept -> std::optional<StreamHandle> {
            if (!next_gen_) return {};
            try {
                auto created = std::make_unique<StreamState>(id, next_gen_, 0, uni, local, phase);
                std::uint32_t i = 0;
                if constexpr (kDynamicStreams) {
                    if (!free_slots_.empty()) { i = free_slots_.back(); free_slots_.pop_back(); }
                    else { auto const next = streams_.size() + 1; if (active_slots_.size() < next) active_slots_.resize(next); free_slots_.reserve(next); streams_.emplace_back(); i = static_cast<std::uint32_t>(next - 1); }
                } else {
                    auto it = std::ranges::find_if(streams_, [](auto const& p) { return !p; });
                    if (it == streams_.end()) return {};
                    i = static_cast<std::uint32_t>(it - streams_.begin());
                }
                auto gen = next_gen_++; created->slot = i; created->active_pos = static_cast<std::uint32_t>(active_count_);
                active_slots_[active_count_++] = i; streams_[i] = std::move(created); return StreamHandle{i, gen};
            } catch (...) { return {}; }
        }
        auto release_raw_slot(std::size_t idx) noexcept -> void {
            auto& slot = streams_[idx]; if (!slot) return;
            detail::UniInput::tx_remove(*this, static_cast<std::uint32_t>(idx));
            auto const pos = slot->active_pos, last = active_slots_[--active_count_];
            if (pos < active_count_) { active_slots_[pos] = last; streams_[last]->active_pos = pos; }
            slot.reset(); if constexpr (kDynamicStreams) try { free_slots_.push_back(static_cast<std::uint32_t>(idx)); } catch (...) {}
        }
        auto rebuild_active_slots() noexcept -> void {
            active_count_ = 0;
            if constexpr (kDynamicStreams) free_slots_.clear();
            for (std::size_t i = 0; i < streams_.size(); ++i)
                if (streams_[i]) { streams_[i]->active_pos = static_cast<std::uint32_t>(active_count_); active_slots_[active_count_++] = static_cast<std::uint32_t>(i); }
                else if constexpr (kDynamicStreams) try { free_slots_.push_back(static_cast<std::uint32_t>(i)); } catch (...) {}
            detail::UniInput::tx_rebuild(*this);
        }
        auto free_slot(std::unique_ptr<StreamState>& slot) noexcept -> void {
            if (!slot) return;
            bool const peer = !slot->local, uni = slot->uni;
            set_user_data(slot->id, peer ? &credited_stream_sentinel_ : nullptr); release_raw_slot(slot->slot);
            if (peer) credit_peer_stream(uni);
        }
        friend struct detail::UniInput;
        auto handle_uni_complete(StreamState& s) -> int {
            bool const was_auth = authenticated_; auto err = detail::UniInput::handle_complete(*this, s);
            if (!err && !was_auth && authenticated_ && transport_ && transport_->active())
                for (std::size_t i = dataless_peer_resets_.size(); i > 0; ) {
                    auto sid = dataless_peer_resets_[--i];
                    if ((sid & 2) == 0) (void)ngtcp2::ngtcp2_conn_shutdown_stream(transport_->native(), 0, sid, 0);
                    if (i > dataless_peer_resets_.size()) i = dataless_peer_resets_.size();
                }
            return err;
        }

        auto process_packet_wire(std::span<std::uint8_t const> wire, bool over_stream) -> int {
            if (!authenticated_) {
                if (server_ && !auth_failed_ && early_datagrams_.size() < kTuicPreAuthMaxDatagrams &&
                    wire.size() <= kTuicPreAuthMaxDatagramBytes)
                    early_datagrams_.emplace_back(wire.begin(), wire.end());
                return 0;
            }
            auto parsed = decode_packet(wire);
            if (!parsed) return ngtcp2::err_callback_failure;
            auto ready = defrag_.feed(*parsed, time_);
            if (!ready) {
                auto e = ready.error();
                return (e == WireError::duplicate || e == WireError::conflict || e == WireError::too_large) ? 0 : ngtcp2::err_callback_failure;
            }
            if (*ready) {
                hooks_.udp_packet(IncomingUdpPacket{(*ready)->assoc_id, std::move((*ready)->destination), std::move((*ready)->payload), over_stream});
                signal();
            }
            return 0;
        }

        auto flush_one_stream(StreamState& s, std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path, std::optional<std::size_t> budget) -> std::expected<std::size_t, int> { return detail::UniInput::flush_one_stream(*this, s, out, now, path, budget); }
        auto flush_stream(std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path) -> std::expected<std::size_t, int> { return detail::UniInput::flush_stream(*this, out, now, path); }
    public:
        Application(Tls& tls, Hooks& hooks, std::array<std::uint8_t, 16> uuid, std::string password) : tls_(tls), hooks_(hooks), server_(false), client_uuid_(uuid), client_password_(std::move(password)) {}
        Application(Tls& tls, Hooks& hooks, std::span<UserCredential const> users, detail::UserIndex const* user_index = nullptr) : tls_(tls), hooks_(hooks), server_(true), server_users_(users), server_user_index_(user_index) {}
        ~Application() { if (!client_password_.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(client_password_.data()), client_password_.size()}); crypto::cleanse(client_uuid_); }
        Application(Application const&) = delete; auto operator=(Application const&) -> Application& = delete;

        auto attach(Transport& t) noexcept -> void { transport_ = &t; }
        auto time(std::uint64_t now) noexcept -> void { time_ = now; }
        auto set_auth_timeout(std::chrono::milliseconds timeout, std::uint64_t now_ns, std::chrono::milliseconds handshake) noexcept -> void {
            auth_timeout_ns_ = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(timeout).count());
            auto init_ns = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(std::max(handshake, timeout)).count());
            time_ = now_ns; auth_deadline_ns_ = now_ns + init_ns;
        }
        auto next_expiry() const noexcept -> std::optional<std::chrono::steady_clock::time_point> {
            if (!server_ || authenticated_ || !auth_deadline_ns_) return std::nullopt;
            return std::chrono::steady_clock::time_point(std::chrono::nanoseconds(auth_deadline_ns_));
        }
        [[nodiscard]] auto auth_expired() const noexcept -> bool {
            return server_ && !authenticated_ && auth_deadline_ns_ != 0 && time_ >= auth_deadline_ns_;
        }
        auto fail_auth_if_expired() noexcept -> bool {
            if (!auth_expired()) return false;
            auth_failed_ = true; early_datagrams_.clear(); early_.server_early_uni_packets.clear(); return true;
        }
        auto expire(std::uint64_t now_ns) noexcept -> int { time_ = now_ns; return fail_auth_if_expired() ? ngtcp2::err_callback_failure : 0; }
        auto stamp_connection_id(std::span<std::uint8_t> cid) noexcept -> void { if constexpr (requires { hooks_.stamp_connection_id(cid); }) hooks_.stamp_connection_id(cid); }
        auto request_stop() noexcept -> void { if (!std::exchange(stopping_, true)) { hooks_.transport_closed(); signal(); } }
        auto stopping() const noexcept -> bool { return stopping_; }
        auto joined() noexcept -> void { joined_ = true; }
        auto drain() noexcept -> void {}
        auto authenticated() const noexcept -> bool { return authenticated_; }
        auto ready_for_traffic(bool zero_rtt) const noexcept -> bool { return authenticated_ || (!server_ && zero_rtt && early_.client_can_send()); }
        auto early_offered() const noexcept -> bool { return early_.offered; }
        auto early_accepted() const noexcept -> bool { return early_.accepted || early_.server_early_accepted; }
        auto early_rejected() const noexcept -> bool { return early_.rejected; }
        auto set_issue_tickets(bool enable) noexcept -> void { issue_tickets_ = enable; }
        auto allow_early_data() noexcept -> void { update_max_udp_payload(); early_.allow_client(); signal(); }
        auto accept_early_data() noexcept -> void { early_.accept_client(); signal(); }
        auto reject_early_data() -> void {
            struct Rebuild { Application& self; ~Rebuild() noexcept { self.rebuild_active_slots(); } } guard{*this};
            early_.reject_client(transport_ ? transport_->native() : nullptr, streams_, datagrams_);
            signal();
        }
        auto accept_server_early_data() noexcept -> void { early_.accept_server(); }
        auto auth_failed() const noexcept -> bool { return auth_failed_; }
        auto auth_user() const noexcept -> std::optional<std::size_t> { return auth_user_; }
        auto max_udp_payload() const noexcept -> std::uint16_t { return max_udp_payload_; }

        auto open_uni_write(std::span<std::uint8_t const> wire, std::int64_t* out_id = nullptr, bool for_auth = false) -> bool {
            if (!server_ && !authenticated_ && !for_auth && ((!kDynamicStreams && active_count_ + 1 >= Streams) || ngtcp2_abi::ngtcp2_conn_get_streams_uni_left2(transport_->native()) <= 1)) return false;
            auto slot = allocate_slot(-1, true, true, Phase::ready);
            if (!slot) return false;
            auto* s = get(*slot);
            if (ngtcp2::ngtcp2_conn_open_uni_stream(transport_->native(), &s->id, s)) { release_raw_slot(slot->slot); return false; }
            if (!s->tx.append(wire)) { release_stream(*slot); return false; }
            s->local_fin = true; detail::UniInput::tx_push(*this, s->slot);
            if (out_id) *out_id = s->id; return true;
        }
        auto handshake_complete(Transport& t) -> int {
            if (stopping_ || auth_failed_ || &t != transport_ || !tls_.complete() || fail_auth_if_expired()) return ngtcp2::err_callback_failure;
            update_max_udp_payload(); handshake_ = true;
            if (!server_) {
                auto exp = tls_.exporter_master(); if (!exp) return ngtcp2::err_callback_failure;
                auto token = derive_auth_token(exp->hash, exp->secret, client_uuid_, client_password_);
                if (!token) return ngtcp2::err_callback_failure;
                auto wire = encode_authenticate(Authenticate{client_uuid_, *token});
                if (!open_uni_write(wire, &auth_stream_id_, true)) return ngtcp2::err_callback_failure;
                authenticated_ = true;
                if (auto err = early_.reopen_rejected_streams(t.native(), streams_)) return err;
                detail::UniInput::tx_rebuild(*this);
            } else {
                if (!authenticated_ && auth_timeout_ns_) auth_deadline_ns_ = time_ + auth_timeout_ns_;
                if constexpr (requires { tls_.issue_early_ticket(t, 86400u, 2u); }) {
                    if (issue_tickets_ && authenticated_ && !tickets_issued_) { tickets_issued_ = true; (void)tls_.issue_early_ticket(t, 86400u, 2u); }
                }
            }
            signal(); return 0;
        }
        auto handshake_confirmed(Transport&) -> int { return 0; }
        auto open_connect(TargetAddress const& target) -> std::expected<StreamHandle, int> {
            bool const can_early = !server_ && early_.client_can_send();
            if (server_ || (!authenticated_ && !can_early) || stopping_ || !transport_ || !transport_->active())
                return std::unexpected(ngtcp2::err_callback_failure);
            if constexpr (!kDynamicStreams) if (!authenticated_ && active_count_ + 1 >= Streams) return std::unexpected(ngtcp2::err_nomem);
            std::array<std::uint8_t, max_connect_size> buffer;
            auto hdr = encode_connect(target, buffer);
            if (!hdr) return std::unexpected(ngtcp2::err_invalid_argument);
            auto slot = allocate_slot(-1, false, true, Phase::ready);
            if (!slot) return std::unexpected(ngtcp2::err_nomem);
            auto* s = get(*slot);
            if (auto err = ngtcp2::ngtcp2_conn_open_bidi_stream(transport_->native(), &s->id, s)) {
                release_raw_slot(slot->slot); return std::unexpected(err);
            }
            if (!s->tx.append(*hdr)) { release_stream(*slot); return std::unexpected(ngtcp2::err_invalid_argument); }
            detail::UniInput::tx_push(*this, s->slot); signal(); return *slot;
        }
        auto send_stream(StreamHandle h, std::span<std::uint8_t const> bytes, bool fin = false) -> bool {
            auto* s = get(h);
            if (!s || stopping_ || s->reset_flag || s->local_fin || !s->tx.append(bytes)) return false;
            if (fin) s->local_fin = true; detail::UniInput::tx_push(*this, s->slot); signal(); return true;
        }
        auto stream_eof(StreamHandle h) const noexcept -> bool { auto const* s = get(h); return !s || (s->rx.empty() && s->peer_fin); }
        auto stream_failed(StreamHandle h) const noexcept -> bool { auto const* s = get(h); return !s || s->reset_flag; }
        auto stream_fin_flushed(StreamHandle h) const noexcept -> bool { auto const* s = get(h); return s && !s->reset_flag && s->fin_queued && s->tx.empty(); }
        auto writable(StreamHandle h, std::size_t pending_bytes = 1) const noexcept -> bool { auto const* s = get(h); return s && !stopping_ && !s->reset_flag && !s->local_fin && pending_bytes <= s->tx.available(); }
        auto writable_bytes(StreamHandle h) const noexcept -> std::size_t { auto const* s = get(h); return (s && !stopping_ && !s->reset_flag && !s->local_fin) ? s->tx.available() : std::size_t{0}; }
        auto close_stream_write(StreamHandle h) -> bool { auto* s = get(h); if (!s) return false; s->local_fin = true; detail::UniInput::tx_push(*this, s->slot); signal(); return true; }
        auto release_stream(StreamHandle h) noexcept -> void {
            auto* s = get(h); if (!s) return;
            s->released = true; s->rx.clear();
            if (s->phase == Phase::closed || s->id < 0 || !transport_ || !transport_->active()) { free_slot(streams_[h.slot]); signal(); return; }
            if (s->peer_fin && s->fin_queued && s->tx.empty()) { signal(); return; }
            auto err = ngtcp2::ngtcp2_conn_shutdown_stream(transport_->native(), 0, s->id, 0);
            if (streams_[h.slot] && streams_[h.slot]->generation == h.generation && err == 0 &&
                (streams_[h.slot]->phase == Phase::closed || streams_[h.slot]->tx.empty())) free_slot(streams_[h.slot]);
            signal();
        }
        auto read_stream(StreamHandle h, std::span<std::uint8_t> out) -> std::expected<std::size_t, bool> {
            auto* s = get(h); if (!s) return std::unexpected(false);
            if (!s->rx.empty()) {
                auto n = s->rx.pull(out);
                if (s->id >= 0 && n) { if (auto err = credit(s->id, n)) return std::unexpected(true); signal(); }
                return n;
            }
            return s->reset_flag ? std::expected<std::size_t, bool>{std::unexpected(true)} : std::size_t{0};
        }

        auto send_udp(std::uint16_t assoc_id, TargetAddress const& addr, std::span<std::uint8_t const> payload, bool over_stream) -> bool {
            bool const can_early = !server_ && early_.client_can_send();
            if ((!authenticated_ && !can_early) || stopping_ || !transport_ || !transport_->active() || (!over_stream && !max_udp_payload_)) return false;
            auto const pkt_id = next_pkt_id_++; std::size_t const max_sz = over_stream ? std::uint16_t{1200} : max_udp_payload_;
            auto const count = udp_fragment_count(addr, payload.size(), max_sz);
            if (!count) return false;
            if (over_stream) {
                std::size_t const reserve = (!server_ && !authenticated_) ? 1u : 0u;
                if (ngtcp2_abi::ngtcp2_conn_get_streams_uni_left2(transport_->native()) < *count + reserve || (!kDynamicStreams && (active_count_ >= Streams || Streams - active_count_ < *count + reserve))) return false;
                if (auto r = for_each_udp_fragment(assoc_id, pkt_id, addr, payload, max_sz, [&](std::span<std::uint8_t const> f) { return open_uni_write(f); }); !r || !*r) return false;
            } else {
                if (datagrams_.size() + *count > max_datagram_queue) return false;
                if (auto r = for_each_udp_fragment(assoc_id, pkt_id, addr, payload, max_sz, [&](std::span<std::uint8_t const> f) { datagrams_.emplace_back(f.begin(), f.end()); return true; }); !r || !*r) return false;
            }
            signal(); return true;
        }
        auto send_dissociate(std::uint16_t assoc_id) -> bool {
            if (server_ || !authenticated_ || stopping_ || !transport_ || !transport_->active()) return false;
            auto wire = encode_dissociate(assoc_id);
            if (!open_uni_write(wire)) return false;
            signal(); return true;
        }

        auto early_stream_data(Transport& t, std::uint32_t flags, std::int64_t id, std::uint64_t off, std::span<std::uint8_t const> bytes, void* p) -> int { return (!server_ || !early_.server_early_accepted) ? ngtcp2::err_callback_failure : stream_data_impl(t, flags, id, off, bytes, p, true); }
        auto stream_data(Transport& t, std::uint32_t flags, std::int64_t id, std::uint64_t off, std::span<std::uint8_t const> bytes, void* p) -> int { return stream_data_impl(t, flags, id, off, bytes, p, false); }
        auto stream_data_impl(Transport&, std::uint32_t flags, std::int64_t id, std::uint64_t off, std::span<std::uint8_t const> bytes, void* owner, bool is_early) -> int {
            if (stopping_ || (!handshake_ && !is_early) || auth_failed_ || fail_auth_if_expired()) return ngtcp2::err_callback_failure;
            auto* s = resolve(id, owner);
            if (!detail::UniInput::charge_pre_auth_offset(*this, s, off, bytes.size())) return ngtcp2::err_callback_failure;
            bool fin = (flags & ngtcp2::stream_data_flag_fin) != 0, uni = (id & 2) != 0;
            if (!s) {
                bool peer_initiated = server_ ? ((id & 1) == 0) : ((id & 1) == 1);
                if (!peer_initiated) return ngtcp2::err_callback_failure;
                auto h = allocate_slot(id, uni, false, uni ? Phase::ready : Phase::header);
                if (!h) return ngtcp2::err_callback_failure;
                s = get(*h);
                if (ngtcp2::ngtcp2_conn_set_stream_user_data(transport_->native(), id, s)) { release_raw_slot(h->slot); return ngtcp2::err_callback_failure; }
                if (server_ && authenticated_) detail::UniInput::expand_peer_stream_window(*this, *s);
            }
            if (server_ && !authenticated_) s->pre_auth_max_offset = std::max(s->pre_auth_max_offset, off + bytes.size());
            if (s->rx.size() + bytes.size() > rx_buffer_capacity) return ngtcp2::err_callback_failure;
            if (uni) {
                if (s->uni_done) { if (!bytes.empty()) return ngtcp2::err_callback_failure; if (fin) free_slot(streams_[s->slot]); return 0; }
                if (!s->rx.append(bytes)) return ngtcp2::err_callback_failure;
                if (auto err = credit(id, bytes.size(), s)) return err;
                bool fixed_ready = s->rx.size() >= 2 && s->rx[0] == version &&
                    ((s->rx[1] == static_cast<std::uint8_t>(Command::authenticate) && s->rx.size() >= 50) ||
                     (s->rx[1] == static_cast<std::uint8_t>(Command::dissociate) && s->rx.size() >= 4));
                if (fixed_ready || fin) {
                    auto slot_idx = s->slot; auto err = handle_uni_complete(*s);
                    if (streams_[slot_idx] && streams_[slot_idx].get() == s) { s->uni_done = true; if (fin) free_slot(streams_[slot_idx]); }
                    return err;
                }
                return 0;
            }
            if (!s->rx.append(bytes)) return ngtcp2::err_callback_failure;
            if (s->phase == Phase::header) {
                auto parsed = decode_connect(s->rx.span());
                if (!parsed) return (parsed.error() == WireError::incomplete && !fin) ? 0 : ngtcp2::err_callback_failure;
                if (auto err = credit(id, parsed->second, s)) return err;
                s->target = std::move(parsed->first); s->rx.consume(parsed->second); s->phase = Phase::ready;
                if (fin) s->peer_fin = true;
                if (!authenticated_) s->pending_connect = true;
                else if (!s->accepted_connect) { s->accepted_connect = true; hooks_.connect_stream(StreamHandle{s->slot, s->generation}, s->target); }
            } else if (fin) s->peer_fin = true;
            signal(); return 0;
        }

        auto stream_acked(Transport&, std::int64_t id, std::uint64_t offset, std::uint64_t size, void* owner) -> int {
            auto* s = resolve(id, owner);
            if (!s) return 0;
            if (!s->tx.acknowledge(offset, size)) return ngtcp2::err_callback_failure;
            if (s->uni && s->local && s->fin_queued && s->tx.empty()) free_slot(streams_[s->slot]);
            signal();
            return 0;
        }

        auto stream_close(Transport&, std::uint32_t, std::int64_t id, std::uint64_t, std::uint64_t, void* owner) -> int {
            if (!server_ && !handshake_ && early_.client_can_send()) return 0;
            if (auto* s = resolve(id, owner)) {
                s->peer_fin = true; s->phase = Phase::closed; clear_user_data(id);
                if (s->uni || s->released || (!s->local && !s->accepted_connect)) free_slot(streams_[s->slot]);
            } else if (owner != &credited_stream_sentinel_ && is_peer_initiated(id)) {
                auto it = std::ranges::find(dataless_peer_resets_, id);
                if (owner == &dataless_reset_sentinel_ || it != dataless_peer_resets_.end()) {
                    if (it != dataless_peer_resets_.end()) dataless_peer_resets_.erase(it);
                    set_user_data(id, &credited_stream_sentinel_);
                    credit_peer_stream((id & 2) != 0);
                }
            }
            signal(); return 0;
        }
        auto stream_reset(Transport&, std::int64_t id, std::uint64_t final_size, std::uint64_t, void* owner) -> int {
            if (auth_failed_ || fail_auth_if_expired()) return ngtcp2::err_callback_failure;
            auto* s = resolve(id, owner);
            if (server_ && !authenticated_ && final_size > (s ? s->pre_auth_max_offset : std::uint64_t{0})) {
                auth_failed_ = true; early_datagrams_.clear(); early_.server_early_uni_packets.clear();
                return ngtcp2::err_callback_failure;
            }
            if (!detail::UniInput::charge_pre_auth_offset(*this, s, final_size, 0)) return ngtcp2::err_callback_failure;
            if (s) {
                s->reset_flag = true;
                if (s->uni && !s->local && s->tx.empty()) { s->phase = Phase::closed; free_slot(streams_[s->slot]); }
                else if (!s->local && !s->uni && !s->accepted_connect) {
                    s->pending_connect = false;
                    if (transport_ && transport_->active() && (!server_ || authenticated_)) (void)ngtcp2::ngtcp2_conn_shutdown_stream(transport_->native(), 0, id, 0);
                }
            } else if (owner != &credited_stream_sentinel_ && is_peer_initiated(id)) {
                if (owner != &dataless_reset_sentinel_ && !std::ranges::contains(dataless_peer_resets_, id)) {
                    dataless_peer_resets_.push_back(id);
                    set_user_data(id, &dataless_reset_sentinel_);
                }
                if ((id & 2) == 0 && transport_ && transport_->active() && (!server_ || authenticated_))
                    (void)ngtcp2::ngtcp2_conn_shutdown_stream(transport_->native(), 0, id, 0);
            }
            signal(); return 0;
        }
        auto stop_sending(Transport&, std::int64_t id, std::uint64_t, void* owner) -> int {
            if (auto* s = resolve(id, owner)) {
                auto const slot = s->slot; auto const gen = s->generation; s->reset_flag = true;
                if (s->uni && s->local) {
                    if (transport_ && transport_->active()) (void)ngtcp2::ngtcp2_conn_shutdown_stream_write(transport_->native(), 0, id, 0);
                    if (streams_[slot] && streams_[slot]->generation == gen && (streams_[slot]->phase == Phase::closed || streams_[slot]->tx.empty())) free_slot(streams_[slot]);
                } else if (!s->local && !s->uni && !s->accepted_connect) {
                    s->pending_connect = false;
                    if (transport_ && transport_->active() && (!server_ || authenticated_)) (void)ngtcp2::ngtcp2_conn_shutdown_stream(transport_->native(), 0, id, 0);
                }
            }
            signal(); return 0;
        }
        auto stream_limit(Transport&, std::int64_t id, std::uint64_t, void* owner) -> int {
            if (auto* s = resolve(id, owner); s && !s->released && !s->needs_reopen && (s->tx.pending() || (s->local_fin && !s->fin_queued))) detail::UniInput::tx_push(*this, s->slot);
            signal(); return 0;
        }
        auto stream_limit(Transport&, bool, std::uint64_t) -> int { signal(); return 0; }
        auto early_datagram(Transport& t, std::span<std::uint8_t const> bytes) -> int {
            return (!server_ || !early_.server_early_accepted) ? ngtcp2::err_callback_failure : datagram_impl(t, bytes, true);
        }
        auto datagram(Transport& t, std::span<std::uint8_t const> bytes) -> int { return datagram_impl(t, bytes, false); }
        auto datagram_impl(Transport&, std::span<std::uint8_t const> bytes, bool is_early) -> int {
            if (stopping_ || (!handshake_ && !is_early) || auth_failed_ || fail_auth_if_expired() || bytes.size() < 2 || bytes[0] != version) return ngtcp2::err_callback_failure;
            if (!detail::UniInput::charge_pre_auth(*this, bytes.size())) return ngtcp2::err_callback_failure;
            if (bytes[1] == static_cast<std::uint8_t>(Command::heartbeat)) return decode_heartbeat(bytes) ? 0 : ngtcp2::err_callback_failure;
            return bytes[1] == static_cast<std::uint8_t>(Command::packet) ? process_packet_wire(bytes, false) : ngtcp2::err_callback_failure;
        }
        auto connection_closed(Transport&, int) noexcept -> void {
            for (std::size_t i = active_count_; i > 0; --i) {
                auto sl = active_slots_[i - 1]; auto& entry = streams_[sl]; if (!entry) continue;
                clear_user_data(entry->id); entry->phase = Phase::closed; entry->reset_flag = true;
                if (entry->uni || entry->released || (!entry->local && !entry->accepted_connect)) release_raw_slot(sl);
            }
            dataless_peer_resets_.clear();
            request_stop(); tls_.cancel();
        }
        auto add_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id, ngtcp2::ngtcp2_stateless_reset_token const& tok) -> int { if constexpr (requires { hooks_.add_connection_id(id, tok); }) return hooks_.add_connection_id(id, tok); else return 0; }
        auto remove_connection_id(Transport&, ngtcp2::ngtcp2_cid const& id) -> int { if constexpr (requires { hooks_.remove_connection_id(id); }) return hooks_.remove_connection_id(id); else return 0; }
        auto output(std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path = nullptr) -> std::expected<std::size_t, int> {
            time_ = now; if (stopping_ || !transport_) return std::unexpected(ngtcp2::err_callback_failure);
            bool const client_early = !server_ && !handshake_ && early_.client_can_send();
            if (!server_ && handshake_ && !auth_flushed_) {
                if (auto* auth = auth_stream_id_ >= 0 ? find(auth_stream_id_) : nullptr) {
                    auto first = flush_one_stream(*auth, out, now, path, std::nullopt);
                    if (!first) return first;
                    if (*first) return first;
                }
                return transport_->write_packet(out, path, nullptr, now);
            }
            if (authenticated_ || client_early) {
                auto budget = datagram_budget(out.size());
                while (!datagrams_.empty()) {
                    auto& d = datagrams_.front();
                    if (!budget || d.size() > budget) { datagrams_.pop_front(); continue; }
                    ngtcp2::ngtcp2_vec vec{d.data(), d.size()};
                    auto res = transport_->write_datagram(out, path, nullptr, 0, std::span(&vec, 1), now);
                    if (!res) return std::unexpected(res.error());
                    if (res->accepted) { if (client_early) early_.record_client_datagram(std::move(d)); datagrams_.pop_front(); }
                    else if (!res->packet_bytes) break;
                    if (res->packet_bytes) return res->packet_bytes;
                }
                if (auto stream_bytes = flush_stream(out, now, path); !stream_bytes || *stream_bytes) return stream_bytes;
            }
            return transport_->write_packet(out, path, nullptr, now);
        }
    };
}
