// TUIC unidirectional control/packet stream handler module.
export module tuic.stream_input;
import std;
import crypto;
import utility;
import tuic.wire;
import tuic.transport_options;
import ngtcp2;

export namespace tuic::detail {
    // Non-owning flat open-addressing UUID hash index for O(1), zero-allocation TUIC auth.
    class UserIndex {
        static constexpr std::uint32_t kEmpty = 0xffffffffu;
        std::vector<std::uint32_t> buckets_;
        std::uint64_t seed_ = 0;

        static auto hash_uuid(std::array<std::uint8_t, 16> const& u, std::uint64_t seed) noexcept -> std::uint64_t {
            std::uint64_t lo = 0, hi = 0;
            std::memcpy(&lo, u.data(), 8);
            std::memcpy(&hi, u.data() + 8, 8);
            return utility::splitmix64(lo ^ seed) ^ utility::splitmix64(hi ^ (seed * 0x9e3779b97f4a7c15ULL + 1u));
        }
    public:
        UserIndex() = default;
        template<class User>
        explicit UserIndex(std::span<User const> users) {
            if (users.empty()) return;
            if (!crypto::random_bytes(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(&seed_), sizeof(seed_)))) {
                static std::atomic<std::uint64_t> seq{0};
                auto now = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
                seed_ = utility::splitmix64(now ^ reinterpret_cast<std::uintptr_t>(this) ^ seq.fetch_add(1, std::memory_order_relaxed));
            }
            std::size_t cap = 4;
            while (cap < users.size() * 2) cap <<= 1;
            buckets_.assign(cap, kEmpty);
            std::size_t const mask = cap - 1;
            for (std::size_t i = 0; i < users.size(); ++i) {
                auto slot = static_cast<std::size_t>(hash_uuid(users[i].uuid, seed_)) & mask;
                while (buckets_[slot] != kEmpty) slot = (slot + 1) & mask;
                buckets_[slot] = static_cast<std::uint32_t>(i);
            }
        }
        template<class User>
        [[nodiscard]] auto find(std::span<User const> users, std::array<std::uint8_t, 16> const& uuid) const noexcept
            -> std::optional<std::size_t> {
            if (buckets_.empty() || users.empty()) return std::nullopt;
            std::size_t const mask = buckets_.size() - 1;
            auto slot = static_cast<std::size_t>(hash_uuid(uuid, seed_)) & mask;
            while (buckets_[slot] != kEmpty) {
                auto const idx = buckets_[slot];
                if (idx < users.size() && crypto::constant_time_equal(users[idx].uuid, uuid)) return idx;
                slot = (slot + 1) & mask;
            }
            return std::nullopt;
        }
    };

    struct UniInput {
        template<class App>
        static auto charge_pre_auth(App& app, std::uint64_t bytes) noexcept -> bool {
            if (!app.server_ || app.authenticated_) return true;
            if (bytes > kTuicPreAuthMaxBytes - app.pre_auth_rx_bytes_) { app.auth_failed_ = true; return false; }
            app.pre_auth_rx_bytes_ += static_cast<std::size_t>(bytes);
            return true;
        }

        template<class App, class StreamState>
        static auto charge_pre_auth_offset(App& app, StreamState* s, std::uint64_t off, std::size_t len) noexcept -> bool {
            if (!app.server_ || app.authenticated_) return true;
            if (len > std::numeric_limits<std::uint64_t>::max() - off) { app.auth_failed_ = true; return false; }
            std::uint64_t const end_off = off + len, prev = s ? s->pre_auth_max_offset : 0;
            std::uint64_t const charge = std::max<std::uint64_t>(len, end_off > prev ? end_off - prev : 0);
            if (!charge_pre_auth(app, charge)) return false;
            if (s && end_off > s->pre_auth_max_offset) s->pre_auth_max_offset = end_off;
            return true;
        }

        template<class App, class StreamState>
        static auto expand_peer_stream_window(App& app, StreamState& s) noexcept -> void {
            if (!app.server_ || !app.authenticated_ || s.local || s.window_expanded || s.id < 0 ||
                !app.transport_ || !app.transport_->active()) return;
            s.window_expanded = true;
            std::size_t const pre_win = s.uni ? kTuicPreAuthMaxStreamDataUni : std::min<std::size_t>(App::stream_window, kTuicPreAuthMaxStreamDataBidi);
            std::size_t const full_win = s.uni ? kTuicPostAuthMaxStreamDataUni : App::stream_window;
            std::uint64_t const add = (full_win > pre_win ? full_win - pre_win : 0) + std::exchange(s.deferred_rx_credit, 0);
            if (add) (void)ngtcp2::ngtcp2_conn_extend_max_stream_offset(app.transport_->native(), s.id, add);
        }

        template<class App>
        static auto expand_post_auth(App& app) noexcept -> void {
            app.auth_deadline_ns_ = 0;
            if (!app.transport_ || !app.transport_->active()) return;
            auto* conn = app.transport_->native();
            std::uint64_t const full_data = static_cast<std::uint64_t>(App::initial_max_streams) * App::stream_window +
                kTuicPostAuthMaxStreamsUni * 16384ull;
            std::uint64_t const add_data = (full_data > kTuicPreAuthMaxData ? full_data - kTuicPreAuthMaxData : 0) +
                std::exchange(app.deferred_conn_credit_, 0);
            if (add_data) ngtcp2::ngtcp2_conn_extend_max_offset(conn, add_data);
            std::uint64_t const pre_bidi = std::min<std::size_t>(App::initial_max_streams, kTuicPreAuthMaxStreamsBidi);
            std::uint64_t const add_bidi = (App::initial_max_streams - pre_bidi) + std::exchange(app.pre_auth_freed_bidi_, 0);
            if (add_bidi) ngtcp2::ngtcp2_conn_extend_max_streams_bidi(conn, add_bidi);
            std::uint64_t const add_uni = (kTuicPostAuthMaxStreamsUni - kTuicPreAuthMaxStreamsUni) +
                std::exchange(app.pre_auth_freed_uni_, 0);
            if (add_uni) ngtcp2::ngtcp2_conn_extend_max_streams_uni(conn, add_uni);
            for (auto& st : app.streams_) if (st) expand_peer_stream_window(app, *st);
        }

        template<class App>
        static auto tx_push(App& app, std::uint32_t idx) noexcept -> void {
            auto& s = *app.streams_[idx];
            if (s.tx_queued) return;
            s.tx_queued = true; s.tx_prev = app.tx_tail_; s.tx_next = App::kNoTx;
            if (app.tx_tail_ != App::kNoTx) app.streams_[app.tx_tail_]->tx_next = idx; else app.tx_head_ = idx;
            app.tx_tail_ = idx; ++app.tx_count_;
        }

        template<class App>
        static auto tx_remove(App& app, std::uint32_t idx) noexcept -> void {
            auto& s = *app.streams_[idx];
            if (!s.tx_queued) return;
            if (s.tx_prev != App::kNoTx) app.streams_[s.tx_prev]->tx_next = s.tx_next; else app.tx_head_ = s.tx_next;
            if (s.tx_next != App::kNoTx) app.streams_[s.tx_next]->tx_prev = s.tx_prev; else app.tx_tail_ = s.tx_prev;
            s.tx_prev = s.tx_next = App::kNoTx; s.tx_queued = false; --app.tx_count_;
        }

        template<class App>
        static auto tx_rebuild(App& app) noexcept -> void {
            app.tx_head_ = app.tx_tail_ = App::kNoTx; app.tx_count_ = 0;
            for (std::size_t i = 0; i < app.active_count_; ++i) {
                auto const idx = app.active_slots_[i];
                auto& s = *app.streams_[idx];
                s.tx_prev = s.tx_next = App::kNoTx; s.tx_queued = false;
                if (!s.released && !s.needs_reopen && s.id >= 0 && (s.tx.pending() || (s.local_fin && !s.fin_queued)))
                    tx_push(app, idx);
            }
        }

        template<class App, class StreamState>
        static auto flush_one_stream(App& app, StreamState& s, std::span<std::uint8_t> out, std::uint64_t now,
            ngtcp2::ngtcp2_path* path, std::optional<std::size_t> budget, bool* stream_blocked = nullptr) -> std::expected<std::size_t, int> {
            bool const pending = s.tx.pending(), need_fin = s.local_fin && !s.fin_queued && !pending;
            if (!pending && !need_fin) return 0;
            if (budget && pending && *budget == 0) return 0;
            auto segments = s.tx.view();
            std::size_t const view_bytes = segments[0].size() + segments[1].size();
            std::size_t const limit = budget.value_or(view_bytes);
            std::array<ngtcp2::ngtcp2_vec, 2> vectors{};
            std::size_t count = 0, total = 0;
            for (auto bytes : segments) {
                if (bytes.empty() || total >= limit) break;
                auto const take = std::min(bytes.size(), limit - total);
                vectors[count++] = {const_cast<std::uint8_t*>(bytes.data()), take};
                total += take;
            }
            bool const send_fin = (total == view_bytes) && s.local_fin && s.tx.view_reaches_end();
            auto nwritten = app.transport_->write_stream(out, path, nullptr, s.id, std::span(vectors).first(count), send_fin, now);
            if (!nwritten) {
                if (nwritten.error() == ngtcp2::err_stream_data_blocked) {
                    if (stream_blocked) *stream_blocked = true;
                    return std::expected<std::size_t, int>{0};
                }
                return std::unexpected(nwritten.error());
            }
            if (nwritten->stream_bytes > 0) s.tx.submit(static_cast<std::size_t>(nwritten->stream_bytes));
            if (send_fin && !s.tx.pending() && nwritten->stream_bytes >= 0) {
                s.fin_queued = true;
                if (!app.server_ && s.id == app.auth_stream_id_) app.auth_flushed_ = true;
            }
            return nwritten->packet_bytes;
        }

        template<class App>
        static auto flush_stream(App& app, std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path)
            -> std::expected<std::size_t, int> {
            auto const queued = app.tx_count_;
            if (!queued) return 0;
            std::optional<std::size_t> early_budget;
            if (!app.server_ && !app.auth_flushed_) {
                auto const left = ngtcp2_abi::ngtcp2_conn_get_max_data_left2(app.transport_->native());
                early_budget = left > authenticate_size
                    ? static_cast<std::size_t>(std::min<std::uint64_t>(left - authenticate_size, std::numeric_limits<std::size_t>::max()))
                    : std::size_t{0};
            }
            for (std::size_t step = 0; step < queued && app.tx_count_; ++step) {
                auto const idx = app.tx_head_;
                tx_remove(app, idx);
                auto& opt = app.streams_[idx];
                if (!opt || opt->released || opt->needs_reopen || opt->id < 0) continue;
                bool blocked = false;
                auto res = flush_one_stream(app, *opt, out, now, path,
                    (!app.server_ && opt->id == app.auth_stream_id_) ? std::nullopt : early_budget, &blocked);
                if (!res) return res;
                if (!blocked && (opt->tx.pending() || (opt->local_fin && !opt->fin_queued))) tx_push(app, idx);
                if (*res) return res;
            }
            return 0;
        }

        template<class App, class StreamState>
        static auto handle_complete(App& app, StreamState& s) -> int {
            auto raw = s.rx.span();
            if (raw.size() < 2 || raw[0] != version) return ngtcp2::err_callback_failure;
            auto cmd = raw[1];
            if (cmd == static_cast<std::uint8_t>(Command::authenticate)) {
                if (!app.server_ || app.authenticated_) return 0;
                if (app.auth_failed_ || app.fail_auth_if_expired()) return ngtcp2::err_callback_failure;
                auto auth = decode_authenticate(raw);
                if (!auth) return ngtcp2::err_callback_failure;
                auto exp = app.tls_.exporter_master();
                if (!exp) return ngtcp2::err_callback_failure;
                std::optional<std::size_t> matched;
                if (app.server_user_index_) {
                    matched = app.server_user_index_->find(app.server_users_, auth->uuid);
                } else {
                    for (std::size_t i = 0; i < app.server_users_.size(); ++i)
                        if (crypto::constant_time_equal(app.server_users_[i].uuid, auth->uuid)) matched = i;
                }
                if (matched) {
                    auto const i = *matched;
                    auto expected = derive_auth_token(exp->hash, exp->secret, auth->uuid, app.server_users_[i].password);
                    if (!expected || !crypto::constant_time_equal(*expected, auth->token)) {
                        app.auth_failed_ = true;
                        app.early_datagrams_.clear();
                        app.early_.server_early_uni_packets.clear();
                        return ngtcp2::err_callback_failure;
                    }
                    if constexpr (requires { app.hooks_.admit_authenticated(i); }) {
                        if (!app.hooks_.admit_authenticated(i)) {
                            app.auth_failed_ = true;
                            app.early_datagrams_.clear();
                            app.early_.server_early_uni_packets.clear();
                            return ngtcp2::err_callback_failure;
                        }
                    }
                    app.auth_user_ = i;
                    app.authenticated_ = true;
                    app.hooks_.authenticated(i);
                    expand_post_auth(app);
                    if constexpr (requires { app.tls_.issue_early_ticket(*app.transport_, 86400u, 2u); }) {
                        if (app.issue_tickets_ && app.handshake_ && !app.tickets_issued_ && app.transport_ && app.transport_->active()) {
                            app.tickets_issued_ = true;
                            (void)app.tls_.issue_early_ticket(*app.transport_, 86400u, 2u);
                        }
                    }
                    for (std::size_t idx = 0; idx < app.streams_.size(); ++idx) {
                        if (auto& st = app.streams_[idx]; st && !st->local && !st->uni && !st->accepted_connect) {
                            if (st->reset_flag || st->phase == App::Phase::closed) {
                                st->pending_connect = false;
                                if (st->phase != App::Phase::closed && st->id >= 0 && app.transport_ && app.transport_->active())
                                    (void)ngtcp2::ngtcp2_conn_shutdown_stream(app.transport_->native(), 0, st->id, 0);
                                continue;
                            }
                            if (st->pending_connect) {
                                st->pending_connect = false;
                                st->accepted_connect = true;
                                app.hooks_.connect_stream({static_cast<std::uint32_t>(idx), st->generation}, st->target);
                            }
                        }
                    }
                    while (!app.early_datagrams_.empty()) {
                        auto pkt = std::move(app.early_datagrams_.front());
                        app.early_datagrams_.pop_front();
                        if (auto err = app.process_packet_wire(pkt, false)) return err;
                    }
                    while (!app.early_.server_early_uni_packets.empty()) {
                        auto pkt = std::move(app.early_.server_early_uni_packets.front());
                        app.early_.server_early_uni_packets.pop_front();
                        if (auto err = app.process_packet_wire(pkt, true)) return err;
                    }
                    app.signal();
                    return 0;
                }
                app.auth_failed_ = true;
                app.early_datagrams_.clear();
                app.early_.server_early_uni_packets.clear();
                return ngtcp2::err_callback_failure;
            }
            if (!app.authenticated_) {
                if (app.server_ && !app.auth_failed_ && cmd == static_cast<std::uint8_t>(Command::packet)) {
                    (void)app.early_.buffer_server_uni_packet(raw);
                    return 0;
                }
                return ngtcp2::err_callback_failure;
            }
            if (cmd == static_cast<std::uint8_t>(Command::dissociate)) {
                auto dissoc = decode_dissociate(raw);
                if (!dissoc) return ngtcp2::err_callback_failure;
                app.defrag_.clear_association(*dissoc);
                app.hooks_.udp_dissociate(*dissoc);
                app.signal();
                return 0;
            }
            if (cmd == static_cast<std::uint8_t>(Command::packet)) {
                return app.process_packet_wire(raw, true);
            }
            return ngtcp2::err_callback_failure;
        }
    };
}
