// TUIC stream input, control commands and flow control.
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
        static auto tx_rebuild(App& app) noexcept -> void {
            app.tx_ready_ = {};
            for (std::size_t i = 0; i < app.active_slots_.size(); ++i) {
                auto const idx = app.active_slots_[i];
                auto& s = *app.streams_[idx];
                s.tx_link = {};
                if (s.needs_output())
                    app.tx_ready_.push(app.streams_, idx);
            }
        }

        template<class App, class StreamState>
        static auto flush_one_stream(App& app, StreamState& s, std::span<std::uint8_t> out, std::uint64_t now,
            ngtcp2::ngtcp2_path* path, std::optional<std::size_t> budget, bool* stream_blocked = nullptr) -> std::expected<std::size_t, int> {
            bool const pending = s.tx.pending(), need_fin = s.local_fin && !s.fin_queued && !pending;
            if (!pending && !need_fin) return 0;
            if (budget && pending && *budget == 0) return 0;
            auto nwritten = s.tx.write_to(*app.transport_, out, path, s.id, s.local_fin, now,
                                          budget.value_or(std::numeric_limits<std::size_t>::max()));
            if (!nwritten) {
                if (nwritten.error() == ngtcp2::err_stream_data_blocked) {
                    if (stream_blocked) *stream_blocked = true;
                    return std::expected<std::size_t, int>{0};
                }
                return std::unexpected(nwritten.error());
            }
            if (s.local_fin && !s.tx.pending() && nwritten->stream_bytes >= 0) {
                s.fin_queued = true;
                s.tx.release_if_drained();
                if (!app.server_ && s.id == app.auth_stream_id_) app.auth_flushed_ = true;
            }
            return nwritten->packet_bytes;
        }

        template<class App>
        static auto flush_datagram(App& app, std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path,
            bool client_early) -> std::expected<std::size_t, int> {
            if (app.datagrams_.empty()) return 0;
            auto const budget = app.datagram_budget(out.size());
            while (!app.datagrams_.empty()) {
                auto& d = app.datagrams_.front();
                if (!budget || d.size() > budget) { app.datagrams_.pop_front(); continue; }
                ngtcp2::ngtcp2_vec vec{d.data(), d.size()};
                auto res = app.transport_->write_datagram(out, path, nullptr, 0, std::span(&vec, 1), now);
                if (!res) return std::unexpected(res.error());
                if (res->accepted) {
                    if (client_early) app.early_.record_client_datagram(std::move(d));
                    app.datagrams_.pop_front();
                } else if (!res->packet_bytes) break;
                if (res->packet_bytes) return res->packet_bytes;
            }
            return 0;
        }

        template<class App>
        static auto flush_stream(App& app, std::span<std::uint8_t> out, std::uint64_t now, ngtcp2::ngtcp2_path* path)
            -> std::expected<std::size_t, int> {
            auto const queued = app.tx_ready_.count;
            if (!queued) return 0;
            std::optional<std::size_t> early_budget;
            auto const left = ngtcp2_abi::ngtcp2_conn_get_max_data_left2(app.transport_->native());
            if (!left) early_budget = 0; // A FIN alone still fits when MAX_DATA is exhausted.
            else if (!app.server_ && !app.auth_flushed_) {
                early_budget = left > authenticate_size
                    ? static_cast<std::size_t>(std::min<std::uint64_t>(left - authenticate_size, std::numeric_limits<std::size_t>::max()))
                    : std::size_t{0};
            }
            for (std::size_t step = 0; step < queued && app.tx_ready_.count; ++step) {
                auto const idx = app.tx_ready_.rotate(app.streams_);
                auto& opt = app.streams_[idx];
                if (!opt->needs_output()) {
                    app.tx_ready_.remove(app.streams_, idx);
                    continue;
                }
                bool blocked = false;
                auto res = flush_one_stream(app, *opt, out, now, path,
                    (!app.server_ && opt->id == app.auth_stream_id_) ? std::nullopt : early_budget, &blocked);
                if (!res) return res;
                if (blocked || !opt->needs_output()) app.tx_ready_.remove(app.streams_, idx);
                if (*res) return res;
            }
            return 0;
        }

        template<class App, class StreamState>
        static auto handle_uni_complete(App& app, StreamState& stream) -> int {
            bool const was_auth = app.authenticated_;
            auto err = handle_complete(app, stream);
            if (!err && !was_auth && app.authenticated_ && app.transport_ && app.transport_->active()) {
                auto& resets = app.dataless_peer_resets_;
                for (std::size_t i = resets.size(); i > 0; ) {
                    auto sid = resets[--i];
                    if ((sid & 2) == 0)
                        (void)ngtcp2::ngtcp2_conn_shutdown_stream(app.transport_->native(), 0, sid, 0);
                    if (i > resets.size()) i = resets.size();
                }
            }
            return err;
        }

        template<class App, class StreamState>
        static auto receive_uni(App& app, StreamState& stream, std::span<std::uint8_t const> bytes, bool fin) -> int {
            auto const slot = stream.slot;
            if (stream.uni_done) {
                if (!bytes.empty()) return ngtcp2::err_callback_failure;
                if (fin) app.free_slot(app.streams_[slot]);
                return 0;
            }
            // Other TUIC senders can put a full 16-bit payload and its
            // address in one stream. Grow only that stream on demand.
            if (!stream.rx.template append<App::max_udp_stream_wire>(bytes)) return ngtcp2::err_callback_failure;
            if (auto err = app.credit(stream.id, bytes.size(), &stream)) return err;
            bool const fixed_ready = stream.rx.size() >= 2 && stream.rx[0] == version &&
                ((stream.rx[1] == static_cast<std::uint8_t>(Command::authenticate) && stream.rx.size() >= authenticate_size) ||
                 (stream.rx[1] == static_cast<std::uint8_t>(Command::dissociate) && stream.rx.size() >= dissociate_size));
            if (!fixed_ready && !fin) return 0;
            auto* current = &stream;
            auto err = handle_uni_complete(app, stream);
            if (app.streams_[slot].get() == current) {
                current->uni_done = true;
                if (fin) app.free_slot(app.streams_[slot]);
            }
            return err;
        }

        template<class App>
        static auto receive(App& app, std::uint32_t flags, std::int64_t id, std::uint64_t off,
                            std::span<std::uint8_t const> bytes, void* owner, bool is_early) -> int {
            if (app.stopping_ || (!app.handshake_ && !is_early) || app.auth_failed_ || app.fail_auth_if_expired())
                return ngtcp2::err_callback_failure;
            auto* s = app.resolve(id, owner);
            if (!charge_pre_auth_offset(app, s, off, bytes.size())) return ngtcp2::err_callback_failure;
            bool const fin = (flags & ngtcp2::stream_data_flag_fin) != 0;
            bool const uni = (id & 2) != 0;
            if (!s) {
                if (!app.is_peer_initiated(id)) return ngtcp2::err_callback_failure;
                auto h = app.allocate_slot(id, uni, false, uni ? App::Phase::ready : App::Phase::header);
                if (!h) return ngtcp2::err_callback_failure;
                s = app.get(*h);
                if (ngtcp2::ngtcp2_conn_set_stream_user_data(app.transport_->native(), id, s)) {
                    app.release_raw_slot(h->slot);
                    return ngtcp2::err_callback_failure;
                }
                if (app.server_ && app.authenticated_) expand_peer_stream_window(app, *s);
            }
            if (app.server_ && !app.authenticated_)
                s->pre_auth_max_offset = std::max(s->pre_auth_max_offset, off + bytes.size());
            if (uni) return receive_uni(app, *s, bytes, fin);

            if (!s->rx.template append<App::rx_buffer_capacity>(bytes)) return ngtcp2::err_callback_failure;
            if (s->phase == App::Phase::header) {
                auto parsed = decode_connect(s->rx.span());
                if (!parsed)
                    return (parsed.error() == WireError::incomplete && !fin) ? 0 : ngtcp2::err_callback_failure;
                if (auto err = app.credit(id, parsed->second, s)) return err;
                s->target = std::move(parsed->first);
                s->rx.consume(parsed->second);
                s->phase = App::Phase::ready;
                if (fin) {
                    s->peer_fin = true;
                    s->rx.release_if_drained();
                }
                if (!app.authenticated_) s->pending_connect = true;
                else if (!s->accepted_connect) {
                    s->accepted_connect = true;
                    app.hooks_.connect_stream({s->slot, s->generation}, s->target);
                }
            } else if (fin) {
                s->peer_fin = true;
                s->rx.release_if_drained();
            }
            app.signal();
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
