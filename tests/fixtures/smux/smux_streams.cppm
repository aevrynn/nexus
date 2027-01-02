// Dynamic O(1) smux v2 stream table and sliding-window flow-control accounting.
export module mux.smux_streams;
import std;
import capy;
import containers.flat_hash_map;
import containers.lru_slab;
import mux.stream;
import mux.smux_wire;

export namespace mux::smux {
    enum class StreamError { closed, full, exhausted, invalid, duplicate, backpressure };
    enum class PushResult { queued, discarded, backpressure, too_large };

    struct Limits {
        std::size_t max_streams = 0; // 0 = unbounded (aligned with sing-box)
        std::size_t max_frame_size = default_max_frame_size;
        std::size_t per_stream_rx_bytes = initial_peer_window;
        std::size_t total_rx_bytes = 4 * 1024 * 1024;

        [[nodiscard]] auto valid() const noexcept -> bool {
            return max_frame_size > 0 && max_frame_size <= 65535 &&
                   per_stream_rx_bytes >= max_frame_size && total_rx_bytes >= per_stream_rx_bytes;
        }
    };

    struct ReadOutcome {
        std::size_t bytes_read = 0;
        std::optional<UpdPayload> upd;
    };

    class StreamTable {
        struct Stream {
            mux::ByteQueue rx;
            capy::async_event readable, writable;
            bool remote_fin = false, local_fin = false;
            std::uint32_t rx_consumed = 0, rx_last_upd = 0;
            std::uint32_t rx_window = initial_peer_window;
            std::uint32_t tx_sent = 0, tx_peer_consumed = 0, tx_peer_window = initial_peer_window;
        };

        // Slots keep suspended event waiters stable across table growth.
        // There is no LRU eviction here. Only release() removes a stream.
        containers::LruSlab<std::uint32_t, Stream, containers::FlatHash<std::uint32_t>, std::equal_to<>, 8> streams_;
        Limits limits_;
        bool client_;
        std::uint8_t version_;
        std::size_t buffered_{0};
        std::uint64_t next_id_;
        bool closed_{false};

        template<class Self>
        auto find(this Self& self, std::uint32_t id) noexcept
            -> std::conditional_t<std::is_const_v<Self>, Stream const*, Stream*> {
            if (!id) return nullptr;
            auto slot = self.streams_.find_index(id);
            return slot ? &self.streams_.slot_value(*slot) : nullptr;
        }
        auto insert(std::uint32_t id) -> std::expected<void, StreamError> {
            auto const before=streams_.size();
            auto slot=streams_.emplace(id);
            if (!slot) return std::unexpected(StreamError::full);
            if (before==streams_.size()) return std::unexpected(StreamError::duplicate);
            streams_.slot_value(*slot).rx_window=static_cast<std::uint32_t>(limits_.per_stream_rx_bytes);
            return {};
        }
    public:
        StreamTable(bool client, std::uint8_t version = version_2, Limits limits = {})
            : streams_(limits.max_streams ? limits.max_streams : std::numeric_limits<std::size_t>::max()),
              limits_(limits), client_(client), version_(version), next_id_(client ? 1u : 2u) {
            if (!limits.valid() || version != version_2)
                throw std::invalid_argument("invalid smux stream limits");
        }

        StreamTable(StreamTable const&) = delete;
        auto operator=(StreamTable const&) -> StreamTable& = delete;

        [[nodiscard]] auto version() const noexcept -> std::uint8_t { return version_; }

        [[nodiscard]] auto open() -> std::expected<std::uint32_t, StreamError> {
            if (closed_) return std::unexpected(StreamError::closed);
            if (next_id_ > std::numeric_limits<std::uint32_t>::max()) return std::unexpected(StreamError::exhausted);
            auto id = static_cast<std::uint32_t>(next_id_);
            if (auto added = insert(id); !added) return std::unexpected(added.error());
            next_id_ += 2;
            return id;
        }

        [[nodiscard]] auto accept(std::uint32_t id) -> std::expected<void, StreamError> {
            if (closed_) return std::unexpected(StreamError::closed);
            bool const peer_parity_ok = client_ ? ((id & 1u) == 0u) : ((id & 1u) == 1u);
            if (!id || !peer_parity_ok) return std::unexpected(StreamError::invalid);
            return insert(id);
        }

        [[nodiscard]] auto push(std::uint32_t id, std::span<std::uint8_t const> payload) -> PushResult {
            auto* s = find(id);
            if (closed_ || !s || s->remote_fin || payload.empty()) return PushResult::discarded;
            if (payload.size() > limits_.per_stream_rx_bytes) return PushResult::too_large;
            if (s->rx.size() > limits_.per_stream_rx_bytes - payload.size() ||
                buffered_ > limits_.total_rx_bytes - payload.size()) return PushResult::backpressure;
            bool const wake = s->rx.empty();
            s->rx.append(payload);
            buffered_ += payload.size();
            if (wake) s->readable.set();
            return PushResult::queued;
        }

        [[nodiscard]] auto read(std::uint32_t id, std::span<std::uint8_t> out) noexcept
            -> std::expected<ReadOutcome, StreamError> {
            auto* s = find(id);
            if (!s) return std::unexpected(StreamError::invalid);
            if (out.empty()) return ReadOutcome{};
            if (s->rx.empty()) {
                if (closed_ && !s->remote_fin) return std::unexpected(StreamError::closed);
                return s->remote_fin ? std::expected<ReadOutcome, StreamError>{ReadOutcome{0, std::nullopt}}
                                     : std::unexpected(StreamError::backpressure);
            }
            auto count=s->rx.read(out.first(std::min(out.size(),limits_.max_frame_size)));
            buffered_ -= count;
            s->rx_consumed = static_cast<std::uint32_t>(s->rx_consumed + count);
            std::optional<UpdPayload> upd;
            if (!s->remote_fin && !closed_) {
                std::uint32_t delta = s->rx_consumed - s->rx_last_upd;
                if (delta >= s->rx_window / 2) {
                    s->rx_last_upd = s->rx_consumed;
                    upd = UpdPayload{s->rx_consumed, s->rx_window};
                }
            }
            return ReadOutcome{count, upd};
        }

        auto on_upd(std::uint32_t id, UpdPayload upd) noexcept -> bool {
            auto* s = find(id);
            if (!s || closed_) return false;
            std::uint32_t const inflight = s->tx_sent - s->tx_peer_consumed;
            std::uint32_t const advance = upd.consumed - s->tx_peer_consumed;
            if (advance > inflight) return false;
            s->tx_peer_consumed = upd.consumed;
            s->tx_peer_window = upd.window;
            if (inflight - advance < upd.window) s->writable.set();
            return true;
        }

        // Check the window and reserve bytes with a single lookup. A zero
        // reservation means wait for an update, nullopt means the stream ended.
        [[nodiscard]] auto reserve_tx(std::uint32_t id, std::size_t requested) noexcept -> std::optional<std::size_t> {
            auto* s=find(id);
            if (!s || closed_ || s->local_fin) return std::nullopt;
            auto const inflight=s->tx_sent-s->tx_peer_consumed;
            if (inflight>=s->tx_peer_window) return 0;
            auto n=std::min({requested,limits_.max_frame_size,std::size_t(s->tx_peer_window-inflight)});
            s->tx_sent=static_cast<std::uint32_t>(s->tx_sent+n);
            return n;
        }

        auto unrecord_tx(std::uint32_t id, std::size_t n) noexcept -> void {
            if (auto* s = find(id)) {
                s->tx_sent = static_cast<std::uint32_t>(s->tx_sent - n);
                s->writable.set();
            }
        }

        auto finish_remote(std::uint32_t id) noexcept -> bool {
            auto* s = find(id);
            if (!s) return false;
            s->remote_fin = true;
            s->readable.set();
            return true;
        }

        auto finish_local(std::uint32_t id) noexcept -> bool {
            auto* s = find(id);
            if (!s || s->local_fin) return false;
            s->local_fin = true;
            s->writable.set();
            return true;
        }

        [[nodiscard]] auto can_write(std::uint32_t id) const noexcept -> bool {
            auto* s = find(id);
            return !closed_ && s && !s->local_fin;
        }

        [[nodiscard]] auto exists(std::uint32_t id) const noexcept -> bool { return find(id) != nullptr; }

        // A single executor owns the table, including waiter registration.
        // Erasing a slot cancels outstanding waits through async_event destruction.
        auto readable(std::uint32_t id) noexcept -> capy::async_event* {
            auto* s=find(id);
            return s ? &s->readable : nullptr;
        }
        auto writable(std::uint32_t id) noexcept -> capy::async_event* {
            auto* s=find(id);
            return s ? &s->writable : nullptr;
        }

        auto release(std::uint32_t id) noexcept -> bool {
            auto idx=streams_.find_index(id);
            if (!idx) return false;
            buffered_ -= streams_.slot_value(*idx).rx.size();
            return streams_.erase(*idx);
        }

        auto close() noexcept -> void {
            if (std::exchange(closed_,true)) return;
            streams_.for_each([&](std::uint32_t, std::uint32_t, Stream& s) {
                s.local_fin = true;
                if (!s.remote_fin) {
                    buffered_ -= s.rx.size();
                    s.rx.clear();
                }
                s.readable.set();
                s.writable.set();
            });
        }

        [[nodiscard]] auto size() const noexcept -> std::size_t { return streams_.size(); }
        [[nodiscard]] auto buffered() const noexcept -> std::size_t { return buffered_; }
        [[nodiscard]] auto closed() const noexcept -> bool { return closed_; }
        [[nodiscard]] auto exhausted() const noexcept -> bool {
            return next_id_ > std::numeric_limits<std::uint32_t>::max();
        }
    };
}
