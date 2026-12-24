export module quic.stream_output;
import std;
import ngtcp2;
import quic.connection;

export namespace quic {
    // Each allocation owns a contiguous range of stream offsets, possibly wrapped
    // in memory. Growth seals the entire range, including any partially sent tail.
    template<std::size_t Capacity, std::size_t... Tiers>
    class StreamOutput {
        static constexpr std::array tiers{Tiers...};
        static_assert(Capacity && Capacity <= tiers.back() && std::ranges::is_sorted(tiers));
        static constexpr auto max_offset = (std::uint64_t{1} << 62) - 1;
        struct Ring {
            std::unique_ptr<std::uint8_t[]> data;
            std::size_t capacity = 0;
            std::uint64_t end = 0;
            auto index(std::uint64_t offset) const noexcept -> std::size_t {
                if constexpr (std::has_single_bit(Capacity) && (std::has_single_bit(Tiers) && ...))
                    return static_cast<std::size_t>(offset) & (capacity - 1);
                return static_cast<std::size_t>(offset % capacity);
            }
        };
        // Growth always advances at least one tier. ACKs remove whole leading rings.
        static constexpr std::size_t max_rings = 1 + ((Tiers < Capacity ? 1u : 0u) + ...);
        std::array<Ring, max_rings> rings_{};
        std::size_t last_ = 0;
        std::uint64_t released_ = 0, sent_ = 0;

        auto end() const noexcept -> std::uint64_t { return rings_[last_].end; }
        auto ensure_space(std::size_t incoming) noexcept -> bool {
            auto const start = last_ ? rings_[last_ - 1].end : released_;
            auto const used = static_cast<std::size_t>(end() - start);
            if (incoming <= rings_[last_].capacity - used) return true;
            auto const target = next_capacity(size() + incoming);
            auto storage = std::unique_ptr<std::uint8_t[]>(new (std::nothrow) std::uint8_t[target]);
            if (!storage) return false;
            auto const offset = end();
            if (used) ++last_;
            rings_[last_] = {std::move(storage), target, offset};
            return true;
        }
    public:
        static constexpr auto next_capacity(std::size_t needed) noexcept -> std::size_t {
            for (auto tier : tiers) if (tier >= needed) return std::min(tier, Capacity);
            return Capacity;
        }
        auto size() const noexcept -> std::size_t { return static_cast<std::size_t>(end() - released_); }
        auto empty() const noexcept -> bool { return released_ == end(); }
        auto pending() const noexcept -> std::size_t { return static_cast<std::size_t>(end() - sent_); }
        auto offset() const noexcept -> std::uint64_t { return sent_; }
        auto available() const noexcept -> std::size_t {
            return static_cast<std::size_t>(std::min<std::uint64_t>(Capacity - size(), max_offset - end()));
        }
        // A fresh stream always starts at offset zero in a contiguous ring.
        // Do not publish a partial prefix if the encoder rejects the input.
        template<class Encode>
        auto write_prefix(std::size_t length, Encode&& encode) noexcept -> bool {
            if (end() || !length || length > available() || !ensure_space(length)) return false;
            auto& ring = rings_[last_];
            std::span<std::uint8_t> out{ring.data.get(), length};
            static_assert(noexcept(encode(out)));
            if (!encode(out)) return false;
            ring.end = length;
            return true;
        }
        auto append(std::span<std::uint8_t const> bytes) noexcept -> bool {
            if (bytes.empty()) return true;
            if (bytes.size() > available() || !ensure_space(bytes.size())) return false;
            auto& ring = rings_[last_];
            auto const pos = ring.index(ring.end);
            auto const first = std::min(bytes.size(), ring.capacity - pos);
            std::memcpy(ring.data.get() + pos, bytes.data(), first);
            if (first < bytes.size()) std::memcpy(ring.data.get(), bytes.data() + first, bytes.size() - first);
            ring.end += bytes.size();
            return true;
        }
        // Most writes start in the newest allocation, even while older rings await ACKs.
        auto view(std::size_t budget = Capacity) const noexcept -> std::array<std::span<std::uint8_t const>, 2> {
            auto const bytes = std::min(budget, pending());
            if (!bytes) return {};
            auto i = last_;
            while (i && sent_ < rings_[i - 1].end) --i;
            auto const& ring = rings_[i];
            auto const pos = ring.index(sent_);
            auto const remaining = static_cast<std::size_t>(ring.end - sent_);
            auto const length = std::min(bytes, remaining);
            auto const first = std::min(length, ring.capacity - pos);
            std::span<std::uint8_t const> head{ring.data.get() + pos, first};
            if (first == bytes) return {head, {}};
            // A second vector either wraps this ring or starts the next allocation.
            if (first < length) return {head, {ring.data.get(), length - first}};
            auto const& next = rings_[i + 1];
            auto const start = next.index(ring.end);
            auto const available = static_cast<std::size_t>(next.end - ring.end);
            auto const tail = std::min(bytes - first, std::min(available, next.capacity - start));
            return {head, {next.data.get() + start, tail}};
        }
        auto accept(std::size_t bytes) noexcept -> bool {
            if (bytes > pending()) return false;
            sent_ += bytes;
            return true;
        }
        auto acknowledge(std::uint64_t offset, std::uint64_t bytes) noexcept -> bool {
            if (offset != released_ || bytes > sent_ - released_) return false;
            released_ += bytes;
            std::size_t drop = 0;
            while (drop < last_ && rings_[drop].end <= released_) ++drop;
            if (drop) {
                for (std::size_t i = drop; i <= last_; ++i) rings_[i - drop] = std::move(rings_[i]);
                for (auto i = last_ - drop + 1; i <= last_; ++i) rings_[i] = {};
                last_ -= drop;
            }
            return true;
        }
        // FIN and the last data ACK can arrive in either order. Keep the
        // absolute offset for later zero-length ACKs and replay bookkeeping.
        auto release_if_drained() noexcept -> void {
            if (empty()) { rings_[0].data.reset(); rings_[0].capacity = 0; }
        }
        auto reserved_bytes() const noexcept -> std::size_t {
            std::size_t total = 0;
            for (std::size_t i = 0; i <= last_; ++i) total += rings_[i].capacity;
            return total;
        }
        // Called only after rejection of the original 0-RTT streams.
        auto rewind_for_replay() noexcept -> void { sent_ = released_; }

        template<class Transport>
        auto write_to(Transport& transport, std::span<std::uint8_t> out, ngtcp2::ngtcp2_path* path,
                      std::int64_t id, bool fin, std::uint64_t now,
                      std::size_t budget = std::numeric_limits<std::size_t>::max()) -> std::expected<StreamWrite, int> {
            auto const [head, tail] = view(budget);
            auto const total = head.size() + tail.size();
            std::array<ngtcp2::ngtcp2_vec, 2> vectors{{
                {const_cast<std::uint8_t*>(head.data()), head.size()},
                {const_cast<std::uint8_t*>(tail.data()), tail.size()}}};
            auto const count = head.empty() ? 0u : tail.empty() ? 1u : 2u;
            auto result = transport.write_stream(out, path, nullptr, id, std::span(vectors).first(count),
                                                 fin && total == pending(), now, StreamStorage::stable_tail);
            if (result && result->stream_bytes > 0) {
                auto const accepted = static_cast<std::size_t>(result->stream_bytes);
                if (accepted > total) return std::unexpected(ngtcp2::err_callback_failure);
                sent_ += accepted;
            }
            return result;
        }
    };
}
