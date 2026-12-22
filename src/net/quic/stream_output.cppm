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
                return std::has_single_bit(capacity) ? static_cast<std::size_t>(offset) & (capacity - 1)
                                                     : static_cast<std::size_t>(offset % capacity);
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
        // Gather up to two vectors, across a wrap or an allocation boundary.
        auto view() const noexcept -> std::array<std::span<std::uint8_t const>, 2> {
            std::array<std::span<std::uint8_t const>, 2> spans{};
            auto pos = sent_;
            std::size_t count = 0;
            for (std::size_t i = 0; i <= last_ && count < spans.size(); ++i) {
                auto const& ring = rings_[i];
                if (pos >= ring.end) continue;
                auto const index = ring.index(pos);
                auto const length = static_cast<std::size_t>(ring.end - pos);
                auto const first = std::min(length, ring.capacity - index);
                spans[count++] = {ring.data.get() + index, first};
                if (first < length && count < spans.size()) spans[count++] = {ring.data.get(), length - first};
                pos = ring.end;
            }
            return spans;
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
        // Called only after rejection of the original 0-RTT streams.
        auto rewind_for_replay() noexcept -> void { sent_ = released_; }

        template<class Transport>
        auto write_to(Transport& transport, std::span<std::uint8_t> out, ngtcp2::ngtcp2_path* path,
                      std::int64_t id, bool fin, std::uint64_t now,
                      std::size_t budget = std::numeric_limits<std::size_t>::max()) -> std::expected<StreamWrite, int> {
            std::array<ngtcp2::ngtcp2_vec, 2> vectors{};
            std::size_t count = 0, total = 0;
            for (auto bytes : view()) {
                if (bytes.empty() || total == budget) break;
                auto const take = std::min(bytes.size(), budget - total);
                vectors[count++] = {const_cast<std::uint8_t*>(bytes.data()), take};
                total += take;
            }
            auto result = transport.write_stream(out, path, nullptr, id, std::span(vectors).first(count),
                                                 fin && total == pending(), now, StreamStorage::stable_tail);
            if (result && result->stream_bytes > 0 && !accept(static_cast<std::size_t>(result->stream_bytes)))
                return std::unexpected(ngtcp2::err_callback_failure);
            return result;
        }
    };
}
