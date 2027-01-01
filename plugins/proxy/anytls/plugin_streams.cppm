module;
#include <nexus/protocol_multiplex.h>

export module plugin.anytls.streams;
import std;
import plugin.anytls.wire;

export namespace anytls {
    struct Budget {
        std::size_t bytes = 0, frames = 0;
    };

    // Allocate queues only on a short read or when no reader is attached.
    // The byte ring grows to actual demand. The frame ring tracks the
    // protocol's independent count limit, including partially read frames.
    class Queue {
        static constexpr std::size_t max_frames = 64;
        std::array<std::uint16_t, max_frames> sizes_;
        // A standalone IPv4, IPv6 or UoT target fits in the queue itself.
        std::array<Byte, 32> local_;
        std::unique_ptr<Byte[]> data_;
        std::size_t capacity_ = local_.size(), begin_ = 0, frame_ = 0;
        Budget used_;

        auto data(this auto& self) noexcept {
            return self.data_ ? self.data_.get() : self.local_.data();
        }
        auto front(this Queue const& self) noexcept -> Input {
            return {self.data() + self.begin_, std::min(self.used_.bytes, self.capacity_ - self.begin_)};
        }
        auto consume(this Queue& self, std::size_t count, Budget& total) noexcept -> void {
            self.begin_ = (self.begin_ + count) & (self.capacity_ - 1);
            self.used_.bytes -= count;
            total.bytes -= count;
            while (count) {
                auto& n = self.sizes_[self.frame_];
                if (count < n) {
                    n -= static_cast<std::uint16_t>(count);
                    break;
                }
                count -= n;
                self.frame_ = (self.frame_ + 1) % max_frames;
                --self.used_.frames;
                --total.frames;
            }
        }

    public:
        auto empty(this Queue const& self) noexcept -> bool { return !self.used_.bytes; }
        auto discard(this Queue const& self, Budget& total) noexcept -> void {
            total.bytes -= self.used_.bytes;
            total.frames -= self.used_.frames;
        }
        [[nodiscard]] static auto push(std::unique_ptr<Queue>& queue, Input payload, Budget& total,
                                      Assembly* assembly) -> int {
            auto used = queue ? queue->used_ : Budget{};
            auto required = used.bytes + payload.size();
            if (required > 524288 || total.bytes + payload.size() > 4194304 ||
                used.frames == max_frames || total.frames == 512) return NX_WAIT;

            // Publish only after all allocations succeed. A terminal feed
            // must leave previously queued frames readable.
            auto fresh = queue ? nullptr : std::make_unique_for_overwrite<Queue>();
            auto& self = queue ? *queue : *fresh;
            if (fresh && assembly && payload.size() > self.capacity_ &&
                assembly->capacity == std::bit_ceil(payload.size())) {
                // A direct read may have claimed the prefix. Keep the
                // suffix in place only if it still needs this size class.
                self.begin_ = static_cast<std::size_t>(payload.data() - assembly->data.get());
                self.capacity_ = assembly->capacity;
                self.data_ = assembly->take();
            } else {
                self.append(payload, required);
            }
            self.sizes_[(self.frame_ + used.frames) % max_frames] = static_cast<std::uint16_t>(payload.size());
            self.used_ = {required, used.frames + 1};
            total.bytes += payload.size();
            ++total.frames;
            if (fresh) queue = std::move(fresh);
            return NX_READY;
        }

    private:
        auto append(this Queue& self, Input payload, std::size_t required) -> void {
            if (required > self.capacity_) {
                auto room = std::bit_ceil(required);
                auto next = std::make_unique_for_overwrite<Byte[]>(room);
                if (self.used_.bytes) {
                    auto first = self.front();
                    auto* pos = std::ranges::copy(first, next.get()).out;
                    std::copy_n(self.data(), self.used_.bytes - first.size(), pos);
                }
                self.data_ = std::move(next);
                self.capacity_ = room;
                self.begin_ = 0;
            }
            auto tail = (self.begin_ + self.used_.bytes) & (self.capacity_ - 1);
            auto first = payload.first(std::min(self.capacity_ - tail, payload.size()));
            auto* out = self.data();
            std::ranges::copy(first, out + tail);
            std::ranges::copy(payload.subspan(first.size()), out);
        }

    public:
        auto read(this Queue& self, Bytes output, Budget& total) noexcept -> std::size_t {
            auto n = std::min(self.used_.bytes, output.size());
            auto first = self.front().first(std::min(self.capacity_ - self.begin_, n));
            auto* pos = std::ranges::copy(first, output.data()).out;
            std::copy_n(self.data(), n - first.size(), pos);
            self.consume(n, total);
            return n;
        }

        [[nodiscard]] auto target(this Queue& self, Target& prefix, nx_destination& d, Budget& total) noexcept -> int {
            while (!self.empty()) {
                auto part = self.front();
                auto size = part.size();
                auto result = prefix.parse(part, d);
                self.consume(size - part.size(), total);
                if (result != NX_WAIT) return result;
            }
            return NX_WAIT;
        }
    };

    struct Stream {
        Id id = 0;
        bool ended = false, rejected = false;
        nx_multiplex_reader* reader = nullptr;
        std::unique_ptr<Queue> queue;
        std::unique_ptr<Target> prefix;

        auto discard(this Stream& self, Budget& total) noexcept -> void {
            if (self.queue) self.queue->discard(total);
            self.queue.reset();
        }

        [[nodiscard]] auto push(this Stream& self, Input input, Budget& total, Assembly* assembly = nullptr) -> int {
            if (self.ended || input.empty()) return NX_READY;
            auto* r = self.reader;
            if (!r || self.queue || r->filled == r->capacity)
                return Queue::push(self.queue, input, total, assembly);
            auto n = std::min(input.size(), r->capacity - r->filled);
            if (n < input.size()) {
                // Commit the tail first. NX_WAIT must leave the reader intact
                // so the carrier can offer this entire frame again.
                auto rc = Queue::push(self.queue, input.subspan(n), total, assembly);
                if (rc != NX_READY) return rc;
            }
            std::copy_n(input.data(), n, r->data + r->filled);
            r->filled += n;
            return NX_READY;
        }

        [[nodiscard]] auto read(this Stream& self, Bytes out, Budget& total, std::size_t& n) noexcept -> int {
            if (self.rejected) return -1;
            if (self.queue) {
                n = self.queue->read(out, total);
                if (self.queue->empty()) self.queue.reset();
                return NX_READY;
            }
            n = 0;
            return self.ended || out.empty() ? NX_READY : NX_WAIT;
        }

        [[nodiscard]] auto request(this Stream& self, nx_destination& d, Budget& total) noexcept -> int {
            if (self.rejected) return -1;
            if (!self.queue) return self.ended ? -1 : NX_WAIT;
            Target local;
            auto result = self.queue->target(self.prefix ? *self.prefix : local, d, total);
            if (self.queue->empty()) self.queue.reset();
            if (result == NX_WAIT) {
                if (self.ended) return -1;
                if (!self.prefix) {
                    self.prefix.reset(new (std::nothrow) Target(local));
                    if (!self.prefix) return -1;
                }
            } else self.prefix.reset();
            return result;
        }
    };

    // Monotonic IDs forbid reuse. Backward-shift deletion keeps probing
    // bounded by the current load, even after many short-lived streams.
    class Streams {
        // Outbound sessions lease one stream at a time. Allocate a table
        // only when a second live stream actually needs to coexist.
        Stream single_;
        std::vector<Stream> slots_;
        std::vector<Id> pending_;
        std::size_t head_ = 0, active_ = 0, receiving_ = 0;
        Id highest_ = 0, next_ = 0;

        static auto home(Id id, std::size_t mask) noexcept -> std::size_t {
            id ^= id >> 16;
            id *= 0x7feb352du;
            return (id ^ (id >> 15)) & mask;
        }
        auto slot(this Streams const& self, Id id) noexcept -> std::size_t {
            auto mask = self.slots_.size() - 1;
            auto pos = home(id, mask);
            while (self.slots_[pos].id && self.slots_[pos].id != id) pos = (pos + 1) & mask;
            return pos;
        }

    public:
        Budget total;
        auto get(this auto& self, std::uint64_t id) noexcept -> decltype(self.slots_.data()) {
            if (!id || id > self.highest_) return nullptr;
            if (self.slots_.empty()) return self.single_.id == id ? &self.single_ : nullptr;
            auto& stream = self.slots_[self.slot(static_cast<Id>(id))];
            return stream.id ? &stream : nullptr;
        }
        auto available(this Streams const& self) noexcept -> bool { return self.highest_ != UINT32_MAX; }
        auto receiving(this Streams const& self) noexcept -> bool { return self.receiving_ != 0; }
        auto pending(this Streams const& self) noexcept -> bool { return self.next_ != 0; }

        [[nodiscard]] auto open(this Streams& self, Id id = 0) -> Id {
            if (!self.available() || (id && id <= self.highest_)) return 0;
            auto size = self.slots_.size();
            if (self.active_ == (size ? size - size / 4 : 1)) {
                // Allocate first so detach/release can still find existing
                // streams if the next capacity cannot be acquired.
                std::vector<Stream> slots(size ? size * 2 : 4);
                self.slots_.swap(slots);
                if (!size) {
                    auto pos = self.slot(self.single_.id);
                    self.slots_[pos] = std::exchange(self.single_, Stream{});
                }
                for (auto& s : slots)
                    if (s.id) self.slots_[self.slot(s.id)] = std::move(s);
            }
            if (!id) id = self.highest_ + 1;
            else if (!self.next_) self.next_ = id;
            else self.pending_.push_back(id);
            auto& stream = self.slots_.empty() ? self.single_ : self.slots_[self.slot(id)];
            stream.id = id;
            ++self.active_;
            ++self.receiving_;
            self.highest_ = id;
            return id;
        }

        auto accept(this Streams& self) noexcept -> Id {
            if (self.pending_.empty()) return std::exchange(self.next_, 0);
            auto id = std::exchange(self.next_, self.pending_[self.head_++]);
            if (self.head_ == self.pending_.size()) {
                self.pending_.clear();
                if (self.pending_.capacity() > 256) std::vector<Id>{}.swap(self.pending_);
                self.head_ = 0;
            } else if (self.head_ >= 256 && self.head_ * 2 >= self.pending_.size()) {
                self.pending_.erase(self.pending_.begin(), self.pending_.begin() + self.head_);
                self.head_ = 0;
            }
            return id;
        }

        auto end(this Streams& self, Stream& stream, bool reject) noexcept -> void {
            if (!std::exchange(stream.ended, true)) --self.receiving_;
            if (reject) {
                stream.rejected = true;
                stream.discard(self.total);
            }
        }

        auto release(this Streams& self, std::uint64_t id) noexcept -> void {
            auto* stream = self.get(id);
            if (!stream) return;
            self.end(*stream, true);
            --self.active_;
            if (self.slots_.empty()) {
                self.single_ = {};
                return;
            }
            auto gap = static_cast<std::size_t>(stream - self.slots_.data());
            auto mask = self.slots_.size() - 1;
            for (auto i = (gap + 1) & mask; self.slots_[i].id; i = (i + 1) & mask) {
                auto start = home(self.slots_[i].id, mask);
                if (((gap - start) & mask) < ((i - start) & mask)) {
                    self.slots_[gap] = std::move(self.slots_[i]);
                    gap = i;
                }
            }
            self.slots_[gap] = {};
        }
    };
}
