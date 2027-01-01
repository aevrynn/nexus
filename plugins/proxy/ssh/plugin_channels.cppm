module;
#include <nexus/protocol_multiplex.h>
export module plugin.ssh.channels;
import std;
import plugin.ssh.wire;

export namespace ssh {
    using ChannelId = std::uint32_t;
    using Mask = std::uint64_t;
    static_assert(max_channels == std::numeric_limits<Mask>::digits);
    inline constexpr auto never = std::numeric_limits<std::uint64_t>::max();

    inline auto after(std::uint64_t now, std::uint64_t interval) noexcept -> std::uint64_t {
        return interval >= never - now ? never : now + interval;
    }

    struct Control {
        std::array<Byte, 32> data;
        std::size_t length = 0;

        auto emit(this Control& self, Message type, std::uint32_t peer = 0, std::uint32_t credit = 0) noexcept -> void {
            auto out = std::span(self.data);
            out[0] = std::to_underlying(type);
            if (type == Message::failure) self.length = 1;
            else if (type == Message::global_request) {
                constexpr std::string_view name = "keepalive@openssh.com";
                write_be32(out.subspan<1, 4>(), name.size());
                std::ranges::copy(name, out.begin() + 5);
                out[5 + name.size()] = 1;
                self.length = 6 + name.size();
            } else {
                write_be32(out.subspan<1, 4>(), peer);
                self.length = 5;
                if (type == Message::adjust) {
                    write_be32(out.subspan<5, 4>(), credit);
                    self.length = 9;
                }
            }
        }

        [[nodiscard]] auto bytes(this Control const& self) noexcept -> Bytes { return Bytes(self.data).first(self.length); }
    };

    struct Channel {
        ChannelId id = 0, peer = 0;
        std::uint32_t window = window_size, consumed = 0;
        std::uint32_t credit = 0, limit = 0;
        std::uint64_t close_due = never;
        bool active = false, opening = false, confirmed = false;
        bool remote_eof = false, remote_close = false, local_eof = false, local_close = false;
        bool released = false;
        nx_multiplex_reader* reader = nullptr;
        Buffer queue;
        std::size_t offset = 0;

        [[nodiscard]] auto available(this Channel const& self) noexcept -> std::size_t {
            return self.queue.size() - self.offset;
        }

        auto deliver(this Channel& self, Bytes data) -> void {
            self.window -= static_cast<std::uint32_t>(data.size());
            if (self.released) return;
            if (auto* reader = self.reader; reader && !self.available()) {
                auto count = std::min(data.size(), reader->capacity - reader->filled);
                std::copy_n(data.data(), count, reader->data + reader->filled);
                reader->filled += count;
                data = data.subspan(count);
                self.consumed += static_cast<std::uint32_t>(count);
            }
            if (data.empty()) return;
            if (self.offset && (self.offset >= self.available() || self.queue.size() + data.size() > window_size)) {
                auto remaining = self.available();
                std::memmove(self.queue.data(), self.queue.data() + self.offset, remaining);
                self.queue.resize(remaining);
                self.offset = 0;
            }
            self.queue.append_range(data);
        }

        [[nodiscard]] auto take(this Channel& self, std::span<Byte> output) noexcept -> std::size_t {
            auto count = std::min(output.size(), self.available());
            if (count) {
                std::copy_n(self.queue.data() + self.offset, count, output.data());
                self.offset += count;
                self.consumed += static_cast<std::uint32_t>(count);
                if (self.offset == self.queue.size()) {
                    self.offset = 0;
                    self.queue.clear();
                }
            }
            return count;
        }
    };

    // Slots have stable addresses. The upper bits of each wire ID are its
    // generation. A slot reaching the final generation is retired permanently.
    class Channels {
        std::array<Channel, max_channels> slots_{};
        Mask free_ = ~Mask{0};
        Mask pending_ = 0;
        std::uint32_t failures_ = 0;

        static auto bit(ChannelId id) noexcept -> Mask { return Mask{1} << (id % max_channels); }

        auto retire(this Channels& self, Channel& channel) noexcept -> void {
            auto id = channel.id;
            self.pending_ &= ~bit(id);
            channel = {};
            if (id <= std::numeric_limits<ChannelId>::max() - max_channels) {
                channel.id = static_cast<ChannelId>(id + max_channels);
                self.free_ |= bit(id);
            }
        }

        auto mark_credit(this Channels& self, Channel const& channel) noexcept -> void {
            if (channel.consumed >= window_adjust) self.pending_ |= bit(channel.id);
        }

    public:
        [[nodiscard]] auto available(this Channels const& self) noexcept -> bool { return self.free_ != 0; }
        [[nodiscard]] auto receiving(this Channels const& self) noexcept -> bool { return self.free_ != ~Mask{0}; }

        [[nodiscard]] auto find(this auto& self, std::uint64_t handle) noexcept {
            auto& channel = self.slots_[(handle - 1) % max_channels];
            return channel.active && !channel.released && std::uint64_t{channel.id} + 1 == handle ? &channel : nullptr;
        }

        [[nodiscard]] auto reserve(this Channels& self) noexcept -> Channel& {
            auto index = static_cast<unsigned>(std::countr_zero(self.free_));
            auto& channel = self.slots_[index];
            if (!channel.id) channel.id = index;
            self.free_ &= ~bit(index);
            channel.active = channel.opening = true;
            return channel;
        }

        auto release(this Channels& self, std::uint64_t handle, std::uint64_t (*clock)()) -> void {
            auto* channel = self.find(handle);
            if (!channel) return;
            if (!channel->opening && !channel->confirmed) {
                self.retire(*channel);
                return;
            }
            channel->reader = nullptr;
            channel->released = true;
            // Both cancel and release can arrive for the same lease. Only
            // the first one needs a timestamp and starts a close deadline.
            channel->close_due = after(clock(), 5000);
            Buffer{}.swap(channel->queue);
            channel->offset = 0;
            self.pending_ |= bit(channel->id);
        }

        [[nodiscard]] auto read(this Channels& self, std::uint64_t handle, std::span<Byte> output,
                                std::size_t& count) noexcept -> int {
            auto* channel = self.find(handle);
            if (!channel || !channel->confirmed) return -1;
            count = channel->take(output);
            self.mark_credit(*channel);
            return count || channel->remote_eof ? NX_READY : NX_WAIT;
        }

        [[nodiscard]] auto receive(this Channels& self, Message type, Reader body) -> bool {
            if (type == Message::global_request) {
                if (!body.string()) return false;
                auto reply = body.byte();
                if (!reply) return false;
                if (*reply) {
                    if (self.failures_ == std::numeric_limits<std::uint32_t>::max()) return false;
                    ++self.failures_;
                }
                return true;
            }
            if (type < Message::confirmed || type > Message::close)
                return type != Message::disconnect && type != Message::new_keys;
            auto id = body.u32();
            if (!id) return false;
            auto& channel = self.slots_[*id % max_channels];
            if (!channel.active || channel.id != *id) return true;
            if (type == Message::confirmed || type == Message::refused) {
                if (!channel.opening) return false;
                channel.opening = false;
                if (type == Message::confirmed) {
                    auto peer = body.u32(), credit = body.u32(), limit = body.u32();
                    if (!peer || !credit || !limit) return false;
                    channel.peer = *peer;
                    channel.credit = *credit;
                    channel.limit = std::clamp(*limit, 1024u, max_chunk);
                    channel.confirmed = true;
                }
                return true;
            }
            if (!channel.confirmed) return false;
            switch (type) {
            case Message::adjust: {
                auto delta = body.u32();
                if (!delta) return false;
                auto credit = std::uint64_t{channel.credit} + *delta;
                channel.credit = static_cast<std::uint32_t>(std::min<std::uint64_t>(0x7fffffffu, credit));
                return true;
            }
            case Message::extended:
            case Message::data: {
                if (type == Message::extended && !body.u32()) return false;
                auto bytes = body.string();
                if (!bytes || bytes->size() > channel.window || channel.remote_eof) return false;
                if (type == Message::extended) {
                    channel.window -= static_cast<std::uint32_t>(bytes->size());
                    channel.consumed += static_cast<std::uint32_t>(bytes->size());
                } else channel.deliver(*bytes);
                self.mark_credit(channel);
                return true;
            }
            case Message::eof:
            case Message::close:
                channel.remote_eof = true;
                if (type == Message::close) channel.remote_close = true;
                if (channel.remote_close || channel.local_eof) self.pending_ |= bit(channel.id);
                return true;
            default:
                return false;
            }
        }

        auto half_close(this Channels& self, Channel& channel) noexcept -> void {
            channel.local_eof = true;
            if (channel.remote_eof) self.pending_ |= bit(channel.id);
        }

        // Only visit channels with credit, close work, or an active deadline.
        // During rekey retain queued control messages without sending them.
        [[nodiscard]] auto control(this Channels& self, std::uint64_t now, bool writable,
                                   std::uint64_t& due, Control& frame) -> bool {
            if (writable && self.failures_) {
                --self.failures_;
                frame.emit(Message::failure);
                return true;
            }
            for (auto mask = self.pending_; mask; mask &= mask - 1) {
                auto& channel = self.slots_[std::countr_zero(mask)];
                if (channel.released) {
                    if (!channel.opening && (!channel.confirmed ||
                        (channel.local_close && (channel.remote_close || now >= channel.close_due)))) {
                        self.retire(channel);
                        continue;
                    }
                    if (channel.opening || channel.local_close) {
                        if (now >= channel.close_due) return false;
                        due = std::min(due, channel.close_due);
                        continue;
                    }
                }
                if (!writable) continue;
                if (!channel.released) self.pending_ &= ~bit(channel.id);
                if (channel.local_close) continue;
                if (channel.released || channel.remote_close || (channel.local_eof && channel.remote_eof)) {
                    frame.emit(Message::close, channel.peer);
                    channel.local_close = true;
                    break;
                }
                if (channel.consumed >= window_adjust) {
                    frame.emit(Message::adjust, channel.peer, channel.consumed);
                    channel.window += std::exchange(channel.consumed, 0);
                    break;
                }
            }
            return true;
        }
    };
}
