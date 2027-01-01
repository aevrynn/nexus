module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.stream;
import std;
import plugin.openconnect.types;
import plugin.openconnect.cstp;
import plugin.openconnect.port;

export namespace openconnect {
    class Stream {
        Port& port_;
        std::uint64_t channel_{}, reader_{}, writer_{};
        std::deque<Bytes> queue_;
        Bytes spare_, wire_;
        std::size_t head_{}, end_{};
        bool eof_{}, blocked_{};

        static auto written(void* context, std::uint64_t task, std::uint64_t generation, int status,
                            std::uint64_t, std::size_t size, nx_socket_address const*) -> void {
            auto& self = *static_cast<Stream*>(context);
            if (task != self.writer_) return;
            self.writer_ = 0;
            if (!self.port_.accepts(generation) || !self.channel_) return;
            auto& front = self.queue_.front();
            // Never replay a prefix of a failed TLS write on a second channel.
            if (status != NX_TASK_OK || size != front.size()) return self.port_.fail();
            if (self.queue_.size() == queue_limit) self.port_.wake();
            if (front.capacity() > self.spare_.capacity()) self.spare_ = std::move(front);
            self.queue_.pop_front();
            self.flush();
        }

        auto flush(this Stream& self) -> void {
            if (self.writer_ || self.queue_.empty()) return;
            self.writer_ = self.port_.write(self.channel_, self.queue_.front(), written, &self);
            if (!self.writer_) self.port_.fail();
        }

        static auto received(void* context, std::uint64_t task, std::uint64_t generation, int status,
                             std::uint64_t, std::size_t size, nx_socket_address const*) -> void {
            auto& self = *static_cast<Stream*>(context);
            if (task != self.reader_) return;
            self.reader_ = 0;
            if (!self.port_.accepts(generation) || !self.channel_) return;
            if (size > self.wire_.size() - self.end_) return self.port_.fail();
            self.end_ += size;
            self.eof_ = status != NX_TASK_OK || !size;
            self.consume(self.port_.now());
            if (self.blocked_) self.port_.wake();
        }

        auto receive(this Stream& self) -> void {
            if (self.eof_) return self.port_.fail();
            if (self.head_ == self.end_) self.head_ = self.end_ = 0;
            if (self.head_ && self.wire_.size() - self.end_ < 1024) {
                std::memmove(self.wire_.data(), self.wire_.data() + self.head_, self.end_ - self.head_);
                self.end_ -= self.head_;
                self.head_ = 0;
            }
            if (self.wire_.size() - self.end_ < 1024) self.wire_.resize(self.end_ + 4096);
            self.reader_ = self.port_.read(self.channel_, std::span(self.wire_).subspan(self.end_), received, &self);
            if (!self.reader_) self.port_.fail();
        }

        // Batch complete data frames only. Leave the first unconsumed frame
        // in the same receiving buffer while delivery is backpressured.
        auto consume(this Stream& self, std::uint64_t now) -> void {
            self.blocked_ = false;
            while (self.head_ < self.end_ && self.port_.active()) {
                auto input = View(self.wire_).subspan(self.head_, self.end_ - self.head_);
                PacketBatch batch;
                while (!input.empty() && !batch.full()) {
                    auto const frame = decode_frame(input);
                    if (!frame) {
                        if (frame.error() == Error::incomplete) break;
                        if (!batch.count) return self.port_.fail();
                        break;
                    }
                    self.port_.timers.rx = now;
                    if (frame->type != CstpType::data) {
                        if (batch.count) break;
                        if (frame->type == CstpType::disconnect) return self.port_.fail();
                        if (frame->type == CstpType::dpd_req && self.writable() &&
                            !self.send(CstpType::dpd_resp, frame->payload)) return self.port_.fail();
                        self.head_ += frame->payload.size() + 8;
                        input = input.subspan(frame->payload.size() + 8);
                        continue;
                    }
                    if (!batch.push(frame->payload)) {
                        if (batch.count) break;
                        self.head_ += frame->payload.size() + 8;
                    }
                    input = input.subspan(frame->payload.size() + 8);
                }
                if (!batch.count) break;
                auto const accepted = self.port_.emit(batch.views());
                for (auto const& packet : batch.views().first(accepted)) self.head_ += packet.length + 8;
                if (accepted != batch.count) {
                    self.blocked_ = true;
                    return;
                }
            }
            if (self.port_.active()) self.receive();
        }

    public:
        explicit Stream(Port& port) : port_(port) {}
        Stream(Stream const&) = delete;
        auto operator=(Stream const&) -> Stream& = delete;
        ~Stream() { port_.close(channel_); }

        auto start(this Stream& self, std::uint64_t id, View prefix, std::uint64_t now) -> void {
            self.channel_ = id;
            self.wire_.resize(std::max<std::size_t>(4096, prefix.size()));
            std::ranges::copy(prefix, self.wire_.begin());
            self.end_ = prefix.size();
            self.consume(now);
        }

        auto stop(this Stream& self) -> void { self.port_.close(self.channel_); }

        [[nodiscard]] auto writable(this Stream const& self) noexcept -> bool {
            return self.queue_.size() < queue_limit;
        }

        [[nodiscard]] auto send(this Stream& self, CstpType type, View payload) -> bool {
            if (!self.writable() || !encode_frame(self.spare_, type, payload)) return false;
            self.queue_.push_back(std::move(self.spare_));
            self.flush();
            return self.port_.active();
        }

        auto poll(this Stream& self, std::uint64_t now, std::uint64_t& next) -> void {
            if (self.blocked_) self.consume(now);
            if (!self.port_.active()) return;
            auto const control = self.port_.timers.poll(now, self.writable(), next);
            if (!control || (*control && !self.send(**control, {}))) return self.port_.fail();
            if (self.blocked_) next = std::min(next, deadline(now, 5));
        }
    };
}
