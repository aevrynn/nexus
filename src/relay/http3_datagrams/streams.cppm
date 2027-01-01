module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
export module relay.http3_datagrams.streams;
import std;
import capy;
import nghttp3;
import quic.http3_headers;
import relay.http3_datagrams.binding;
import relay.http3_datagrams.network;

export namespace relay::http3_datagrams {
    inline auto bytes(nx_quic_bytes value) noexcept -> Bytes { return {value.data, value.size}; }

    // Only the transport queue owns a copy. Keep submitted records pinned
    // through partial ACKs and drop only records still invisible to nghttp3.
    class Body {
        struct Record {
            Packet data;
            bool payload;
        };
        std::deque<Record> records_;
        std::size_t submitted_ = 0, acknowledged_ = 0;
        bool ending_ = false, ended_ = false;

    public:
        [[nodiscard]] auto full(this Body const& self) noexcept -> bool { return self.records_.size() == 64; }
        [[nodiscard]] auto enqueue(this Body& self, Bytes header, Bytes payload, bool fin) -> int {
            if (self.ending_ || self.ended_) return NX_QUIC_ERROR;
            if (self.full()) return NX_QUIC_BLOCKED;
            if (!header.empty() || !payload.empty()) {
                auto& record = self.records_.emplace_back();
                record.payload = !header.empty();
                record.data.reserve(header.size() + payload.size());
                record.data.append_range(header);
                record.data.append_range(payload);
            }
            self.ending_ = fin;
            return NX_QUIC_OK;
        }
        auto rollback(this Body& self, bool record) noexcept -> void {
            if (record) self.records_.pop_back();
            self.ending_ = false;
        }
        auto discard_unsent(this Body& self) -> void {
            auto start = self.records_.begin() + self.submitted_;
            self.records_.erase(std::remove_if(start, self.records_.end(),
                [](Record const& record) { return record.payload; }), self.records_.end());
        }
        auto read(this Body& self, std::span<nghttp3::nghttp3_vec> out, std::uint32_t& flags)
            -> nghttp3::nghttp3_ssize {
            if (self.ended_) return nghttp3::err_wouldblock;
            std::size_t n = 0;
            while (n < out.size() && self.submitted_ < self.records_.size()) {
                auto& bytes = self.records_[self.submitted_++].data;
                out[n++] = {bytes.data(), bytes.size()};
            }
            if (self.ending_ && self.submitted_ == self.records_.size()) {
                self.ended_ = true;
                flags = nghttp3::data_flag_eof;
            } else if (n) flags = nghttp3::data_flag_none;
            else return nghttp3::err_wouldblock;
            return static_cast<nghttp3::nghttp3_ssize>(n);
        }
        auto acknowledge(this Body& self, std::uint64_t size) noexcept -> bool {
            while (size && self.submitted_) {
                auto available = self.records_.front().data.size() - self.acknowledged_;
                if (size < available) {
                    self.acknowledged_ += static_cast<std::size_t>(size);
                    return true;
                }
                size -= available;
                self.acknowledged_ = 0;
                self.records_.pop_front();
                --self.submitted_;
            }
            return !size;
        }
    };

    struct Stream {
        nx_quic_stream handle;
        nx_quic_flow flow{};
        std::unique_ptr<quic::Http3Headers<100, 16384>> headers;
        Body body;
        std::unique_ptr<PacketPort> port;
        std::optional<std::uint64_t> abort;
        std::deque<Packet> received;
        capy::async_event event, writable;
        std::size_t slot = 0, waiting = 0;
        std::uint64_t offset = 0, acknowledged = 0;
        int result = NX_QUIC_BLOCKED;
        bool rx = true, tx = true, closed = false, released = false, canceled = false;
        bool blocked = false;
        explicit Stream(std::int64_t id, std::size_t slot) : handle{id, nullptr}, slot(slot) {}
        [[nodiscard]] auto ready(this Stream const& self) noexcept -> bool {
            return self.result == NX_QUIC_OK && !self.canceled && !self.closed;
        }
    };

    struct Outgoing {
        std::uint64_t stream;
        Packet payload;
    };
    struct View { std::uint64_t stream; Bytes payload; };

    class Streams {
        std::vector<std::unique_ptr<Stream>> slots_;
        Stream* recent_ = nullptr;
        std::deque<Outgoing> outgoing_;
        std::size_t aborts_ = 0;
    public:
        explicit Streams(std::size_t limit) : slots_(limit) {}
        [[nodiscard]] auto all(this Streams const& self) noexcept -> std::span<std::unique_ptr<Stream> const> {
            return self.slots_;
        }
        [[nodiscard]] auto available(this Streams const& self) noexcept -> bool {
            return std::ranges::any_of(self.slots_, [](auto const& slot) { return !slot; });
        }
        [[nodiscard]] auto find(this Streams& self, std::int64_t id) noexcept -> Stream* {
            if (self.recent_ && self.recent_->handle.id == id) return self.recent_;
            for (auto const& item : self.slots_)
                if (item && item->handle.id == id) return self.recent_ = item.get();
            return nullptr;
        }
        [[nodiscard]] auto find(this Streams& self, nx_quic_flow flow) noexcept -> Stream* {
            auto match = [&](Stream* item) {
                return item && item->flow.generation == flow.generation && item->flow.id == flow.id;
            };
            if (match(self.recent_)) return self.recent_;
            for (auto const& item : self.slots_) if (match(item.get())) return self.recent_ = item.get();
            return nullptr;
        }
        auto create(this Streams& self, std::int64_t id) -> Stream* {
            auto* known = self.find(id);
            if (known) return known;
            auto next = std::ranges::find_if(self.slots_, [](auto const& slot) { return !slot; });
            if (next == self.slots_.end()) return nullptr;
            *next = std::make_unique<Stream>(id, static_cast<std::size_t>(next - self.slots_.begin()));
            return self.recent_ = next->get();
        }
        auto reclaim(this Streams& self, Stream& item) noexcept -> void {
            if (!item.closed || !item.released || item.waiting) return;
            if (self.recent_ == &item) self.recent_ = nullptr;
            if (item.abort) --self.aborts_;
            self.slots_[item.slot].reset();
        }
        auto discard(this Streams& self, Stream& item) -> void {
            auto id = static_cast<std::uint64_t>(item.handle.id);
            auto full = self.outgoing_.size() == 64;
            std::erase_if(self.outgoing_, [id](auto const& packet) { return packet.stream == id; });
            // A stream reset can release the last queued datagram. Other
            // writers then have no transmission callback to wake them.
            if (full && self.outgoing_.size() < 64) {
                for (auto const& slot : self.slots_) {
                    if (!slot || !slot->blocked || slot->body.full()) continue;
                    slot->blocked = false;
                    slot->writable.set();
                }
            }
            item.body.discard_unsent();
        }
        auto abort(this Streams& self, Stream& item, std::uint64_t code) -> void {
            if (item.closed || std::exchange(item.canceled, true)) return;
            item.abort = code;
            ++self.aborts_;
            self.discard(item);
            item.event.set();
            item.writable.set();
        }
        [[nodiscard]] auto take_abort(this Streams& self) noexcept
            -> std::optional<std::pair<std::int64_t, std::uint64_t>> {
            if (self.aborts_) for (auto const& slot : self.slots_) if (slot && slot->abort) {
                auto result = std::pair{slot->handle.id, *slot->abort};
                slot->abort.reset();
                --self.aborts_;
                return result;
            }
            return {};
        }
        auto queue(this Streams& self, std::int64_t id, Bytes header, Bytes payload) -> int {
            if (self.outgoing_.size() == 64) return NX_QUIC_BLOCKED;
            auto& data = self.outgoing_.emplace_back(static_cast<std::uint64_t>(id), Packet{}).payload;
            data.reserve(header.size() + payload.size());
            data.append_range(header);
            data.append_range(payload);
            return NX_QUIC_OK;
        }
        auto front(this Streams const& self) noexcept -> std::optional<View> {
            if (self.outgoing_.empty()) return {};
            auto const& item = self.outgoing_.front();
            return View{item.stream, item.payload};
        }
        auto pop(this Streams& self) noexcept -> bool {
            auto blocked = self.outgoing_.size() == 64;
            self.outgoing_.pop_front();
            return blocked;
        }
    };
}
