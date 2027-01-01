module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.datagram;
import std;
import plugin.openconnect.types;
import plugin.openconnect.config;
import plugin.openconnect.cstp;
import plugin.openconnect.records;
import plugin.openconnect.hello;
import plugin.openconnect.dtls;
import plugin.openconnect.port;

export namespace openconnect {
    class Datagram {
        struct Pending {
            Bytes packet;
            std::uint64_t flight{};
        };

        Port& port_;
        std::uint64_t channel_{}, reader_{}, writer_{};
        std::optional<Dtls> engine_;
        std::deque<Pending> output_;
        using ReceiveBuffer = std::array<std::uint8_t, 65536>;
        std::unique_ptr<ReceiveBuffer> wire_;
        Bytes hello_, scratch_;
        Plaintext input_;
        std::size_t cursor_{};
        std::uint64_t started_{}, flight_at_{}, last_rx_{}, last_probe_{}, interval_{};
        std::uint64_t flight_id_{};
        std::size_t pending_{};
        unsigned missed_{}, errors_{};
        bool ready_{}, sent_failed_{};

        static constexpr std::uint64_t timeout = 5000;
        static constexpr std::uint64_t retry = 250;

        // The host owns neither buffer. On fallback allow both directions
        // to drain before disposing of any borrowed packet storage.
        auto release(this Datagram& self) -> void {
            if (self.channel_ || self.reader_ || self.writer_ || !self.engine_) return;
            self.engine_.reset();
            self.wire_.reset();
            self.input_ = Plaintext{};
            self.output_ = std::deque<Pending>{};
            self.hello_ = Bytes{};
            self.scratch_ = Bytes{};
        }

        auto fallback(this Datagram& self) -> void {
            self.stop();
            if (self.port_.profile.fallback) self.port_.wake();
            else self.port_.fail();
        }

        auto error(this Datagram& self) -> void {
            if (++self.errors_ >= 5) self.fallback();
        }

        auto establish(this Datagram& self, std::uint64_t now) -> void {
            if (self.ready_) return;
            self.ready_ = true;
            self.last_rx_ = self.last_probe_ = self.flight_at_ = now;
            self.missed_ = self.errors_ = 0;
            self.port_.wake();
        }

        auto complete(this Datagram& self, std::uint64_t flight, bool ok, std::uint64_t now) -> void {
            if (flight && flight == self.flight_id_ && self.pending_) {
                --self.pending_;
                self.sent_failed_ |= !ok;
                if (!self.pending_ && !self.sent_failed_) self.establish(now);
                if (self.sent_failed_) self.port_.wake();
            }
            if (!ok) self.error();
        }

        static auto written(void* context, std::uint64_t task, std::uint64_t generation, int status,
                            std::uint64_t, std::size_t size, nx_socket_address const*) -> void {
            auto& self = *static_cast<Datagram*>(context);
            if (task != self.writer_) return;
            self.writer_ = 0;
            if (!self.channel_) return self.release();
            if (!self.port_.accepts(generation)) return;
            auto& front = self.output_.front();
            bool const sent = status == NX_TASK_OK && size == front.packet.size();
            auto const flight = front.flight;
            if (self.output_.size() == queue_limit) self.port_.wake();
            if (front.packet.capacity() > self.scratch_.capacity()) self.scratch_ = std::move(front.packet);
            self.output_.pop_front();
            self.complete(flight, sent, self.port_.now());
            self.flush();
        }

        [[nodiscard]] auto immediate(this Datagram& self, View packet) -> int {
            auto const& host = self.port_.host;
            if (!host.io->try_send) return 0;
            return host.io->try_send(host.context, self.channel_, packet.data(), packet.size());
        }

        auto flush(this Datagram& self) -> void {
            while (self.channel_ && !self.writer_ && !self.output_.empty()) {
                auto const& front = self.output_.front();
                auto const status = self.immediate(front.packet);
                if (!status) {
                    self.writer_ = self.port_.write(self.channel_, front.packet, written, &self);
                    if (self.writer_) return;
                }
                auto const flight = front.flight;
                self.output_.pop_front();
                self.complete(flight, status > 0, self.port_.now());
            }
        }

        // Borrow cached handshake flights, but transfer a freshly sealed data
        // buffer to the queue on EAGAIN. Nothing is copied on a direct send.
        [[nodiscard]] auto enqueue(this Datagram& self, View packet, std::uint64_t flight = 0, bool own = false) -> bool {
            if (!self.channel_ || self.output_.size() >= queue_limit) return false;
            if (self.output_.empty()) {
                auto const status = self.immediate(packet);
                if (status) return status > 0;
            }
            auto& item = self.output_.emplace_back();
            item.flight = flight;
            if (own) item.packet = std::move(self.scratch_);
            else item.packet.assign_range(packet);
            if (!self.writer_) {
                self.writer_ = self.port_.write(self.channel_, item.packet, written, &self);
                if (!self.writer_) {
                    self.output_.pop_back();
                    return false;
                }
            }
            if (flight) ++self.pending_;
            return true;
        }

        auto final_flight(this Datagram& self, std::uint64_t now) -> void {
            auto const& records = self.engine_->flight();
            if (records.empty() || self.pending_) return;
            self.sent_failed_ = false;
            // A retransmitted Finished cannot extend the retention deadline.
            if (!self.ready_) self.flight_at_ = now;
            ++self.flight_id_;
            for (auto const& packet : records) {
                if (!self.enqueue(packet, self.flight_id_)) {
                    self.sent_failed_ = true;
                    self.error();
                    if (!self.channel_) return;
                }
            }
            if (!self.sent_failed_ && !self.pending_) self.establish(now);
            self.port_.wake();
        }

        [[nodiscard]] auto send(this Datagram& self, CstpType type, View payload) -> bool {
            if (self.output_.size() >= queue_limit) return false;
            if (self.engine_->encode(self.scratch_, type, payload) && self.enqueue(self.scratch_, 0, true)) return true;
            self.error();
            return false;
        }

        static auto received(void* context, std::uint64_t task, std::uint64_t generation, int status,
                             std::uint64_t, std::size_t size, nx_socket_address const*) -> void {
            auto& self = *static_cast<Datagram*>(context);
            if (task != self.reader_) return;
            self.reader_ = 0;
            if (!self.channel_) return self.release();
            if (!self.port_.accepts(generation)) return;
            auto const now = self.port_.now();
            if (status != NX_TASK_OK || size > self.wire_->size()) self.error();
            else if (size) self.process(std::span(*self.wire_).first(size), now);
            if (!self.channel_) return;
            // Keep early records in the socket until the complete final
            // flight is committed. A failed write may still need a retry.
            if (!self.ready_ && self.engine_->established()) return;
            if (self.cursor_ == self.input_.size()) self.receive();
            else self.port_.wake();
        }

        auto receive(this Datagram& self) -> void {
            if (!self.port_.active()) return;
            self.reader_ = self.port_.read(self.channel_, *self.wire_, received, &self);
            if (!self.reader_) self.fallback();
        }

        auto deliver(this Datagram& self, std::uint64_t now) -> void {
            auto const& input = self.input_;
            while (self.channel_ && self.cursor_ < input.size()) {
                PacketBatch batch;
                auto end = self.cursor_;
                while (!batch.full() && end < input.size()) {
                    auto const frame = input[end];
                    auto const payload = frame.payload;
                    if (frame.type == CstpType::data) {
                        self.port_.timers.rx = now;
                        if (!batch.push(payload)) {
                            if (batch.count) break;
                            ++self.cursor_;
                        }
                    } else {
                        if (batch.count) break;
                        if (frame.type == CstpType::disconnect) return self.fallback();
                        if (frame.type == CstpType::dpd_req) (void)self.send(CstpType::dpd_resp, payload);
                        ++self.cursor_;
                        if (!self.channel_) return;
                    }
                    ++end;
                }
                if (!batch.count) continue;
                auto const accepted = self.port_.emit(batch.views());
                self.cursor_ += accepted;
                if (accepted != batch.count) return;
            }
        }

        auto process(this Datagram& self, std::span<std::uint8_t> datagram, std::uint64_t now) -> void {
            auto& engine = *self.engine_;
            if (!engine.established() || datagram.front() == 20 || datagram.front() == 22) {
                if (self.ready_ && now >= deadline(self.flight_at_, timeout)) return;
                if (!engine.handshake(datagram)) return;
                if (engine.established()) {
                    self.hello_.clear();
                    self.final_flight(now);
                }
                return;
            }
            self.cursor_ = 0;
            if (!engine.decode(datagram, self.input_)) return;
            self.last_rx_ = now;
            self.missed_ = self.errors_ = 0;
            if (self.port_.revision) self.deliver(now);
        }

    public:
        explicit Datagram(Port& port) : port_(port) {}
        Datagram(Datagram const&) = delete;
        auto operator=(Datagram const&) -> Datagram& = delete;
        ~Datagram() { port_.close(channel_); }

        [[nodiscard]] auto start(this Datagram& self, std::uint64_t channel, Negotiation const& result,
                                 Master const& secret, std::uint64_t now) -> bool {
            self.channel_ = channel;
            auto const session = result.session;
            if (!result.suite || session.empty() || session.size() > 64) return false;
            Bytes id(session.size() / 2);
            if (!decode_hex_exact(session, id)) id.assign_range(session);
            if (id.empty() || id.size() > 32) return false;
            auto& engine = self.engine_.emplace(self.port_.profile.keys, *result.suite, secret, std::move(id));
            auto hello = engine.hello();
            if (!hello) return false;
            self.hello_ = std::move(*hello);
            self.started_ = self.flight_at_ = now;
            self.interval_ = result.dtls_dpd.value_or(result.dpd) * 1000u;
            if (!self.enqueue(self.hello_)) return false;
            // Accommodate a full UDP payload including coalesced records.
            self.wire_ = std::make_unique_for_overwrite<ReceiveBuffer>();
            self.receive();
            return self.channel_ != 0;
        }

        auto stop(this Datagram& self) -> void {
            self.port_.close(self.channel_);
            self.ready_ = false;
        }
        [[nodiscard]] auto ready(this Datagram const& self) noexcept -> bool { return self.ready_; }

        [[nodiscard]] auto send_ip(this Datagram& self, View packet) -> bool {
            return self.ready_ && self.send(CstpType::data, packet);
        }

        auto poll(this Datagram& self, std::uint64_t now, std::uint64_t& next) -> void {
            if (!self.channel_) {
                if (self.engine_) self.release();
                return;
            }
            if (!self.ready_) {
                auto const expiry = deadline(self.started_, timeout);
                if (now >= expiry) return self.fallback();
                next = std::min(next, expiry);
                if (self.pending_) return;
                if (now >= deadline(self.flight_at_, retry)) {
                    self.flight_at_ = now;
                    if (self.engine_->established()) self.final_flight(now);
                    else if (!self.enqueue(self.hello_)) self.error();
                }
                if (!self.channel_) return;
                if (!self.ready_) {
                    if (!self.pending_) next = std::min(next, deadline(self.flight_at_, retry));
                    return;
                }
            }
            if (self.port_.revision && self.cursor_ < self.input_.size()) {
                self.deliver(now);
                if (!self.channel_) return;
                if (self.cursor_ != self.input_.size()) next = std::min(next, deadline(now, 5));
            }
            if (!self.reader_ && self.cursor_ == self.input_.size()) {
                self.receive();
                if (!self.channel_) return;
            }
            if (!self.engine_->flight().empty()) {
                auto const drop = deadline(self.flight_at_, timeout);
                if (now >= drop) self.engine_->clear_flight();
                else next = std::min(next, drop);
            }
            auto due = deadline(std::max(self.last_rx_, self.last_probe_), self.interval_);
            if (now >= due) {
                if (self.missed_ >= 3) return self.fallback();
                ++self.missed_;
                self.last_probe_ = now;
                (void)self.send(CstpType::dpd_req, {});
                due = deadline(now, self.interval_);
            }
            next = std::min(next, due);
        }
    };
}
