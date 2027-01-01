module;
#include <nexus/protocol_ip.h>
#include <nexus/protocol_tls_memory.h>
module plugin.openvpn.client;
import std;
import plugin.openvpn.tunnel;

namespace ovpn {
    namespace {
        [[nodiscard]] auto valid_ip(nx_ip_packet const& ip) noexcept -> bool {
            return ip.data && ip.length && ip.length <= 65535 && ip.family == (ip.data[0] >> 4);
        }
    }

    Client::Client(Profile const& cfg, nx_ip_host_v1 const& host, std::uint64_t generation)
        : cfg_(cfg), host_(host), io_(*host.io), generation_(generation) {
        auto const& client = *cfg_.client;
        if (client.random_order && client.remotes.size() > 1) {
            order_.resize(client.remotes.size());
            std::iota(order_.begin(), order_.end(), std::size_t{});
            for (auto i = order_.size(); i > 1; --i) {
                auto bits = session_id(cfg.api);
                std::swap(order_[i - 1], order_[bits % i]);
            }
        } else start_ = client.cursor.load(std::memory_order_relaxed) % client.remotes.size();
    }

    auto Client::launch(std::uint64_t ms) -> bool {
        auto const& client = *cfg_.client;
        auto count = client.remotes.size();
        if (attempt_.stop || ms >= host_.deadline_ms) return false;
        if (std::exchange(attempt_.retry_here, false) && position_) {
            --position_;
            attempt_.retried = true;
        } else attempt_.retried = false;
        if (position_ >= count) return false;
        auto left = count - position_;
        auto index = order_.empty() ? (start_ + position_) % count : order_[position_];
        ++position_;
        auto remaining = host_.deadline_ms - ms;
        auto minimum = remaining > 2400 ? 1200u : (remaining + 1) / 2;
        slice_ = ms + std::max(remaining / left, minimum);
        auto const& remote = client.remotes[index];
        tcp_ = (host_.flags & NX_IP_DETOUR) || remote.transport.value_or(cfg_.handshake.transport) == Transport::tcp;
        auto target = remote.target;
        target.network = tcp_ ? NX_TCP : NX_UDP;
        dial_ = io_.dial(host_.context, generation_, tcp_ ? NX_IP_STREAM : NX_IP_DATAGRAM, &target, slice_, completed, this);
        if (!dial_) retire(ms);
        return true;
    }

    auto Client::retire(std::uint64_t ms) -> void {
        if (retiring_ || stopped_) return;
        retiring_ = true;
        if (dial_) io_.cancel(host_.context, dial_);
        close_channel();
        if (published_) {
            host_.fail(host_.context, generation_);
            return;
        }
        if (!attempt_.retry_here && !attempt_.stop)
            cfg_.client->cursor.fetch_add(1, std::memory_order_relaxed);
        resume_ = after(ms, std::exchange(attempt_.delay, 0));
        wake();
    }

    auto Client::poll(std::uint64_t ms, std::uint64_t& next_ns) -> int {
        next_ns = never;
        if (stopped_) return 0;
        if (retiring_) {
            if (read_ || write_ || dial_) return 0;
            // Old-generation payloads stay pinned until the last completion.
            queue_.clear();
            queued_frames_ = 0;
            tcp_spare_.clear();
            pending_.clear();
            tunnel_.reset();
            frames_.partial.clear();
            peer_.reset();
            if (published_ || attempt_.stop || resume_ >= host_.deadline_ms) return -1;
            if (ms < resume_) { next_ns = nanos(resume_); return 0; }
            retiring_ = false;
        }
        if (dial_) {
            if (ms >= slice_) retire(ms);
            else next_ns = nanos(slice_);
            return 0;
        }
        if (!tunnel_) {
            if (!launch(ms)) return -1;
            if (dial_) next_ns = nanos(slice_);
            return 0;
        }
        if (!pending_.empty() && !resume_read()) { retire(ms); return 0; }
        if (!process(tunnel_->tick(ms))) { retire(ms); return 0; }
        next_poll_ = tunnel_->deadline(ms);
        next_ns = nanos(next_poll_);
        return 0;
    }

    auto Client::submit_read() -> bool {
        read_ = io_.read(host_.context, generation_, channel_, receive_.get(), capacity_, never, completed, this);
        return read_ != 0;
    }

    auto Client::emit(Packet ip) -> int {
        nx_ip_packet packet{ip.data(), ip.size(), static_cast<std::uint8_t>(ip.front() >> 4)};
        return host_.emit_ip(host_.context, generation_, 1, &packet, 1);
    }

    auto Client::resume_read() -> bool {
        auto packet = pending_.begin();
        while (packet != pending_.end()) {
            auto accepted = emit(*packet);
            if (accepted < 0) return false;
            if (!accepted) break;
            ++packet;
        }
        pending_.erase(pending_.begin(), packet);
        return !pending_.empty() || submit_read();
    }

    auto Client::connected(std::uint64_t ms) -> bool {
        auto sid = session_id(cfg_.api);
        if (!sid || ms >= slice_) return false;
        // UDP reads must fit a full datagram. A TCP read can finish part of
        // a record and feed its continuation to TcpFrames on the next turn.
        auto size = tcp_ ? 4096u : 65536u;
        if (capacity_ != size) {
            capacity_ = size;
            receive_ = std::make_unique_for_overwrite<std::uint8_t[]>(size);
        }
        tunnel_.emplace(cfg_, *host_.tls, tcp_ ? Transport::tcp : Transport::udp, host_.mtu,
                        sid, ms, slice_, nullptr, &attempt_);
        return process(tunnel_->begin(ms)) && submit_read();
    }

    auto Client::submit_write() -> bool {
        auto const& wire = queue_.front().wire;
        write_ = io_.write(host_.context, generation_, channel_, wire.data(), wire.size(),
                           stopped_ ? stop_deadline_ : never, completed, this);
        return write_ != 0;
    }

    auto Client::pop_write() -> void {
        auto& front = queue_.front();
        queued_frames_ -= front.frames;
        auto& spare = tcp_ ? tcp_spare_ : scratch_;
        if (front.wire.capacity() > spare.capacity()) spare = std::move(front.wire);
        queue_.pop_front();
    }

    auto Client::drain() -> bool {
        if (write_) return true;
        while (!queue_.empty()) {
            auto const& packet = queue_.front().wire;
            if (!tcp_ && io_.try_send) {
                int result = io_.try_send(host_.context, channel_, packet.data(), packet.size());
                if (result < 0) return false;
                if (result == 1) { pop_write(); continue; }
            }
            return submit_write();
        }
        return true;
    }

    auto Client::queue(Bytes packet) -> bool {
        if (queued_frames_ >= max_queue) return false;
        if (tcp_) {
            auto framed = encode_tcp_frame(packet);
            if (!framed) return false;
            packet = std::move(*framed);
        }
        queue_.emplace_back(std::move(packet));
        ++queued_frames_;
        return drain();
    }

    auto Client::process(Outcome result) -> bool {
        for (auto& wire : result.wire) if (!queue(std::move(wire))) return false;
        if (tunnel_->closed()) return false;
        if (result.established) {
            auto push = tunnel_->take_push();
            if (!push || !publish(*push)) return false;
            published_ = true;
        }
        return true;
    }

    auto Client::receive(Packet wire, std::uint64_t ms) -> bool {
        if (wire.empty()) return true;
        auto op = static_cast<Opcode>(wire.front() >> 3);
        if (op != Opcode::data_v1 && op != Opcode::data_v2) return process(tunnel_->input(wire, ms));
        if (!published_) return true;
        if (scratch_.size() < wire.size()) scratch_.resize(wire.size());
        Outcome out;
        auto plain = tunnel_->open(wire, scratch_, ms, out);
        if (!plain.empty()) {
            auto accepted = pending_.empty() ? emit(plain) : 0;
            if (accepted < 0) return false;
            if (!accepted) pending_.emplace_back(plain.begin(), plain.end());
        }
        return process(std::move(out));
    }

    auto Client::completed(void* user, std::uint64_t task, std::uint64_t generation, int status,
                           std::uint64_t channel, std::size_t n, nx_socket_address const* peer) noexcept -> void {
        auto& self = *static_cast<Client*>(user);
        bool dial = task == self.dial_, write = task == self.write_;
        if (dial) self.dial_ = 0;
        else if (write) self.write_ = 0;
        else if (task == self.read_) self.read_ = 0;
        else return;
        bool ok = status == NX_TASK_OK && generation == self.generation_;
        if (self.retiring_ || self.stopped_) {
            if (dial && channel) self.io_.close(self.host_.context, channel);
            if (self.stopped_ && write && self.stop_deadline_) {
                bool sent = ok && n == self.queue_.front().wire.size();
                self.pop_write();
                if (!sent || self.now() >= self.stop_deadline_ || !self.drain() || !self.write_) self.close_channel();
            }
            if (!self.stopped_) self.wake();
            return;
        }
        if (write) {
            ok = ok && n == self.queue_.front().wire.size();
            self.pop_write();
            if (!ok || !self.drain()) self.retire(self.now());
            return;
        }
        auto ms = self.now();
        if (dial) {
            self.channel_ = channel;
            if (peer) self.peer_ = *peer;
            ok = ok && channel && self.connected(ms);
        } else {
            if (n > self.capacity_) ok = false;
            else if (n && generation == self.generation_ && status != NX_TASK_STALE && status != NX_TASK_CANCELLED) {
                Packet input(self.receive_.get(), n);
                auto dispatch = [&](Packet packet) { return self.receive(packet, ms); };
                if (!(self.tcp_ ? self.frames_.feed(input, dispatch) : dispatch(input))) ok = false;
            }
            ok = ok && (n || !self.tcp_) && (!self.pending_.empty() || self.submit_read());
        }
        if (!ok) self.retire(ms);
        else if (dial || self.tunnel_->deadline(ms) < self.next_poll_) self.wake();
    }

    auto Client::send_stream(std::span<nx_ip_packet const> packets, std::uint64_t ms) -> int {
        // Coalesce only this call's frames. No timer, cross-call accumulation,
        // or change to the 256-frame budget. Each frame keeps its own length.
        constexpr std::size_t overhead = kDataV2Overhead + 4;
        constexpr std::size_t max_write = 65535 + 2; // One maximum-length TCP record.
        std::size_t capacity{}, count{};
        for (auto const& packet : packets) {
            if (!valid_ip(packet) || (count && capacity + packet.length + overhead > max_write)) break;
            capacity += packet.length + overhead;
            ++count;
        }
        if (!count) return -1;
        capacity = std::min(capacity, max_write);
        if (tcp_spare_.capacity() < capacity) tcp_spare_.clear();
        if (tcp_spare_.size() < capacity) tcp_spare_.resize(capacity);
        std::size_t used{}, frames{};
        for (auto const& packet : packets.first(count)) {
            auto n = tunnel_->seal(std::span(tcp_spare_).subspan(used), {packet.data, packet.length}, ms);
            if (!n) break;
            used += *n;
            ++frames;
        }
        if (frames) {
            tcp_spare_.resize(used);
            queue_.emplace_back(std::move(tcp_spare_), frames);
            queued_frames_ += frames;
            if (!drain()) {
                host_.fail(host_.context, generation_);
                return -1;
            }
        }
        if (frames != count) host_.fail(host_.context, generation_);
        return frames ? static_cast<int>(frames) : -1;
    }

    auto Client::send_datagrams(std::span<nx_ip_packet const> packets, std::uint64_t ms) -> int {
        int accepted{};
        for (auto const& packet : packets) {
            if (!valid_ip(packet)) return accepted ? accepted : -1;
            Packet ip(packet.data, packet.length);
            auto size = ip.size() + kDataV2Overhead + 2;
            bool direct = io_.try_send && queue_.empty();
            auto& dest = direct ? scratch_ : queue_.emplace_back().wire;
            if (dest.size() < size) dest.resize(size);
            auto n = tunnel_->seal(dest, ip, ms);
            if (!n) {
                if (!direct) queue_.pop_back();
                host_.fail(host_.context, generation_);
                return accepted ? accepted : -1;
            }
            if (direct) {
                int sent = io_.try_send(host_.context, channel_, dest.data(), *n);
                if (sent == 1) { ++accepted; continue; }
                if (sent < 0) { host_.fail(host_.context, generation_); return accepted ? accepted : -1; }
                // A zero result commits nothing. Hand ownership to write
                // instead of copying and immediately retrying try_send.
                dest.resize(*n);
                queue_.emplace_back(std::move(dest));
            } else dest.resize(*n);
            ++queued_frames_;
            if (!write_ && !submit_write()) {
                host_.fail(host_.context, generation_);
                return accepted ? accepted : -1;
            }
            ++accepted;
        }
        return accepted;
    }

    auto Client::send(std::uint64_t revision, std::span<nx_ip_packet const> packets, std::uint64_t ms) -> int {
        if (revision != 1 || !published_ || stopped_ || retiring_ || queued_frames_ >= max_queue) return 0;
        packets = packets.first(std::min(packets.size(), max_queue - queued_frames_));
        if (packets.empty()) return 0;
        auto accepted = tcp_ ? send_stream(packets, ms) : send_datagrams(packets, ms);
        if (accepted > 0 && tunnel_->deadline(ms) <= ms) wake();
        return accepted;
    }

    auto Client::stop() -> void {
        if (std::exchange(stopped_, true)) return;
        if (dial_) io_.cancel(host_.context, dial_);
        if (read_) io_.cancel(host_.context, read_);
        if (!retiring_ && channel_ && tunnel_ && published_ && !tcp_) {
            auto exit = tunnel_->exit_packets();
            if (!exit.empty()) {
                stop_deadline_ = now() + 200;
                for (auto& packet : exit) queue_.emplace_back(std::move(packet));
                queued_frames_ += exit.size();
                if (drain() && write_) return;
            }
        }
        close_channel();
    }
}
