module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.worker;
import std;
import plugin.openconnect.types;
import plugin.openconnect.config;
import plugin.openconnect.otp;
import plugin.openconnect.http;
import plugin.openconnect.cstp;
import plugin.openconnect.exchange;
import plugin.openconnect.port;
import plugin.openconnect.stream;
import plugin.openconnect.datagram;

export namespace openconnect {
    class Worker {
        enum class Stage { initial, otp, dial_tls, write, read, dial_udp, handshake, ready };
        Port port_;
        Stream stream_;
        Datagram datagram_;
        Stage stage_{};
        std::unique_ptr<Exchange> exchange_;
        std::uint64_t task_{}, channel_{};

        auto submit(this Worker& self, Stage stage, std::uint64_t task) -> void {
            self.task_ = task;
            self.stage_ = stage;
            if (!task) self.port_.fail();
        }

        auto send_request(this Worker& self) -> void {
            auto& x = *self.exchange_;
            auto request = x.build();
            if (!request) return self.port_.fail();
            if (!*request) {
                auto const delay = x.backoff;
                x.backoff = std::min(50u, x.backoff * 2);
                auto const& host = self.port_.host;
                if (deadline(self.port_.now(), delay) >= host.deadline_ms) return self.port_.fail();
                self.submit(Stage::otp, host.io->schedule(host.context, self.port_.generation, delay, done, &self));
                return;
            }
            self.submit(Stage::dial_tls, self.port_.dial(x.profile.server, done, &self));
        }

        auto next_round(this Worker& self) -> void {
            auto& x = *self.exchange_;
            x.reset();
            x.connect = !x.profile.cookie.empty() || !x.auth.cookie.empty();
            if (!x.connect) {
                auto step = x.auth.next(!x.profile.password.empty(), x.profile.token.active());
                if (!step) return self.port_.fail();
                x.step = *step;
                x.backoff = 5;
            }
            self.send_request();
        }

        auto read_response(this Worker& self) -> void {
            auto& x = *self.exchange_;
            auto room = std::span<std::uint8_t>(x.buffer);
            if (!x.connect) room = room.first(std::min(room.size(), Response::limit - x.response.size()));
            self.submit(Stage::read, self.port_.read(self.channel_, room, done, &self, self.port_.host.deadline_ms));
        }

        auto publish(this Worker& self, std::uint64_t now) -> void {
            auto& x = *self.exchange_;
            if (!self.port_.active() || now >= self.port_.host.deadline_ms) return self.port_.fail();
            if (!x.negotiated.publish(self.port_.host, self.port_.generation, 1, x.peers))
                return self.port_.fail();
            self.port_.revision = 1;
            self.port_.timers.start(x.negotiated, now);
            self.stage_ = Stage::ready;
            self.stream_.start(std::exchange(self.channel_, 0), bytes(x.response).subspan(x.prefix), now);
            self.exchange_.reset();
            self.port_.wake();
        }

        auto unavailable(this Worker& self) -> void {
            self.datagram_.stop();
            if (self.port_.profile.dtls && !self.port_.profile.fallback) self.port_.fail();
            else self.publish(self.port_.now());
        }

        auto udp(this Worker& self) -> void {
            auto const& x = *self.exchange_;
            auto const& result = x.negotiated;
            auto const& peer = x.peer;
            if (!x.dtls || !result.suite || result.session.empty() || !peer.port ||
                (peer.ip.family != 4 && peer.ip.family != 6)) return self.unavailable();
            nx_destination destination{
                .network = NX_UDP, .family = peer.ip.family,
                .length = static_cast<std::uint8_t>(address_size(peer.ip.family)),
                .port = result.dtls_port ? result.dtls_port : peer.port,
            };
            std::copy_n(peer.ip.bytes, destination.length, destination.host);
            auto const task = self.port_.dial(destination, done, &self);
            if (!task) return self.unavailable();
            self.submit(Stage::dial_udp, task);
        }

        static auto done(void* context, std::uint64_t task, std::uint64_t generation, int status,
                         std::uint64_t channel, std::size_t size, nx_socket_address const* peer) -> void {
            auto& self = *static_cast<Worker*>(context);
            auto& port = self.port_;
            bool const dial = self.stage_ == Stage::dial_tls || self.stage_ == Stage::dial_udp;
            auto const now = port.now();
            if (task != self.task_ || !port.accepts(generation) || now >= port.host.deadline_ms) {
                if (dial && status == NX_TASK_OK) port.close(channel);
                if (task == self.task_ && port.active()) port.fail();
                return;
            }
            self.task_ = 0;
            auto& x = *self.exchange_;
            if (status != NX_TASK_OK && !(self.stage_ == Stage::read && status == NX_TASK_EOF)) {
                if (self.stage_ == Stage::dial_udp && status == NX_TASK_FAILED) return self.unavailable();
                return port.fail();
            }
            switch (self.stage_) {
            case Stage::otp: return self.send_request();
            case Stage::dial_tls:
                self.channel_ = channel;
                x.remember(peer);
                self.submit(Stage::write, port.write(channel, bytes(x.request), done, &self, port.host.deadline_ms));
                return;
            case Stage::write:
                if (size != x.request.size()) return port.fail();
                cleanse(port.profile.keys, x.request);
                x.request.clear();
                return self.read_response();
            case Stage::read: {
                auto complete = x.read(size, status == NX_TASK_EOF || !size);
                if (!complete) return port.fail();
                if (!*complete) return self.read_response();
                if (x.connect) {
                    if (status == NX_TASK_EOF) return port.fail();
                    return self.udp();
                }
                port.close(self.channel_);
                return self.next_round();
            }
            case Stage::dial_udp:
                x.remember(peer);
                if (!self.datagram_.start(channel, x.negotiated, x.master, now)) return self.unavailable();
                if (port.profile.fallback) return self.publish(now);
                self.stage_ = Stage::handshake;
                port.wake();
                return;
            default: return port.fail();
            }
        }

    public:
        Worker(Profile const& profile, nx_ip_host_v1 const& host, std::uint64_t generation)
            : port_{profile, host, generation}, stream_(port_), datagram_(port_) {}
        Worker(Worker const&) = delete;
        auto operator=(Worker const&) -> Worker& = delete;
        ~Worker() { stop(); }

        auto stop(this Worker& self) -> void {
            if (std::exchange(self.port_.stopped, true)) return;
            self.port_.cancel(self.task_);
            self.port_.close(self.channel_);
            self.stream_.stop();
            self.datagram_.stop();
            if (self.port_.revision) {
                auto const& host = self.port_.host;
                nx_ip_network withdrawn{.revision = self.port_.revision + 1, .flags = NX_IP_WITHDRAWN};
                // Stale generations may have already been retired by the host.
                (void)host.publish(host.context, self.port_.generation, &withdrawn);
                self.port_.revision = 0;
            }
        }

        [[nodiscard]] auto poll(this Worker& self, std::uint64_t now, std::uint64_t& next) -> int {
            next = never;
            if (!self.port_.active()) return -1;
            if (self.stage_ != Stage::ready && now >= self.port_.host.deadline_ms) return -1;
            if (self.stage_ == Stage::initial) {
                self.exchange_ = std::make_unique<Exchange>(self.port_.profile, self.port_.host);
                self.next_round();
            }
            if (self.stage_ == Stage::handshake && self.datagram_.ready()) self.publish(now);
            if (!self.port_.active()) return -1;
            self.datagram_.poll(now, next);
            if (self.port_.active() && self.stage_ == Stage::ready) self.stream_.poll(now, next);
            else next = std::min(next, self.port_.host.deadline_ms);
            return self.port_.active() ? 0 : -1;
        }

        [[nodiscard]] auto send(this Worker& self, std::uint64_t revision, std::span<nx_ip_packet const> packets,
                                std::uint64_t now) -> int {
            if (!self.port_.active()) return -1;
            if (self.stage_ != Stage::ready || revision != self.port_.revision) return 0;
            int count = 0;
            auto const& profile = self.port_.profile;
            for (auto const& packet : packets) {
                if (!packet.length || !packet.data || packet.length > 65535 || packet.family != packet.data[0] >> 4 ||
                    (packet.family != 4 && packet.family != 6)) break;
                View payload(packet.data, packet.length);
                if (!self.datagram_.send_ip(payload)) {
                    if (!self.port_.active() || (profile.dtls && !profile.fallback) ||
                        !self.stream_.send(CstpType::data, payload)) break;
                }
                ++count;
            }
            if (count) self.port_.timers.tx = now;
            if (!count && !self.port_.active()) return -1;
            return count;
        }
    };
}
