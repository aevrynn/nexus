module;
#include <nexus/protocol_quic_tunnel.h>
export module plugin.masque.connection;
import std;
import plugin.masque.address;
import plugin.masque.capsule;
import plugin.masque.config;
import plugin.masque.headers;
import plugin.masque.link;

export namespace plugin::masque {
    class Connection {
        enum class Phase { opening, resolving, established, closed };
        struct Stream {
            std::int64_t id;
            nx_quic_flow flow;
            Phase phase = Phase::opening;
            bool rx = true, tx = true, reliable = false, routed = false;
            Reader reader;
            std::unique_ptr<Link> link;
            std::uint16_t requested_port = 0;

            [[nodiscard]] auto established(this Stream const& self) noexcept -> bool {
                return self.phase == Phase::established;
            }
        };
        Config const& config_;
        nx_quic_port_v1 const& port_;
        static constexpr std::size_t capacity = 16;
        std::array<std::unique_ptr<Stream>, capacity> streams_{};
        std::uint64_t generation_ = 1;
        bool stopped_ = false, withdrawing_ = false;

        [[nodiscard]] auto find(this Connection& self, nx_quic_flow flow) noexcept -> Stream* {
            if (flow.id >= self.streams_.size()) return nullptr;
            auto* target = self.streams_[flow.id].get();
            return target && target->flow.generation == flow.generation ? target : nullptr;
        }
        static constexpr auto preferred_slot(std::int64_t id) noexcept -> std::size_t {
            // Client-initiated bidirectional QUIC stream IDs advance by four.
            return (static_cast<std::uint64_t>(id) >> 2) % capacity;
        }
        [[nodiscard]] auto find(this Connection& self, std::int64_t id) noexcept -> Stream* {
            auto* candidate = self.streams_[preferred_slot(id)].get();
            if (candidate && candidate->id == id) return candidate;
            // A long-lived stream can occupy a newer stream's preferred slot.
            for (auto const& stream : self.streams_)
                if (stream && stream->id == id) return stream.get();
            return nullptr;
        }

        [[nodiscard]] auto create(this Connection& self, nx_quic_stream& handle) -> Stream* {
            if (self.stopped_ || !self.generation_ || handle.state || handle.id < 0 || (handle.id & 3) ||
                handle.id >= (std::int64_t{1} << 62)) return nullptr;
            auto slot = preferred_slot(handle.id);
            if (self.find(handle.id)) return nullptr;
            if (self.streams_[slot]) {
                auto empty = std::ranges::find_if(self.streams_, [](auto const& stream) { return !stream; });
                if (empty == self.streams_.end()) return nullptr;
                slot = static_cast<std::size_t>(empty - self.streams_.begin());
            }
            auto& stream = self.streams_[slot];
            stream = std::make_unique<Stream>(handle.id, nx_quic_flow{slot, self.generation_++});
            handle.state = stream.get();
            return stream.get();
        }

        auto retire(this Connection& self, Stream& stream) noexcept -> void {
            if (std::exchange(stream.phase, Phase::closed) == Phase::closed) return;
            stream.rx = stream.tx = false;
            stream.link.reset();
            if (std::exchange(stream.routed, false)) self.port_.forward->close_udp(self.port_.context, stream.flow);
        }
        auto abort(this Connection& self, Stream& stream, std::uint64_t code = 0x10c) -> int {
            if (stream.phase == Phase::closed) return NX_QUIC_OK;
            self.retire(stream);
            return self.port_.reset(self.port_.context, stream.id, code);
        }

        auto respond(this Connection& self, Stream& stream, bool accept) -> int {
            auto const& port = self.port_;
            static constexpr nx_h3_field success[]{field(":status", "200"), field("capsule-protocol", "?1")};
            static constexpr nx_h3_field denied[]{field(":status", "403")};
            if (!accept) {
                self.retire(stream);
                return port.headers(port.context, stream.id, denied, 1, NX_QUIC_END);
            }
            if (port.headers(port.context, stream.id, success, 2, 0)) return self.abort(stream);
            stream.phase = Phase::established;
            if (stream.link && !stream.link->start()) return self.abort(stream);
            return NX_QUIC_OK;
        }

        auto inbound(this Connection& self, Stream& stream, Headers const& headers) -> int {
            auto const& config = self.config_;
            if (!config.authenticate(headers)) return self.respond(stream, false);
            if (headers.protocol == "connect-ip") {
                if (!config.ip || self.withdrawing_) return self.respond(stream, false);
                std::optional<Scope> scope;
                if (config.path == default_path) scope = ip_scope(config.keys, headers.path);
                else if (headers.path == config.path) scope = config.scope;
                if (!scope) return self.respond(stream, false);
                stream.link = std::make_unique<Link>(config, self.port_, stream.id, stream.flow.generation, *scope);
                return self.respond(stream, stream.link->bind());
            }
            if (headers.protocol != "connect-udp" || config.allow.empty()) return self.respond(stream, false);
            auto target = udp_target(config.keys, headers.path);
            if (!target) return self.respond(stream, false);
            auto const& port = self.port_;
            stream.requested_port = target->port;
            stream.phase = Phase::resolving;
            stream.reliable = true;
            if (port.forward->route_udp(port.context, stream.flow, {.address = &*target, .stream = stream.id}, NX_QUIC_FIXED_PEER | NX_QUIC_DONT_FRAGMENT))
                return self.respond(stream, false);
            stream.routed = true;
            return NX_QUIC_OK;
        }

        auto outbound(this Connection& self, Stream& stream, std::string_view path) -> int {
            auto const& cfg = self.config_;
            std::array<nx_h3_field, 7> base{
                field(":method", "CONNECT"), field(":protocol", cfg.ip ? std::string_view(cfg.protocol) : "connect-udp"),
                field(":scheme", "https"), field(":authority", cfg.authority), field(":path", path),
                field("proxy-authorization", cfg.authorization), field("capsule-protocol", "?1")
            };
            std::vector<nx_h3_field> extended;
            std::span<nx_h3_field const> fields = base;
            if (!cfg.headers.empty()) {
                extended.reserve(cfg.headers.size() + base.size());
                extended.append_range(base);
                for (auto const& [name, value] : cfg.headers) extended.push_back(field(name, value));
                fields = extended;
            }
            auto const& port = self.port_;
            if (port.headers(port.context, stream.id, fields.data(), fields.size(), 0)) {
                self.abort(stream);
                return NX_QUIC_ERROR;
            }
            return NX_QUIC_OK;
        }

        [[nodiscard]] auto packet(this Connection& self, Stream& stream, Capsule kind, Bytes payload) -> bool {
            if (stream.link) return stream.link->incoming(kind, payload);
            auto const& port = self.port_;
            return port.forward->deliver(port.context, stream.flow, {}, wire(payload)) >= NX_QUIC_OK;
        }

        auto finish(this Connection& self, Stream& stream, bool receive) -> int {
            if (stream.phase == Phase::closed) return NX_QUIC_OK;
            if (!stream.established() || stream.link) return self.abort(stream);
            if (receive && !stream.reader.complete()) return self.abort(stream, 0x10e);
            (receive ? stream.rx : stream.tx) = false;
            if (!stream.rx && !stream.tx) self.retire(stream);
            else if (!self.config_.server && receive) return self.abort(stream);
            return NX_QUIC_OK;
        }

    public:
        Connection(Config const& cfg, nx_quic_port_v1 const& port) : config_(cfg), port_(port) {}
        Connection(Connection const&) = delete;
        auto operator=(Connection const&) -> Connection& = delete;
        ~Connection() { stop(); }

        auto stop(this Connection& self) noexcept -> void {
            if (std::exchange(self.stopped_, true)) return;
            for (auto const& stream : self.streams_) if (stream) self.retire(*stream);
        }
        auto withdraw(this Connection& self) -> int {
            self.withdrawing_ = true;
            for (auto const& stream : self.streams_)
                if (stream && stream->link && stream->established() && !stream->link->withdraw()) return NX_QUIC_ERROR;
            return NX_QUIC_OK;
        }

        auto open(this Connection& self, nx_destination const* target, std::int64_t& id, nx_quic_flow* flow) -> int {
            auto const& config = self.config_;
            if (self.stopped_ || config.server || config.ip == bool(target) || (config.ip && self.withdrawing_))
                return NX_QUIC_ERROR;
            std::array<char, 800> path_storage;
            std::string_view path;
            if (target) {
                path = write_udp_path(config.keys, *target, path_storage);
                if (path.empty()) return NX_QUIC_ERROR;
            }
            auto* handle = self.port_.open(self.port_.context, NX_QUIC_HTTP);
            if (!handle) return NX_QUIC_BLOCKED;
            auto* stream = self.create(*handle);
            if (!stream) return NX_QUIC_ERROR;
            id = stream->id;
            if (target) {
                *flow = stream->flow;
                stream->requested_port = target->port;
            } else {
                stream->link = std::make_unique<Link>(config, self.port_, id, stream->flow.generation, config.scope);
            }
            return self.outbound(*stream, target ? path : std::string_view(config.path));
        }

        auto headers(this Connection& self, nx_quic_stream& handle, std::span<nx_h3_field const> fields,
                     std::uint32_t flags) -> int {
            auto server = self.config_.server;
            auto* stream = static_cast<Stream*>(handle.state);
            if (server && !stream) stream = self.create(handle);
            if (!stream) return NX_QUIC_ERROR;
            if (stream->phase != Phase::opening) return self.abort(*stream, 0x10e);
            auto parsed = parse_headers(fields, !server);
            auto invalid = flags & (NX_QUIC_TRAILERS | NX_QUIC_EARLY);
            if (server) {
                if (!parsed || invalid || (flags & NX_QUIC_END)) return self.respond(*stream, false);
                return self.inbound(*stream, *parsed);
            }
            if (parsed && !invalid && !(flags & NX_QUIC_END) && parsed->status >= 100 && parsed->status < 200)
                return NX_QUIC_OK;
            auto result = NX_QUIC_RETRY;
            if (parsed && !invalid) {
                if (parsed->status < 200 || parsed->status >= 300) result = NX_QUIC_DENIED;
                else if (!(flags & NX_QUIC_END)) {
                    stream->phase = Phase::established;
                    stream->reliable = parsed->capsule;
                    if (!stream->link || (stream->link->bind() && stream->link->start())) result = NX_QUIC_OK;
                }
            }
            auto const& port = self.port_;
            if (port.forward->ready(port.context, handle.id, result)) return NX_QUIC_ERROR;
            return result == NX_QUIC_OK ? NX_QUIC_OK : self.abort(*stream);
        }

        auto data(this Connection& self, nx_quic_stream& handle, Bytes bytes, bool fin) -> int {
            auto* stream = static_cast<Stream*>(handle.state);
            if (!stream || stream->phase == Phase::closed) return NX_QUIC_OK;
            if (!stream->rx) return self.abort(*stream);
            if (!bytes.empty()) {
                auto parsed = stream->reader.feed(bytes, bool(stream->link), stream->link ? 65575 : max_udp_payload,
                    [&](Capsule kind, Bytes value) {
                        return !stream->established() || self.packet(*stream, kind, value);
                    });
                if (!parsed) return self.abort(*stream, 0x10e);
            }
            return fin ? self.finish(*stream, true) : NX_QUIC_OK;
        }

        auto datagram(this Connection& self, std::int64_t id, Bytes bytes) -> int {
            auto* stream = self.find(id);
            if (!stream || !stream->established() || !stream->rx) return NX_QUIC_OK;
            auto ok = masque::datagram(bytes, bool(stream->link), stream->link ? 65575 : max_udp_payload,
                [&](Bytes payload) { return self.packet(*stream, Capsule::datagram, payload); });
            return ok ? NX_QUIC_OK : self.abort(*stream, 0x33);
        }

        auto stream_event(this Connection& self, nx_quic_stream& handle, unsigned event) -> int {
            auto* stream = static_cast<Stream*>(handle.state);
            if (!stream) return NX_QUIC_OK;
            switch (event) {
            case NX_QUIC_STREAM_WRITABLE:
                if (stream->link && !stream->link->writable()) return self.abort(*stream);
                break;
            case NX_QUIC_STREAM_RESET: return self.finish(*stream, true);
            case NX_QUIC_STREAM_STOP: return self.finish(*stream, false);
            case NX_QUIC_STREAM_CLOSED: self.retire(*stream); break;
            case NX_QUIC_STREAM_DESTROY: {
                self.retire(*stream);
                auto slot = stream->flow.id;
                handle.state = nullptr;
                self.streams_[slot].reset();
                break;
            }
            }
            return NX_QUIC_OK;
        }

        auto send(this Connection& self, nx_quic_flow flow, Bytes bytes) -> int {
            auto* stream = self.find(flow);
            if (!stream || !stream->established() || stream->link || !stream->tx || bytes.size() > max_udp_payload)
                return NX_QUIC_ERROR;
            return send_packet(self.port_, stream->id, bytes, stream->reliable);
        }
        auto send_ip(this Connection& self, std::int64_t id, std::uint64_t generation, std::uint64_t revision,
                     std::span<nx_ip_packet const> packets) -> int {
            auto* stream = self.find(id);
            if (!stream || !stream->established() || !stream->link || stream->flow.generation != generation) return 0;
            return stream->link->send(revision, packets);
        }
        auto close(this Connection& self, nx_quic_flow flow) -> void {
            if (auto* stream = self.find(flow)) self.abort(*stream);
        }
        auto allow(this Connection& self, nx_quic_flow flow, nx_socket_address const& peer) -> bool {
            auto* stream = self.find(flow);
            if (!stream || stream->phase != Phase::resolving || stream->requested_port != peer.port) return false;
            auto ip = std::span(peer.ip.bytes);
            if (std::ranges::equal(ip, Ip{}) || (peer.ip.family == 6 && mapped(ip)) ||
                (peer.ip.family == 4 && std::ranges::any_of(ip.subspan<4>(), [](auto b) { return b; })))
                return false;
            return std::ranges::any_of(self.config_.allow, [&](auto const& rule) { return rule.matches(peer); });
        }
        auto resolved(this Connection& self, nx_quic_flow flow, int result) -> int {
            auto* stream = self.find(flow);
            return stream && stream->phase == Phase::resolving
                ? self.respond(*stream, result == NX_QUIC_OK) : NX_QUIC_OK;
        }
    };
}
