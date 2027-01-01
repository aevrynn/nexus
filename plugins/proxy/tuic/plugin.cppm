module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_quic_profile.h>
export module plugin.tuic;
import std;
import plugin.tuic.profile;
import plugin.tuic.wire;

namespace tuic_plugin {
    struct Stream {
        std::vector<Byte> prefix;
        std::uint64_t highest{};
        bool complete = false;
    };

    auto take(nx_quic_stream& channel) noexcept -> std::unique_ptr<Stream> {
        return std::unique_ptr<Stream>(static_cast<Stream*>(std::exchange(channel.state, nullptr)));
    }

    // The logical ID space is sparse. Allocate one page per 256 active
    // IDs and retain no peer addresses or packet buffers in empty slots.
    struct Association {
        std::uint64_t generation{};
        bool over_stream[2]{};
    };
    class Associations {
        struct Page {
            std::array<Association, 256> entries;
            std::uint16_t active{};
        };
        std::vector<std::unique_ptr<Page>> pages_;
    public:
        auto find(this Associations& self, std::uint16_t id) noexcept -> Association* {
            auto page = std::size_t{id} / 256;
            if (page >= self.pages_.size() || !self.pages_[page]) return nullptr;
            auto& slot = self.pages_[page]->entries[id % 256];
            return slot.generation ? &slot : nullptr;
        }
        auto open(this Associations& self, std::uint16_t id, std::uint64_t generation) -> Association& {
            auto page = std::size_t{id} / 256;
            if (self.pages_.size() <= page) self.pages_.resize(page + 1);
            if (!self.pages_[page]) self.pages_[page] = std::make_unique<Page>();
            auto& slot = self.pages_[page]->entries[id % 256];
            slot = {.generation = generation};
            ++self.pages_[page]->active;
            return slot;
        }
        auto erase(this Associations& self, std::uint16_t id) noexcept -> void {
            auto& page = self.pages_[id / 256];
            page->entries[id % 256] = {};
            if (!--page->active) page.reset();
        }
    };

    class Connection {
        struct Pending {
            std::int64_t stream;
            std::optional<nx_destination> target;
        };
        Profile const& profile_;
        nx_quic_port_v1 const& port_;
        nx_quic_forward_v1 const& host_;
        void* context_;
        std::uint64_t deadline_{}, charged_{}, next_generation_ = 1;
        std::int64_t control_ = -1;
        std::uint32_t next_id_ = 1;
        std::uint16_t datagram_limit_{}, stream_limit_, packet_ = 1;
        bool handshake_{}, ready_{}, offered_{}, accepted_{}, stopped_{}, ticket_{};
        std::vector<Pending> pending_;
        std::vector<std::vector<Byte>> early_[2];
        Associations flows_;
        Fragments fragments_;

        [[nodiscard]] auto charge(this Connection& self, std::size_t bytes, std::uint64_t now) noexcept -> bool {
            if (!self.profile_.server || self.ready_) return true;
            if (bytes > initial.data - self.charged_ || now >= self.deadline_) return false;
            self.charged_ += bytes;
            return true;
        }

        auto issue_ticket(this Connection& self) -> void {
            if (!self.profile_.server || !self.profile_.early || !self.handshake_ || !self.ready_ ||
                std::exchange(self.ticket_, true)) return;
            (void)self.host_.ticket(self.context_, 86400, 2);
        }

        [[nodiscard]] auto exporter(this Connection& self, User const& user, Byte* result) -> bool {
            return !self.port_.export32(self.context_, view(user.uuid), view(user.password), result);
        }

        [[nodiscard]] auto authenticate(this Connection& self) -> int {
            auto const& user = self.profile_.users.front();
            std::array<Byte, auth_size> message{version, static_cast<Byte>(Command::authenticate)};
            std::ranges::copy(user.uuid, message.begin() + 2);
            if (!self.exporter(user, message.data() + 18)) return NX_QUIC_ERROR;
            auto* channel = self.port_.open(self.context_, NX_QUIC_UNIDIRECTIONAL | NX_QUIC_CONTROL);
            std::size_t written{};
            auto sent = channel && self.port_.write(self.context_, channel->id, view(message), NX_QUIC_END,
                                                    &written) == NX_QUIC_OK && written == auth_size;
            self.profile_.keys.host->crypto->cleanse(message.data(), message.size());
            if (!sent) return NX_QUIC_ERROR;
            self.control_ = channel->id;
            self.ready_ = true;
            return self.host_.publish(self.context_, 0, 0, 0);
        }

        [[nodiscard]] auto authorize(this Connection& self, Bytes wire, std::uint64_t now) -> int {
            if (self.ready_ || !self.profile_.server) return NX_QUIC_OK;
            auto* user = self.profile_.find(wire.subspan(2, 16));
            std::array<Byte, 32> expected;
            if (!user || !self.exporter(*user, expected.data())) return NX_QUIC_ERROR;
            auto valid = self.profile_.keys.equal(expected.data(), wire.data() + 18, expected.size());
            self.profile_.keys.host->crypto->cleanse(expected.data(), expected.size());
            if (!valid || self.host_.admit(self.context_, user->name.data(), user->name.size()) ||
                self.host_.expand(self.context_, &increase) || self.host_.publish(self.context_, 0, 0, 0))
                return NX_QUIC_ERROR;
            self.ready_ = true;
            self.deadline_ = 0;
            self.issue_ticket();
            for (auto const& request : std::exchange(self.pending_, {})) {
                if (!request.target || self.host_.route_tcp(self.context_, request.stream, {&*request.target}))
                    (void)self.port_.reset(self.context_, request.stream, 0);
            }
            for (unsigned i = 0; i < 2; ++i) {
                for (auto const& packet : std::exchange(self.early_[i], {}))
                    if (self.receive(packet, i, now)) return NX_QUIC_ERROR;
            }
            return NX_QUIC_OK;
        }

        auto forget(this Connection& self, std::uint16_t id, bool remote) -> void {
            auto* slot = self.flows_.find(id);
            if (!slot) return;
            auto generation = slot->generation;
            self.flows_.erase(id);
            self.fragments_.expire(0, id);
            if (remote) self.host_.close_udp(self.context_, {id, generation});
        }

        [[nodiscard]] auto receive(this Connection& self, Bytes wire, bool stream, std::uint64_t now) -> int {
            if (wire.size() < 2 || wire[0] != version) return NX_QUIC_ERROR;
            auto command = static_cast<Command>(wire[1]);
            if (command == Command::heartbeat && !stream) return wire.size() == 2 ? NX_QUIC_OK : NX_QUIC_ERROR;
            if (command == Command::authenticate && stream && wire.size() == auth_size) return self.authorize(wire, now);
            if (command == Command::dissociate && stream && wire.size() == 4 && self.ready_) {
                self.forget(get(wire.data() + 2), true);
                return NX_QUIC_OK;
            }
            if (command != Command::packet) return NX_QUIC_ERROR;
            if (!self.ready_) {
                if (!self.profile_.server) return stream ? NX_QUIC_ERROR : NX_QUIC_OK;
                auto& queue = self.early_[stream];
                if (wire.size() <= 1500 && queue.size() < (stream ? 4u : 8u))
                    queue.emplace_back(wire.begin(), wire.end());
                return NX_QUIC_OK;
            }
            if (!self.profile_.udp) return NX_QUIC_OK;
            auto packet = decode_packet(wire);
            if (!packet) return NX_QUIC_ERROR;
            auto id = packet->association;
            auto* slot = self.flows_.find(id);
            if (!slot && !self.profile_.server) return NX_QUIC_OK;
            // DATAGRAM and pre-authentication replay already carry a clock.
            // A live stream needs one only for fragment retention or expiry.
            if (stream && !now && (packet->count != 1 || self.fragments_.expiry()))
                now = self.host_.now_ns(self.context_);
            self.fragments_.feed(*packet, now, [&](nx_destination const& peer, Bytes bytes) {
                if (peer.family == 255) return true;
                if (!slot) {
                    if (!self.next_generation_) return true;
                    auto generation = self.next_generation_++;
                    if (self.host_.route_udp(self.context_, {id, generation}, {}, 0)) return true;
                    slot = &self.flows_.open(id, generation);
                }
                auto accepted = self.host_.deliver(self.context_, {id, slot->generation}, {&peer}, view(bytes));
                if (!accepted) slot->over_stream[peer.family == 6] = stream;
                return accepted != NX_QUIC_BLOCKED;
            });
            return NX_QUIC_OK;
        }

        [[nodiscard]] auto command(this Connection& self, Stream& stream, Bytes data, bool fin, std::uint64_t now) -> int {
            if (stream.complete) return data.empty() ? NX_QUIC_OK : NX_QUIC_ERROR;
            auto& prefix = stream.prefix;
            if (data.size() > 10 + 259 + 65535 - prefix.size()) return NX_QUIC_ERROR;
            auto direct = prefix.empty();
            if (!direct) prefix.insert(prefix.end(), data.begin(), data.end());
            auto wire = direct ? data : Bytes(prefix);
            bool more = wire.size() < 2;
            if (!more) {
                if (wire[0] != version) return NX_QUIC_ERROR;
                switch (static_cast<Command>(wire[1])) {
                case Command::authenticate: more = wire.size() < auth_size; break;
                case Command::dissociate: more = wire.size() < 4; break;
                case Command::packet: more = !fin; break;
                default: return NX_QUIC_ERROR;
                }
            }
            if (more) {
                if (fin) return NX_QUIC_ERROR;
                if (direct) prefix.assign(data.begin(), data.end());
                return NX_QUIC_OK;
            }
            stream.complete = true;
            auto result = self.receive(wire, true, now);
            std::vector<Byte>{}.swap(prefix);
            return result;
        }

    public:
        Connection(Profile const& profile, nx_quic_port_v1 const& port, std::uint64_t now)
            : profile_(profile), port_(port), host_(*port.forward), context_(port.context),
              stream_limit_(profile.server ? 8192 : 1200) {
            if (profile.server) deadline_ = now + std::max(profile.handshake_ms, 5000u) * 1'000'000ULL;
            else host_.reserve(context_, auth_size, 64);
        }

        [[nodiscard]] auto signal(this Connection& self, unsigned event, std::uint64_t now, std::uint64_t value) -> int {
            if (event == NX_QUIC_STOPPING) { self.stopped_ = true; return NX_QUIC_OK; }
            if (self.deadline_ && now >= self.deadline_) return NX_QUIC_ERROR;
            if (event == NX_QUIC_TIMEOUT) { self.fragments_.expire(now); return NX_QUIC_OK; }
            if (event == NX_QUIC_EARLY_ACCEPT) { self.accepted_ = true; return NX_QUIC_OK; }
            if (event == NX_QUIC_EARLY_REJECT) { self.offered_ = false; return NX_QUIC_OK; }
            self.datagram_limit_ = value <= 16 ? 0 : std::min<std::uint64_t>(1136, value - 16);
            if (event == NX_QUIC_EARLY_OFFER) {
                if (self.profile_.server || !self.profile_.early) return NX_QUIC_ERROR;
                self.offered_ = true;
                return self.host_.publish(self.context_, NX_QUIC_ALLOW_EARLY, 0, 0);
            }
            if (event != NX_QUIC_HANDSHAKE_DONE || std::exchange(self.handshake_, true)) return NX_QUIC_ERROR;
            if (!self.profile_.server) return self.authenticate();
            if (!self.ready_) self.deadline_ = now + 5'000'000'000;
            self.issue_ticket();
            return NX_QUIC_OK;
        }

        [[nodiscard]] auto expiry(this Connection const& self) noexcept -> std::uint64_t {
            return self.deadline_ ? self.deadline_ : self.fragments_.expiry();
        }

        [[nodiscard]] auto datagram(this Connection& self, Bytes wire, std::uint64_t now) -> int {
            if ((!self.handshake_ && !self.accepted_) || !self.charge(wire.size(), now)) return NX_QUIC_ERROR;
            return self.receive(wire, false, now);
        }

        [[nodiscard]] auto data(this Connection& self, nx_quic_stream& channel, std::uint64_t offset,
                                Bytes bytes, unsigned flags, std::size_t& credit) -> int {
            if (!self.handshake_ && !(self.accepted_ && (flags & NX_QUIC_EARLY))) return NX_QUIC_ERROR;
            auto now = self.deadline_ ? self.host_.now_ns(self.context_) : 0;
            if (!self.charge(bytes.size(), now)) return NX_QUIC_ERROR;
            auto* stream = static_cast<Stream*>(channel.state);
            if (stream && stream->highest != offset) return NX_QUIC_ERROR;
            auto ensure = [&]() -> Stream& {
                if (!stream) channel.state = stream = new Stream;
                stream->highest = offset + bytes.size();
                return *stream;
            };
            credit = bytes.size();
            if (flags & NX_QUIC_UNIDIRECTIONAL) {
                // A complete command can borrow the incoming packet directly.
                if (!stream && (flags & NX_QUIC_END)) return self.receive(bytes, true, now);
                return self.command(ensure(), bytes, flags & NX_QUIC_END, now);
            }
            if (!self.profile_.server) return NX_QUIC_ERROR;
            if (stream && stream->complete) {
                stream->highest += bytes.size();
                credit = 0;
                return NX_QUIC_OK;
            }
            auto previous = stream ? stream->prefix.size() : 0;
            if (previous) {
                auto portion = bytes.first(std::min(bytes.size(), max_connect - previous));
                stream->prefix.insert(stream->prefix.end(), portion.begin(), portion.end());
            }
            auto wire = previous ? Bytes(stream->prefix) : bytes;
            if ((!wire.empty() && wire[0] != version) ||
                (wire.size() > 1 && wire[1] != static_cast<Byte>(Command::connect))) return NX_QUIC_ERROR;
            auto target = read_target(wire.subspan(std::min<std::size_t>(wire.size(), 2)), NX_TCP);
            if (!target) {
                if ((flags & NX_QUIC_END) || target.error() == DecodeError::malformed) return NX_QUIC_ERROR;
                if (!previous) ensure().prefix.assign(wire.begin(), wire.end());
                else stream->highest += bytes.size();
                return NX_QUIC_OK;
            }
            credit = target->size + 2 - previous;
            if (self.ready_) {
                auto cleanup = take(channel);
                return self.host_.route_tcp(self.context_, channel.id, {&target->destination});
            }
            ensure().complete = true;
            std::vector<Byte>{}.swap(stream->prefix);
            self.pending_.push_back({channel.id, target->destination});
            return self.host_.hold(self.context_, channel.id);
        }

        [[nodiscard]] auto event(this Connection& self, nx_quic_stream& channel, unsigned event,
                                 std::uint64_t offset, std::uint64_t size) -> int {
            auto* stream = static_cast<Stream*>(channel.state);
            if (event == NX_QUIC_STREAM_DESTROY) {
                auto cleanup = take(channel);
                if (!self.ready_) std::erase_if(self.pending_, [&](auto& p) { return p.stream == channel.id; });
            } else if (channel.id == self.control_) {
                if (event == NX_QUIC_STREAM_STOP || event == NX_QUIC_STREAM_RESET) return NX_QUIC_ERROR;
                if (event == NX_QUIC_STREAM_SENT) self.host_.reserve(self.context_, 0, 0);
                if (event == NX_QUIC_STREAM_ACK && offset + size >= auth_size) self.stream_limit_ = 8192;
            } else if (self.profile_.server && !self.ready_ &&
                       (event == NX_QUIC_STREAM_RESET || event == NX_QUIC_STREAM_STOP)) {
                if (!self.charge(0, self.host_.now_ns(self.context_)) ||
                    (event == NX_QUIC_STREAM_RESET && offset > (stream ? stream->highest : 0))) return NX_QUIC_ERROR;
                if (!(channel.id & 2)) {
                    auto pos = std::ranges::find(self.pending_, channel.id, &Pending::stream);
                    if (pos != self.pending_.end()) pos->target.reset();
                    else self.pending_.push_back({channel.id, {}});
                }
            }
            return NX_QUIC_OK;
        }

        [[nodiscard]] auto open(this Connection& self, nx_destination const& dst, std::int64_t& id,
                                nx_quic_flow& flow, unsigned& flags) -> int {
            if (self.stopped_ || (!self.ready_ && !self.offered_)) return NX_QUIC_ERROR;
            if (dst.network == NX_UDP) {
                if (self.next_id_ > 65535) return NX_QUIC_RETRY;
                auto next = static_cast<std::uint16_t>(self.next_id_++);
                self.flows_.open(next, next);
                flow = {next, next};
                if (self.next_id_ > 65535) flags |= NX_QUIC_RETIRE;
                return NX_QUIC_OK;
            }
            std::array<Byte, max_connect> request{version, static_cast<Byte>(Command::connect)};
            auto size = write_target(request.data() + 2, dst);
            if (!size) return NX_QUIC_ERROR;
            auto* stream = self.port_.open(self.context_, 0);
            if (!stream) return NX_QUIC_BLOCKED;
            id = stream->id;
            std::size_t accepted{};
            if (self.port_.write(self.context_, id, {request.data(), size + 2}, 0, &accepted)) return NX_QUIC_ERROR;
            return self.host_.ready(self.context_, id, NX_QUIC_OK);
        }

        [[nodiscard]] auto send(this Connection& self, nx_quic_flow flow, nx_destination const& target, Bytes payload) -> int {
            auto id = static_cast<std::uint16_t>(flow.id);
            auto* slot = self.flows_.find(id);
            if (!slot || slot->generation != flow.generation || self.stopped_) return NX_QUIC_ERROR;
            auto stream = self.profile_.server ? slot->over_stream[target.family == 6] : self.profile_.over_stream;
            auto mtu = stream ? self.stream_limit_ : std::min<std::size_t>(self.datagram_limit_, self.port_.datagram_limit(self.context_, -1));
            return transmit(self.port_, target, id, self.packet_++, payload, stream, mtu, !self.ready_);
        }

        auto close(this Connection& self, nx_quic_flow flow) -> void {
            auto id = static_cast<std::uint16_t>(flow.id);
            auto* slot = self.flows_.find(id);
            if (!slot || slot->generation != flow.generation) return;
            self.forget(id, false);
            if (self.profile_.server || self.stopped_ || !self.ready_) return;
            auto* channel = self.port_.open(self.context_, NX_QUIC_UNIDIRECTIONAL);
            if (!channel) return;
            std::array<Byte, 4> request{version, static_cast<Byte>(Command::dissociate)};
            put(request.data() + 2, id);
            std::size_t ignored{};
            (void)self.port_.write(self.context_, channel->id, view(request), NX_QUIC_END, &ignored);
        }
    };
}

namespace tuic_plugin {
    auto owner(void* connection) noexcept -> Connection& { return *static_cast<Connection*>(connection); }

    auto create(void const* config, std::uint32_t role, nx_quic_port_v1 const* port, std::uint64_t now) noexcept -> void* {
        if (!config || !port || port->version != NX_QUIC_PORT_ABI || port->size < sizeof(*port) ||
            !port->open || !port->write || !port->write_record || !port->reset || !port->datagram_limit ||
            !port->datagram || !port->export32 || !port->forward) return nullptr;
        auto& host = *port->forward;
        if (host.version != NX_QUIC_FORWARD_ABI || host.size < sizeof(host) || !host.publish || !host.available ||
            !host.admit || !host.route_udp || !host.route_tcp || !host.ready || !host.deliver || !host.hold ||
            !host.close_udp || !host.reserve || !host.expand || !host.ticket || !host.now_ns) return nullptr;
        auto& profile = *static_cast<Profile const*>(config);
        if (role != (profile.server ? NX_INBOUND : NX_OUTBOUND)) return nullptr;
        return new Connection(profile, *port, now);
    }

    constexpr nx_quic_application_v1 application{
        .version = NX_QUIC_APPLICATION_ABI, .size = sizeof(nx_quic_application_v1),
        .create = create,
        .destroy = [](void* p) noexcept { delete static_cast<Connection*>(p); },
        .signal = [](void* p, std::uint32_t event, std::uint64_t now, std::uint64_t value) noexcept -> int {
            return owner(p).signal(event, now, value);
        },
        .data = [](void* p, nx_quic_stream* s, std::uint64_t off, nx_quic_bytes data,
                   std::uint32_t flags, std::size_t* credit) noexcept -> int {
            return owner(p).data(*s, off, {data.data, data.size}, flags, *credit);
        },
        .stream_event = [](void* p, nx_quic_stream* s, std::uint32_t event,
                           std::uint64_t offset, std::uint64_t code) noexcept -> int {
            return owner(p).event(*s, event, offset, code);
        },
        .datagram = [](void* p, std::int64_t, nx_quic_bytes data, std::uint64_t now) noexcept -> int {
            return owner(p).datagram({data.data, data.size}, now);
        },
        .expiry = [](void const* p) noexcept -> std::uint64_t { return static_cast<Connection const*>(p)->expiry(); }
    };
    constexpr nx_quic_tunnel_v1 tunnel{
        .version = NX_QUIC_TUNNEL_ABI, .size = sizeof(nx_quic_tunnel_v1),
        .open_outbound = [](void* p, nx_destination const* dst, std::int64_t* id, nx_quic_flow* flow,
                            std::uint32_t* flags, std::uint64_t) noexcept -> int {
            return owner(p).open(*dst, *id, *flow, *flags);
        },
        .route_result = [](void*, nx_quic_stream* channel, int rc) noexcept -> int {
            auto cleanup = take(*channel);
            return rc;
        },
        .send = [](void* p, nx_quic_flow flow, nx_destination const* dst, nx_quic_bytes payload, std::uint64_t) noexcept -> int {
            return owner(p).send(flow, *dst, {payload.data, payload.size});
        },
        .close_udp = [](void* p, nx_quic_flow flow) noexcept { owner(p).close(flow); }
    };
    constexpr nx_quic_profile_v1 factory{
        .version = NX_QUIC_PROFILE_ABI, .size = sizeof(nx_quic_profile_v1), .prepare = prepare
    };
    constexpr nx_extension extensions[]{
        {NX_QUIC_APPLICATION_EXTENSION, &application},
        {NX_QUIC_TUNNEL_EXTENSION, &tunnel},
        {NX_QUIC_PROFILE_EXTENSION, &factory}
    };
}

NX_PLUGIN_ENTRY(tuic) {
    static constexpr nx_protocol_v4 api{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_KDL_OPTIONS,
        .release = [](void* p) noexcept { delete static_cast<tuic_plugin::Profile*>(p); },
        .extensions = tuic_plugin::extensions, .extension_count = std::size(tuic_plugin::extensions),
        .name = "tuic"
    };
    return &api;
}
