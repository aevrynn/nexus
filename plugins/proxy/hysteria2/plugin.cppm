module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_quic_profile.h>
export module plugin.hysteria2;
import std;
import plugin.hysteria2.wire;
import plugin.hysteria2.profile;
import plugin.hysteria2.options;
import plugin.hysteria2.sessions;
import plugin.hysteria2.cover;
import plugin.hysteria2.auth;

namespace hy2_plugin {
    using Stream = std::variant<Header, Response>;

    auto take(nx_quic_stream& channel) noexcept -> std::unique_ptr<Stream> {
        return std::unique_ptr<Stream>(static_cast<Stream*>(std::exchange(channel.state, nullptr)));
    }

    class Connection {
        Profile const& profile_;
        nx_quic_port_v1 const& port_;
        Auth auth_;
        std::uint16_t limit_{};
        Sessions sessions_;
        Fragments fragments_;
        std::unique_ptr<DestinationWriter> transmitter_;
        // A client keeps its published handle through idle expiry while
        // the wire-side generation advances to isolate late fragments.
        nx_quic_flow client_{}, current_{};
        bool stopped_{};

        [[nodiscard]] auto budget(this Connection const& self) noexcept -> std::size_t {
            if (self.stopped_ || !self.auth_.datagrams()) return 0;
            return std::min<std::size_t>(self.limit_, self.port_.datagram_limit(self.port_.context, -1));
        }

        auto expire(this Connection& self, std::uint64_t now) -> void {
            self.sessions_.expire(now, [&](nx_quic_flow f) {
                self.fragments_.expire(now, f);
                if (self.profile_.server) self.port_.forward->close_udp(self.port_.context, f);
            });
            self.fragments_.expire(now);
        }

    public:
        Connection(Profile const& profile, nx_quic_port_v1 const& port)
            : profile_(profile), port_(port), auth_(profile, port) {}

        [[nodiscard]] auto signal(this Connection& self, unsigned event, std::uint64_t now,
                                  std::uint64_t value) -> int {
            if (event == NX_QUIC_STOPPING) { self.stopped_ = true; return NX_QUIC_OK; }
            if (event == NX_QUIC_TIMEOUT) { self.expire(now); return NX_QUIC_OK; }
            if (event != NX_QUIC_HANDSHAKE_DONE) return NX_QUIC_ERROR;
            self.limit_ = value <= 3 ? 0 : std::min<std::uint64_t>(1150, value - 3);
            return self.auth_.start();
        }

        [[nodiscard]] auto expiry(this Connection const& self) noexcept -> std::uint64_t {
            auto a = self.sessions_.expiry(), b = self.fragments_.expiry();
            return a && b ? std::min(a, b) : a ? a : b;
        }

        [[nodiscard]] auto headers(this Connection& self, nx_quic_stream& channel,
                                   std::span<nx_h3_field const> fields, unsigned flags) -> int {
            if (self.stopped_ || (flags & NX_QUIC_TRAILERS)) return NX_QUIC_ERROR;
            auto rc = self.auth_.finish(channel.id, fields);
            if (rc != NX_QUIC_DENIED) return rc;
            auto const& cover = self.profile_.cover;
            Response fallback;
            auto result = fallback.start(cover, self.port_, channel.id, fields);
            if (!result && (cover.kind == Cover::Kind::file || cover.kind == Cover::Kind::proxy))
                channel.state = new Stream(fallback);
            return result;
        }

        [[nodiscard]] auto document(this Connection& self, nx_quic_stream& channel, std::uint16_t status,
                                    nx_quic_bytes metadata, nx_quic_bytes body) -> int {
            auto state = take(channel);
            auto* response = std::get_if<Response>(state.get());
            if (!response || self.stopped_) return NX_QUIC_ERROR;
            return response->finish(self.profile_.cover, self.port_, channel.id, status, text(metadata), body);
        }

        [[nodiscard]] auto data(this Connection& self, nx_quic_stream& channel, Bytes bytes,
                                unsigned flags, std::size_t& credit) -> int {
            auto& port = self.port_;
            credit = bytes.size();
            if (flags & NX_QUIC_HTTP) return NX_QUIC_OK;
            // Normal one-packet prefixes require no persistent stream state.
            auto state = take(channel);
            Header local;
            auto& header = state ? std::get<Header>(*state) : local;
            Text address;
            auto result = header.feed(bytes, self.profile_.server, self.auth_.ready(), flags & NX_QUIC_END, &address);
            credit -= bytes.size();
            switch (result) {
            case Parse::more:
                channel.state = state ? state.release() : new Stream(std::move(local));
                return NX_QUIC_OK;
            case Parse::malformed: return port.reset(port.context, channel.id, 0x100);
            case Parse::http:
                return port.forward->http(port.context, channel.id, header.prefix());
            case Parse::request:
                return port.forward->route_tcp(port.context, channel.id, {nullptr, address.data(), address.size()});
            case Parse::rejected:
                return port.forward->ready(port.context, channel.id, NX_QUIC_DENIED);
            case Parse::accepted:
                return port.forward->ready(port.context, channel.id, NX_QUIC_OK);
            }
            return NX_QUIC_ERROR;
        }

        [[nodiscard]] auto result(this Connection& self, nx_quic_stream& channel, int result) -> int {
            if (self.stopped_ || !self.profile_.server || !self.auth_.ready()) return NX_QUIC_ERROR;
            auto message = result == NX_QUIC_DENIED ? "capacity" : result ? "dial" : "";
            return write_header(self.port_, channel.id, true, message, result != NX_QUIC_OK);
        }

        [[nodiscard]] auto open(this Connection& self, nx_destination const& dst, std::int64_t& id,
                                nx_quic_flow& flow, unsigned& flags, std::uint64_t now) -> int {
            if (self.stopped_ || !self.auth_.ready()) return NX_QUIC_ERROR;
            auto& port = self.port_;
            if (dst.network == NX_UDP) {
                if (!self.budget() || self.client_.generation) return NX_QUIC_ERROR;
                auto opened = self.sessions_.acquire(1, now, true, [](auto) { return true; });
                if (!opened) return NX_QUIC_ERROR;
                flow = self.client_ = self.current_ = *opened;
                return NX_QUIC_OK;
            }
            std::array<char, authority_capacity> target;
            auto n = port.forward->authority(&dst, target.data(), target.size());
            if (!n) return NX_QUIC_ERROR;
            auto* channel = port.open(port.context, 0);
            if (!channel) return NX_QUIC_BLOCKED;
            id = channel->id;
            if (self.profile_.lazy) flags |= NX_QUIC_ALLOW_WRITE;
            return write_header(port, id, false, {target.data(), n});
        }

        [[nodiscard]] auto receive(this Connection& self, Bytes bytes, std::uint64_t now) -> int {
            if (!self.auth_.datagrams() || self.stopped_) return NX_QUIC_ERROR;
            auto packet = parse(bytes);
            if (!packet) return NX_QUIC_OK;
            self.expire(now);
            auto const& port = self.port_;
            auto flow = self.sessions_.acquire(packet->session, now, self.profile_.server, [&](auto owner) {
                return !port.forward->route_udp(port.context, owner, {}, 0);
            });
            if (!flow) return NX_QUIC_OK;
            self.fragments_.feed(*flow, *packet, now, self.profile_.server, [&](Bytes data) {
                auto peer = packet->address;
                auto owner = self.profile_.server ? *flow : self.client_;
                (void)port.forward->deliver(port.context, owner, {nullptr, peer.data(), peer.size()}, view(data));
            });
            return NX_QUIC_OK;
        }

        [[nodiscard]] auto send(this Connection& self, nx_quic_flow flow, nx_destination const& dst,
                                Bytes bytes, std::uint64_t now) -> int {
            self.expire(now);
            auto limit = self.budget();
            if (!limit) return NX_QUIC_ERROR;
            auto server = self.profile_.server;
            if (!std::in_range<std::uint32_t>(flow.id) || !flow.generation ||
                (!server && !same(self.client_, flow))) return NX_QUIC_ERROR;
            auto current = self.sessions_.acquire(flow.id, now, !server, [](auto) { return true; },
                                                   server ? flow.generation : 0);
            if (!current) return NX_QUIC_ERROR;
            if (!server) self.current_ = *current;
            if (!self.transmitter_) self.transmitter_ = std::make_unique_for_overwrite<DestinationWriter>();
            return self.transmitter_->submit(flow.id, dst, self.port_.forward->authority, bytes, limit);
        }

        auto close(this Connection& self, nx_quic_flow flow) -> void {
            if (!self.profile_.server) {
                if (!same(flow, self.client_)) return;
                flow = std::exchange(self.current_, {});
                self.client_ = {};
            }
            self.sessions_.release(flow);
            self.fragments_.expire(0, flow);
        }
        auto tx(this Connection& self) noexcept -> DestinationWriter& { return *self.transmitter_; }
    };

    auto owner(void* connection) noexcept -> Connection& { return *static_cast<Connection*>(connection); }

    auto create(void const* config, std::uint32_t role, nx_quic_port_v1 const* port, std::uint64_t) noexcept -> void* {
        if (!config || !port || port->version != NX_QUIC_PORT_ABI || port->size < sizeof(*port) ||
            !port->open || !port->write || !port->reset || !port->headers || !port->datagram_limit ||
            !port->forward) return nullptr;
        auto& host = *port->forward;
        if (host.version != NX_QUIC_FORWARD_ABI || host.size < sizeof(host) || !host.publish || !host.admit ||
            !host.route_udp || !host.route_tcp || !host.ready || !host.deliver || !host.http || !host.authority ||
            !host.close_udp || !host.fetch) return nullptr;
        auto& profile = *static_cast<Profile const*>(config);
        if (role != (profile.server ? NX_INBOUND : NX_OUTBOUND)) return nullptr;
        return new Connection(profile, *port);
    }

    constexpr nx_quic_application_v1 application{
        .version = NX_QUIC_APPLICATION_ABI, .size = sizeof(nx_quic_application_v1),
        .create = create,
        .destroy = [](void* p) noexcept { delete static_cast<Connection*>(p); },
        .signal = [](void* p, std::uint32_t event, std::uint64_t now, std::uint64_t value) noexcept -> int {
            return owner(p).signal(event, now, value);
        },
        .headers = [](void* p, nx_quic_stream* s, nx_h3_field const* fields,
                      std::size_t count, std::uint32_t flags) noexcept -> int {
            return owner(p).headers(*s, {fields, count}, flags);
        },
        .data = [](void* p, nx_quic_stream* s, std::uint64_t, nx_quic_bytes data,
                   std::uint32_t flags, std::size_t* credit) noexcept -> int {
            return owner(p).data(*s, {data.data, data.size}, flags, *credit);
        },
        .stream_event = [](void*, nx_quic_stream* s, std::uint32_t event, std::uint64_t, std::uint64_t) noexcept -> int {
            if (event == NX_QUIC_STREAM_DESTROY) (void)take(*s);
            return NX_QUIC_OK;
        },
        .datagram = [](void* p, std::int64_t, nx_quic_bytes data, std::uint64_t now) noexcept -> int {
            return owner(p).receive({data.data, data.size}, now);
        },
        .expiry = [](void const* p) noexcept -> std::uint64_t { return static_cast<Connection const*>(p)->expiry(); }
    };
    constexpr nx_quic_tunnel_v1 tunnel{
        .version = NX_QUIC_TUNNEL_ABI, .size = sizeof(nx_quic_tunnel_v1),
        .open_outbound = [](void* p, nx_destination const* dst, std::int64_t* id, nx_quic_flow* flow,
                            std::uint32_t* flags, std::uint64_t now) noexcept -> int {
            return owner(p).open(*dst, *id, *flow, *flags, now);
        },
        .route_result = [](void* p, nx_quic_stream* channel, int rc) noexcept -> int {
            return owner(p).result(*channel, rc);
        },
        .send = [](void* p, nx_quic_flow flow, nx_destination const* dst, nx_quic_bytes payload, std::uint64_t now) noexcept -> int {
            return owner(p).send(flow, *dst, {payload.data, payload.size}, now);
        },
        .close_udp = [](void* p, nx_quic_flow flow) noexcept { owner(p).close(flow); },
        .document = [](void* p, nx_quic_stream* channel, std::uint16_t status,
                       nx_quic_bytes metadata, nx_quic_bytes body) noexcept -> int {
            return owner(p).document(*channel, status, metadata, body);
        },
        .pending = [](void* p, nx_quic_bytes* header, nx_quic_bytes* payload) noexcept -> int {
            return owner(p).tx().pending(*header, *payload);
        },
        .accepted = [](void* p) noexcept -> int { return owner(p).tx().accepted(); },
        .cancel_send = [](void* p) noexcept { owner(p).tx().cancel(); }
    };
    constexpr nx_quic_profile_v1 factory{
        .version = NX_QUIC_PROFILE_ABI, .size = sizeof(nx_quic_profile_v1),
        .prepare = prepare, .transform = transform,
        .next_port = [](void const* p, std::uint16_t current, std::uint32_t* delay) noexcept -> std::uint16_t {
            auto& config = *static_cast<Profile const*>(p);
            return config.hop.next(*config.keys.host, current, *delay);
        },
        .contains_port = [](void const* p, std::uint16_t port) noexcept -> int {
            return static_cast<Profile const*>(p)->hop.index(port).has_value();
        },
        .reserve_payload = [](void const*, std::size_t bytes) noexcept -> int {
            return Fragments::reserve(bytes) ? NX_QUIC_OK : NX_QUIC_BLOCKED;
        },
        .release_payload = [](void const*, std::size_t bytes) noexcept { Fragments::release(bytes); }
    };
    constexpr nx_extension extensions[]{
        {NX_QUIC_APPLICATION_EXTENSION, &application},
        {NX_QUIC_TUNNEL_EXTENSION, &tunnel},
        {NX_QUIC_PROFILE_EXTENSION, &factory}
    };
}

NX_PLUGIN_ENTRY(hysteria2) {
    static constexpr nx_protocol_v4 api{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_DATAGRAMS | NX_KDL_OPTIONS,
        .release = [](void* p) noexcept { delete static_cast<hy2_plugin::Profile*>(p); },
        .extensions = hy2_plugin::extensions, .extension_count = std::size(hy2_plugin::extensions),
        .name = "hysteria2"
    };
    return &api;
}
