module;
#include <nexus/protocol_keyed.h>
module plugin.reversetunnel.state;
import std;
import plugin.reversetunnel.io;
import plugin.reversetunnel.wire;

namespace reverse_tunnel {
    namespace {
        constexpr std::size_t chunk = 16384, control_queue = 512, stream_queue = 256, unregistered_limit = 64;
        constexpr std::uint32_t stream_timeout = 24 * 60 * 60 * 1000;

        auto bytes(std::string const& text) noexcept -> std::span<std::uint8_t const> {
            return {reinterpret_cast<std::uint8_t const*>(text.data()), text.size()};
        }

        auto frame(Io& io, Kind kind, std::uint32_t stream, std::span<std::uint8_t const> data) noexcept -> Lease {
            Lease out(io, header_size + data.size());
            if (!out) return {};
            out.block.buffer.length = header_size + data.size();
            auto* start = out.block.buffer.base;
            encode(start, kind, stream, static_cast<std::uint32_t>(data.size()));
            if (!data.empty()) std::memcpy(start + header_size, data.data(), data.size());
            return out;
        }
    }

    auto Stream::close(Io& io) noexcept -> void {
        closed = true;
        io.cancel(connecting);
        io.close(socket);
        input.clear();
    }

    auto Stream::read(std::shared_ptr<Channel> peer, std::shared_ptr<Stream> self) -> Running try {
        auto& io = peer->owner.io;
        while (!self->closed) {
            Lease packet(io, chunk);
            if (!packet) break;
            auto& view = packet.block.buffer;
            view.offset = header_size;
            auto result = co_await io.read(self->socket, packet.block, stream_timeout);
            if (self->closed) co_return;
            if (result.status == NX_TASK_EOF) {
                self->local_fin = true;
                if (peer->send(Kind::fin, self->id)) peer->finish(*self);
                else peer->retire(*self, false);
                co_return;
            }
            if (result.status != NX_TASK_OK || !result.bytes) break;
            view.offset = 0;
            view.length = header_size + result.bytes;
            encode(view.base, Kind::data, self->id, static_cast<std::uint32_t>(result.bytes));
            if (!peer->add(std::move(packet))) break;
        }
        peer->retire(*self, true);
    } catch (...) { peer->retire(*self, true); }

    auto Stream::write(std::shared_ptr<Channel> peer, std::shared_ptr<Stream> self) -> Running try {
        self->writing = true;
        auto& io = peer->owner.io;
        while (!self->closed && !self->input.empty()) {
            auto packet = std::move(self->input.front());
            self->input.pop_front();
            auto result = co_await io.write(self->socket, packet.block);
            if (self->closed) co_return;
            if (result.status != NX_TASK_OK) { peer->retire(*self, true); co_return; }
        }
        self->writing = false;
        if (!self->closed && self->remote_fin) {
            if (!io.runtime.tcp->shutdown_write(io.scope, self->socket)) { peer->retire(*self, true); co_return; }
            self->send_closed = true;
            peer->finish(*self);
        }
    } catch (...) { peer->retire(*self, true); }

    auto Stream::dial(std::shared_ptr<Channel> peer, std::shared_ptr<Stream> self) -> Running try {
        auto& state = peer->owner;
        auto result = co_await state.io.dial(state.settings.target, &self->connecting);
        if (result.status != NX_TASK_OK) { peer->retire(*self, true); co_return; }
        if (self->closed) { state.io.close(result.handle); co_return; }
        self->socket = result.handle;
        read(peer, self);
        if (!self->closed && (self->remote_fin || !self->input.empty())) write(peer, self);
    } catch (...) { peer->retire(*self, true); }

    Channel::~Channel() { close(); }

    auto Channel::close() noexcept -> void {
        if (std::exchange(closed, true)) return;
        auto handle = socket;
        owner.io.close(socket);
        owner.io.cancel(pulse);
        for (auto const& [id, stream] : streams) stream->close(owner.io);
        streams.clear();
        output.clear();
        owner.channel_closed(*this, handle);
    }

    auto Channel::retire(Stream& stream, bool reset) noexcept -> void {
        if (stream.closed) return;
        stream.close(owner.io);
        auto id = stream.id;
        streams.erase(id);
        if (reset) {
            try { if (!send(Kind::reset, id)) close(); }
            catch (...) { close(); }
        }
    }

    auto Channel::finish(Stream& stream) noexcept -> void {
        if (stream.local_fin && stream.send_closed) retire(stream, false);
    }

    auto Channel::add(Lease packet) -> bool {
        if (closed || !packet || output.size() >= control_queue) return false;
        output.push_back(std::move(packet));
        if (!writing) {
            auto it = owner.channels.find(socket);
            if (it == owner.channels.end()) return false;
            write(it->second);
        }
        return !closed;
    }

    auto Channel::send(Kind kind, std::uint32_t id, std::span<std::uint8_t const> data) -> bool {
        return !closed && add(frame(owner.io, kind, id, data));
    }

    auto Channel::write(std::shared_ptr<Channel> self) -> Running try {
        self->writing = true;
        while (!self->closed && !self->output.empty()) {
            auto packet = std::move(self->output.front());
            self->output.pop_front();
            auto result = co_await self->owner.io.write(self->socket, packet.block);
            if (result.status != NX_TASK_OK) { self->close(); co_return; }
        }
        self->writing = false;
        if (self->rejected) self->close();
    } catch (...) { self->close(); }

    auto Channel::heartbeat(std::shared_ptr<Channel> self) -> Running try {
        auto& io = self->owner.io;
        auto period = std::max(self->owner.settings.heartbeat_ms / 3, 1u);
        while (!self->closed) {
            auto result = co_await io.timer(period, &self->pulse);
            if (result.status != NX_TASK_OK || !self->send(Kind::ping)) break;
        }
        self->close();
    } catch (...) { self->close(); }

    auto Channel::receive(Header header, std::span<std::uint8_t const> data, Lease* owned) -> bool {
        if (!registered) {
            if (owner.settings.server) {
                if (header.kind != Kind::register_req) return false;
                if (!owner.valid_token(data)) {
                    rejected = true;
                    constexpr std::array<std::uint8_t, 1> denied{0};
                    return send(Kind::register_ack, 0, denied);
                }
                owner.registered(*this);
                registered = true;
                constexpr std::array<std::uint8_t, 1> ok{1};
                return send(Kind::register_ack, 0, ok);
            }
            if (header.kind != Kind::register_ack || data.front() != 1) return false;
            registered = true;
            return true;
        }
        if (header.kind == Kind::ping) return send(Kind::pong);
        if (header.kind == Kind::pong) return true;
        if (header.kind == Kind::register_req || header.kind == Kind::register_ack) return false;
        auto it = streams.find(header.stream);
        if (header.kind == Kind::open) {
            if (owner.settings.server || it != streams.end()) return false;
            if (owner.stream_limit(*this)) return send(Kind::reset, header.stream);
            auto stream = std::make_shared<Stream>(header.stream);
            streams.emplace(header.stream, stream);
            Stream::dial(owner.channels.at(socket), std::move(stream));
            return !closed;
        }
        if (it == streams.end()) return true;
        auto stream = it->second;
        if (header.kind == Kind::reset) { retire(*stream, false); return true; }
        if (header.kind == Kind::fin) {
            if (stream->remote_fin) return true;
            stream->remote_fin = true;
        } else {
            if (stream->remote_fin || stream->input.size() >= stream_queue) {
                retire(*stream, true);
                return !closed;
            }
            if (owned) stream->input.push_back(std::move(*owned));
            else {
                Lease packet(owner.io, data.size());
                if (!packet) { retire(*stream, true); return !closed; }
                packet.block.buffer.length = data.size();
                std::memcpy(packet.block.buffer.base, data.data(), data.size());
                stream->input.push_back(std::move(packet));
            }
        }
        if (!stream->writing && stream->socket) Stream::write(owner.channels.at(socket), std::move(stream));
        return !closed;
    }

    auto Channel::read(std::shared_ptr<Channel> self) -> Running try {
        auto& state = self->owner;
        auto& io = state.io;
        Lease input(io, chunk);
        if (!input) { self->close(); co_return; }
        std::array<std::uint8_t, header_size> header_bytes;
        std::size_t header_used{};
        std::optional<Header> current;
        Lease partial;
        auto registration_deadline = std::chrono::steady_clock::now() +
            std::chrono::milliseconds(std::min(state.settings.heartbeat_ms, 2000u));
        while (!self->closed) {
            auto timeout = state.settings.heartbeat_ms;
            if (!self->registered) {
                auto remaining = std::chrono::ceil<std::chrono::milliseconds>(
                    registration_deadline - std::chrono::steady_clock::now()).count();
                if (remaining <= 0) break;
                timeout = static_cast<std::uint32_t>(remaining);
            }
            auto result = co_await io.read(self->socket, input.block, timeout);
            if (result.status != NX_TASK_OK || !result.bytes || self->closed) break;
            auto data = std::span<std::uint8_t const>{input.block.buffer.base, result.bytes};
            while (!data.empty() && !self->closed) {
                if (!current) {
                    auto count = std::min(data.size(), header_size - header_used);
                    std::memcpy(header_bytes.data() + header_used, data.data(), count);
                    header_used += count;
                    data = data.subspan(count);
                    if (header_used != header_size) break;
                    current = decode(header_bytes);
                    if (!current || (!self->registered && current->kind !=
                            (state.settings.server ? Kind::register_req : Kind::register_ack))) {
                        self->close();
                        co_return;
                    }
                    header_used = 0;
                }
                auto used = partial.block.buffer.length;
                auto needed = current->size - used;
                if (!partial && data.size() >= needed) {
                    if (!self->receive(*current, data.first(needed))) { self->close(); co_return; }
                    if (self->rejected) co_return;
                    data = data.subspan(needed);
                    current.reset();
                    continue;
                }
                if (!partial) partial = Lease(io, current->size);
                if (!partial) { self->close(); co_return; }
                auto count = std::min(data.size(), needed);
                std::memcpy(nx_buffer_append(&partial.block.buffer, count), data.data(), count);
                data = data.subspan(count);
                if (count != needed) break;
                if (!self->receive(*current, partial.bytes(), &partial)) { self->close(); co_return; }
                if (self->rejected) co_return;
                partial.release();
                current.reset();
            }
        }
        self->close();
    } catch (...) { self->close(); }

    State::~State() {
        keys.host->crypto->cleanse(token_digest.data(), token_digest.size());
        if (!settings.token.empty())
            keys.host->crypto->cleanse(reinterpret_cast<std::uint8_t*>(settings.token.data()), settings.token.size());
    }

    auto State::valid_token(std::span<std::uint8_t const> token) const noexcept -> bool {
        std::array<std::uint8_t, 32> digest{};
        bool ok = !keys.digest(NX_SHA256, {token.data(), token.size()}, {}, digest.data(), digest.size()) &&
            keys.equal(digest.data(), token_digest.data(), digest.size());
        keys.host->crypto->cleanse(digest.data(), digest.size());
        return ok;
    }

    auto State::log(std::uint32_t level, std::uint32_t event, std::uint64_t value) const noexcept -> void {
        if (emit) emit(context, level, event, value);
    }

    auto State::bind(nx_task_scope* scope, std::uint64_t generation) noexcept -> int {
        io.scope = scope;
        io.generation = generation;
        if (!settings.server) return NX_READY;
        std::uint16_t control_port{}, expose_port{};
        auto& tcp = *io.runtime.tcp;
        control_listener = tcp.listen(io.scope, generation, &settings.control, &control_port);
        if (!control_listener) return -1;
        expose_listener = tcp.listen(io.scope, generation, &settings.expose, &expose_port);
        if (!expose_listener) return -1;
        log(NX_LOG_INFO, 1, control_port);
        log(NX_LOG_INFO, 2, expose_port);
        return NX_READY;
    }

    auto State::start(std::uint64_t generation) noexcept -> void {
        io.running = false;
        close_channels();
        io.generation = generation;
        io.running = true;
        try {
            if (settings.server) {
                accept(control_listener, true);
                accept(expose_listener, false);
            } else connect(false);
        } catch (...) { stop(); }
    }

    auto State::close_channels() noexcept -> void {
        while (!channels.empty()) {
            auto peer = channels.begin()->second;
            peer->close();
        }
        active.reset();
    }

    auto State::stop() noexcept -> void {
        io.running = false;
        close_channels();
        io.close(control_listener);
        io.close(expose_listener);
    }

    auto State::registered(Channel& channel) noexcept -> void {
        if (auto old = active; old && old.get() != &channel) old->close();
        auto it = channels.find(channel.socket);
        if (it != channels.end()) active = it->second;
        log(NX_LOG_INFO, 3);
    }

    auto State::channel_closed(Channel& channel, std::uint64_t handle) noexcept -> void {
        channels.erase(handle);
        if (active.get() != &channel) return;
        active.reset();
        if (io.running && !settings.server) {
            try { connect(true); } catch (...) { log(NX_LOG_ERROR, 4); }
        }
    }

    auto State::add_channel(std::uint64_t handle) noexcept -> void {
        std::shared_ptr<Channel> channel;
        try {
            if (settings.server && channels.size() >= unregistered_limit + bool(active)) { io.close(handle); return; }
            channel = std::make_shared<Channel>(*this, handle);
            channels.emplace(handle, channel);
            if (!settings.server) {
                active = channel;
                if (!channel->send(Kind::register_req, 0, bytes(settings.token))) { channel->close(); return; }
                Channel::heartbeat(channel);
            }
            Channel::read(channel);
        } catch (...) {
            if (channel) channel->close();
            else io.close(handle);
        }
    }

    auto State::stream_limit(Channel const& channel) const noexcept -> bool {
        return settings.max_streams && channel.streams.size() >= settings.max_streams;
    }

    auto State::add_stream(std::uint64_t handle) noexcept -> void {
        auto peer = active;
        std::shared_ptr<Stream> stream;
        try {
            if (!peer || !peer->registered || stream_limit(*peer)) { io.close(handle); return; }
            auto id = next_stream++;
            if (!id) id = next_stream++;
            if (peer->streams.contains(id)) { io.close(handle); return; }
            stream = std::make_shared<Stream>(id, handle);
            peer->streams.emplace(id, stream);
            if (!peer->send(Kind::open, id)) { peer->retire(*stream, false); return; }
            Stream::read(peer, stream);
        } catch (...) {
            if (stream) peer->retire(*stream, true);
            else io.close(handle);
        }
    }

    auto State::accept(std::uint64_t listener, bool control) -> Running {
        while (io.running) {
            auto incoming = co_await io.accept(listener);
            if (incoming.status == NX_TASK_OK) {
                if (control) add_channel(incoming.handle);
                else add_stream(incoming.handle);
            } else if (incoming.status != NX_TASK_TIMEOUT) {
                if (incoming.status != NX_TASK_FAILED || (co_await io.timer(100)).status != NX_TASK_OK) co_return;
            }
        }
    }

    auto State::connect(bool wait) -> Running {
        while (io.running) {
            if (wait && (co_await io.timer(100)).status != NX_TASK_OK) co_return;
            auto result = co_await io.dial(settings.control);
            if (result.status == NX_TASK_OK) {
                add_channel(result.handle);
                co_return;
            }
            if (result.status == NX_TASK_CANCELLED || result.status == NX_TASK_STALE) co_return;
            wait = true;
        }
    }
}
