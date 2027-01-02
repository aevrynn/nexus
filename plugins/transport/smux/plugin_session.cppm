module;
#include <nexus/protocol_multiplex_transport.h>
export module plugin.smux.session;
import std;
import plugin.smux.config;
import plugin.smux.input;
import plugin.smux.output;
import plugin.smux.wire;

export namespace nexus::smux {
    extern nx_multiplex_v1 const sessions;
    auto stream_flags(void const*, Ticket) noexcept -> std::uint32_t;
}

module :private;

namespace nexus::smux {
    namespace {
        struct ReceiveQueue {
            std::vector<Byte> bytes;
            std::size_t offset = 0;
            auto size() const noexcept -> std::size_t { return bytes.size() - offset; }
            auto append(Input input) -> void {
                if (offset && bytes.capacity() - bytes.size() < input.size()) {
                    auto remaining = size();
                    if (remaining) std::memmove(bytes.data(), bytes.data() + offset, remaining);
                    bytes.resize(remaining);
                    offset = 0;
                }
                bytes.insert(bytes.end(), input.begin(), input.end());
            }
            auto read(Output output) noexcept -> std::size_t {
                auto count = std::min(output.size(), size());
                if (count) std::copy_n(bytes.data() + offset, count, output.begin());
                offset += count;
                if (offset == bytes.size()) { bytes.clear(); offset = 0; }
                return count;
            }
        };

        struct Child {
            ReceiveQueue receive;
            nx_destination destination{};
            nx_multiplex_reader* reader = nullptr;
            std::uint32_t rx_consumed = 0, rx_credit = 0, tx_sent = 0, tx_consumed = 0, tx_window = initial_window;
            std::uint32_t flags = 0;
            bool target_ready = false, response_ready = false, local_fin = false, remote_fin = false, failed = false;
        };

        struct Control {
            Command cmd;
            StreamId id;
            std::uint32_t consumed = 0;
        };

        class Session {
            static constexpr std::size_t max_buffer = 4 * 1024 * 1024, address_size = 262;
            Config const& config_;
            std::pmr::unsynchronized_pool_resource nodes_;
            std::pmr::unordered_map<StreamId, Child> children_{&nodes_};
            std::deque<StreamId> accepted_;
            std::deque<Control> control_;
            OutputQueue output_;
            InputState input_;
            PrefaceInput preface_;
            PaddingInput padding_;
            Ticket next_id_ = 1;
            Byte version_ = 0;
            std::size_t buffered_ = 0;
            bool ready_, failed_ = false;

            auto at_limit() const noexcept -> bool {
                return config_.max_streams && children_.size() >= config_.max_streams;
            }

            auto find(Ticket id) noexcept -> Child* {
                if (id > UINT32_MAX) return nullptr;
                auto it = children_.find(static_cast<StreamId>(id));
                return it == children_.end() ? nullptr : &it->second;
            }

            auto queue(Control value) noexcept -> void {
                if (control_.size() >= 4096) { failed_ = true; return; }
                try { control_.push_back(value); }
                catch (...) { failed_ = true; }
            }

            auto advance(Child& child, StreamId id, std::size_t count) noexcept -> void {
                child.rx_consumed += static_cast<std::uint32_t>(count);
                if (version_ != 2 || child.remote_fin || child.rx_consumed - child.rx_credit < initial_window / 2) return;
                child.rx_credit = child.rx_consumed;
                queue({Command::upd, id, child.rx_credit});
            }

            auto accept_request(Child& child, StreamId id) -> void {
                auto pending = Input(child.receive.bytes).subspan(child.receive.offset);
                std::size_t used = 0;
                auto result = stream_request(pending, child.destination, child.flags, used);
                if (result == NX_WAIT) {
                    if (pending.size() >= address_size) child.failed = true;
                    return;
                }
                if (result != NX_READY) { child.failed = true; return; }
                child.target_ready = true;
                child.receive.offset += used;
                buffered_ -= used;
                advance(child, id, used);
            }

        public:
            explicit Session(Config const& config) : config_(config), ready_(config.client) {
                if (config.client) {
                    set_version(config.wire_version);
                    output_.preface(config.host, config.padding);
                    padding_.enable(config.padding);
                }
            }

            auto set_version(Byte version) noexcept -> bool {
                if (version_) return version_ == version;
                version_ = version;
                output_.set_version(version);
                return true;
            }

            auto poll(nx_multiplex_state& state) -> int {
                if (failed_) return -1;
                while (output_.available() && !control_.empty()) {
                    auto const& next = control_.front();
                    std::array<Byte, 8> bytes;
                    if (next.cmd == Command::upd) {
                        put_le32(bytes, next.consumed);
                        put_le32(Output(bytes).subspan(4), initial_window);
                    }
                    Ticket ignored = 0;
                    if (output_.frame(config_.host, next.cmd, next.id,
                        next.cmd == Command::upd ? Input(bytes) : Input{}, ignored) != NX_READY) return -1;
                    control_.pop_front();
                }
                state = {.wake_ms = UINT64_MAX, .principal = NX_MULTIPLEX_NO_USER};
                if (ready_) state.flags = NX_MULTIPLEX_READY | NX_MULTIPLEX_RECEIVING;
                if (config_.client && !at_limit() && next_id_ <= UINT32_MAX) state.flags |= NX_MULTIPLEX_AVAILABLE;
                if (next_id_ > UINT32_MAX) state.flags |= NX_MULTIPLEX_EXHAUSTED;
                if (!accepted_.empty()) state.flags |= NX_MULTIPLEX_ACCEPT;
                output_.poll(state);
                return NX_READY;
            }

            auto feed(Input wire, std::size_t& used) -> int {
                auto size = wire.size();
                if (!ready_) {
                    auto result = preface_.consume(wire, inner_protocol, config_.padding);
                    used = size - wire.size();
                    if (result < 0) return result;
                    if (result == NX_READY) {
                        ready_ = true;
                        output_.use_padding(preface_.padded());
                        padding_.enable(preface_.padded());
                    }
                    return wire.empty() ? NX_READY : NX_MORE;
                }
                auto result = padding_.consume(wire, [&](Input& bytes) { return input_.consume(*this, bytes); });
                used = size - wire.size();
                return result;
            }

            auto commit() noexcept -> int { return output_.commit(); }

            auto receive(StreamId id, Input input) -> std::size_t {
                auto* child = find(id);
                if (!child || child->failed || child->remote_fin) return input.size();
                std::size_t skipped = 0;
                if (config_.client && !child->response_ready) {
                    child->response_ready = true;
                    if (input.front() != 0) { child->failed = true; return input.size(); }
                    input = input.subspan(1);
                    skipped = 1;
                    advance(*child, id, 1);
                }
                if (auto* reader = child->reader; reader && child->receive.size() == 0) {
                    auto count = std::min(input.size(), reader->capacity - reader->filled);
                    if (count) {
                        std::copy_n(input.begin(), count, reader->data + reader->filled);
                        reader->filled += count;
                        skipped += count;
                        input = input.subspan(count);
                        advance(*child, id, count);
                    }
                }
                auto count = std::min({input.size(), max_buffer - buffered_, initial_window - child->receive.size()});
                if (count) {
                    child->receive.append(input.first(count));
                    buffered_ += count;
                    if (!config_.client && !child->target_ready) accept_request(*child, id);
                }
                return skipped + count;
            }

            auto control(Header const& frame, Input payload) -> bool {
                if (frame.command == Command::syn) {
                    if (config_.client || !frame.id || !(frame.id & 1u) || children_.contains(frame.id)) return false;
                    if (at_limit()) { queue({Command::fin, frame.id}); return true; }
                    if (!children_.try_emplace(frame.id).second) return false;
                    accepted_.push_back(frame.id);
                    return true;
                }
                auto* child = find(frame.id);
                if (!child) return true;
                if (frame.command == Command::fin) child->remote_fin = true;
                if (frame.command == Command::upd) {
                    auto consumed = le32(payload);
                    auto window = le32(payload.subspan(4));
                    if (consumed - child->tx_consumed > child->tx_sent - child->tx_consumed ||
                        !window || window > 0x7fffffffu) return false;
                    child->tx_consumed = consumed;
                    child->tx_window = window;
                }
                return true;
            }

            auto open(nx_destination const& dest, Ticket& id, Ticket& ticket) -> int {
                if (!config_.client || id || !ready_ || next_id_ > UINT32_MAX) return -1;
                if (at_limit() || output_.available() < 2) return NX_WAIT;
                auto [request, length] = stream_request(dest);
                if (!length) return -1;
                auto stream = static_cast<StreamId>(next_id_);
                auto [iter, added] = children_.try_emplace(stream);
                if (!added) return -1;
                next_id_ += 2;
                id = stream;
                auto& child = iter->second;
                child.destination = dest;
                child.target_ready = true;
                child.tx_sent = static_cast<std::uint32_t>(length);
                if (output_.frame(config_.host, Command::syn, stream, {}, ticket) != NX_READY) return -1;
                return output_.frame(config_.host, Command::psh, stream, Input(request).first(length), ticket);
            }

            auto accept(Ticket& id) noexcept -> int {
                if (accepted_.empty()) return NX_WAIT;
                id = accepted_.front();
                accepted_.pop_front();
                return NX_READY;
            }

            auto target(Ticket id, nx_destination& dest) noexcept -> int {
                auto* child = find(id);
                if (!child || child->failed || (!child->target_ready && child->remote_fin)) return -1;
                if (!child->target_ready) return NX_WAIT;
                dest = child->destination;
                return NX_READY;
            }

            auto result(Ticket id, bool connected, Ticket& ticket) -> int {
                auto* child = find(id);
                if (!child || config_.client || child->response_ready) return -1;
                if (output_.available() < (connected ? 1u : 2u)) return NX_WAIT;
                std::array<Byte, 2> status{static_cast<Byte>(connected ? 0 : 1), 0};
                auto length = connected ? 1u : 2u;
                auto sent = output_.frame(config_.host, Command::psh, static_cast<StreamId>(id), Input(status).first(length), ticket);
                if (sent != NX_READY) return sent;
                child->tx_sent += length;
                child->response_ready = true;
                return connected ? NX_READY : finish(id, ticket);
            }

            auto read(Ticket id, Output bytes, std::size_t& size) noexcept -> int {
                auto* child = find(id);
                if (!child || child->failed || (config_.client && !child->response_ready && child->remote_fin))
                    return -1;
                if (!child->receive.size()) return child->remote_fin ? NX_READY : NX_WAIT;
                size = child->receive.read(bytes);
                buffered_ -= size;
                advance(*child, static_cast<StreamId>(id), size);
                return NX_READY;
            }

            auto write(Ticket id, Input bytes, std::size_t& used, Ticket& ticket) -> int {
                auto* child = find(id);
                if (!child || child->failed || child->local_fin) return -1;
                auto inflight = child->tx_sent - child->tx_consumed;
                if (version_ == 2 && inflight >= child->tx_window) return NX_WAIT;
                auto allowance = version_ == 2 ? std::size_t(child->tx_window - inflight) : max_frame;
                auto count = std::min({bytes.size(), max_frame, allowance});
                if (!count) return -1;
                auto result = output_.frame(config_.host, Command::psh, static_cast<StreamId>(id), bytes.first(count), ticket);
                if (result == NX_READY) {
                    child->tx_sent += static_cast<std::uint32_t>(count);
                    used = count;
                }
                return result;
            }

            auto finish(Ticket id, Ticket& ticket) -> int {
                auto* child = find(id);
                if (!child) return -1;
                if (child->local_fin) return NX_READY;
                auto result = output_.frame(config_.host, Command::fin, static_cast<StreamId>(id), {}, ticket);
                if (result == NX_READY) child->local_fin = true;
                return result;
            }

            auto cancel(Ticket id) noexcept -> void {
                auto* child = find(id);
                if (!child) return;
                child->reader = nullptr;
                child->failed = true;
                if (!std::exchange(child->local_fin, true)) queue({Command::fin, static_cast<StreamId>(id)});
            }

            auto release(Ticket id) noexcept -> void {
                auto* child = find(id);
                if (!child) return;
                cancel(id);
                buffered_ -= child->receive.size();
                children_.erase(static_cast<StreamId>(id));
            }

            auto closed(Ticket id) noexcept -> int {
                auto* child = find(id);
                return !child || child->failed || (child->remote_fin && child->local_fin && !child->receive.size());
            }

            auto attach(Ticket id, nx_multiplex_reader* reader) noexcept -> int {
                auto* child = find(id);
                if (!child) return -1;
                if (reader && ((reader->capacity && !reader->data) || reader->filled > reader->capacity)) return -1;
                child->reader = reader;
                return NX_READY;
            }

            auto flags(Ticket id) noexcept -> std::uint32_t {
                auto* child = find(id);
                return child ? child->flags : 0;
            }
        };

        auto state(void* raw) noexcept -> Session& { return *static_cast<Session*>(raw); }
    }

    nx_multiplex_v1 const sessions{
        .version = NX_MULTIPLEX_ABI,
        .size = sizeof(nx_multiplex_v1),
        .requirements = NX_MULTIPLEX_SERIAL_DIAL,
        .prepare = prepare,
        .worker = [](void const* profile) -> void* { return const_cast<void*>(profile); },
        .destroy_worker = [](void*) {},
        .create = [](void* profile) -> void* {
            try { return profile ? new Session(*static_cast<Config const*>(profile)) : nullptr; }
            catch (...) { return nullptr; }
        },
        .destroy = [](void* raw) { delete static_cast<Session*>(raw); },
        .poll = [](void* raw, Ticket, nx_multiplex_state* result) -> int {
            try { return result ? state(raw).poll(*result) : -1; } catch (...) { return -1; }
        },
        .feed = [](void* raw, Byte* input, std::size_t size, std::size_t* used) -> int {
            try { *used = 0; return state(raw).feed({input, size}, *used); } catch (...) { return -1; }
        },
        .commit = [](void* raw) -> int { return state(raw).commit(); },
        .open = [](void* raw, nx_destination const* dest, Ticket, Ticket* id, Ticket* ticket) -> int {
            try { return state(raw).open(*dest, *id, *ticket); } catch (...) {
                if (*id) state(raw).cancel(*id);
                return -1;
            }
        },
        .accept = [](void* raw, Ticket* id) -> int { return state(raw).accept(*id); },
        .target = [](void* raw, Ticket id, nx_destination* dest) -> int { return state(raw).target(id, *dest); },
        .result = [](void* raw, Ticket id, int connected, Ticket* ticket) -> int {
            try { return state(raw).result(id, connected, *ticket); } catch (...) { return -1; }
        },
        .read = [](void* raw, Ticket id, Byte* out, std::size_t cap, std::size_t* size) -> int {
            *size = 0;
            return state(raw).read(id, {out, cap}, *size);
        },
        .write = [](void* raw, Ticket id, Byte const* in, std::size_t size, std::size_t* used, Ticket* ticket) -> int {
            try { *used = 0; return state(raw).write(id, {in, size}, *used, *ticket); }
            catch (...) { return -1; }
        },
        .finish = [](void* raw, Ticket id, Ticket* ticket) -> int {
            try { return state(raw).finish(id, *ticket); } catch (...) { return -1; }
        },
        .cancel = [](void* raw, Ticket id) { state(raw).cancel(id); },
        .release = [](void* raw, Ticket id) { state(raw).release(id); },
        .closed = [](void const* raw, Ticket id) -> int { return state(const_cast<void*>(raw)).closed(id); },
        .attach = [](void* raw, Ticket id, nx_multiplex_reader* reader) -> int { return state(raw).attach(id, reader); },
        .retry = [](void const*, nx_multiplex_attempt const* attempt) -> int {
            return attempt && !attempt->retry && attempt->reused && !attempt->opened ? NX_MULTIPLEX_RETRY : 0;
        },
    };

    auto stream_flags(void const* raw, Ticket id) noexcept -> std::uint32_t {
        return state(const_cast<void*>(raw)).flags(id);
    }
}
