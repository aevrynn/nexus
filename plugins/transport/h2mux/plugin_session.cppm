module;
#include <nexus/protocol_http2_stream.h>
#include <nexus/protocol_multiplex_transport.h>
export module plugin.h2mux.session;
import std;
import plugin.sdk.sing_mux;
import plugin.h2mux.profile;

export namespace nexus::h2mux {
    extern nx_multiplex_v1 const sessions;
    auto stream_flags(void const*, std::uint64_t) noexcept -> std::uint32_t;
}

module :private;

namespace nexus::h2mux {
    namespace {
        using namespace nexus::sing_mux;
        using Id = std::uint64_t;
        constexpr Byte protocol = 2;
        constexpr std::array<nx_http_field, 2> request_fields{{{{":method", 7}, {"CONNECT", 7}}, {{":authority", 10}, {"localhost", 9}}}};
        constexpr std::array<nx_http_field, 1> response_fields{{{{":status", 7}, {"200", 3}}}};

        struct Channel {
            nx_http2_stream_ticket ticket;
            std::vector<Byte> send_buffer;
            std::uint32_t flags = 0, write = 0;
            bool request_sent = false, route_ready = false, response_ready = false, remote_status = false;
            bool local_end = false, rejected = false, canceled = false;
        };

        class Session {
            static constexpr std::size_t max_prefix = 262, output_capacity = 16384, padding_room = 772;
            Profile const& profile_;
            std::pmr::unsynchronized_pool_resource nodes_;
            std::pmr::unordered_map<Id, Channel> channels_{&nodes_};
            std::unique_ptr<void, void (*)(void*)> h2_;
            PrefaceInput preface_;
            PaddingInput padding_;
            unsigned padded_ = 0;
            std::array<Byte, output_capacity + padding_room> output_;
            std::size_t output_size_ = 0;
            bool preface_pending_, ready_;
            std::optional<Id> next_;

            auto find(Id id) noexcept -> Channel* {
                auto it = channels_.find(id);
                return it == channels_.end() ? nullptr : &it->second;
            }

            auto open_response(Channel& child) noexcept -> int {
                if (child.response_ready) return NX_READY;
                if (profile_.h2.respond(h2_.get(), child.ticket, response_fields.data(), response_fields.size(), 0) != NX_READY)
                    return -1;
                child.response_ready = true;
                return NX_READY;
            }

            auto valid_method(nx_http2_stream_ticket ticket) noexcept -> bool {
                std::array<nx_http_field, NX_HTTP2_STREAM_FIELDS> headers;
                auto count = headers.size();
                if (profile_.h2.headers(h2_.get(), ticket, headers.data(), &count) != NX_READY) return false;
                for (auto const& field : std::span(headers).first(count)) {
                    if (std::string_view(field.name.data, field.name.size) != ":method") continue;
                    auto method = std::string_view(field.value.data, field.value.size);
                    return method == "CONNECT" || method == "POST";
                }
                return false;
            }

            auto poll_accept() -> int {
                if (profile_.client || next_) return NX_READY;
                for (;;) {
                    nx_http2_stream_ticket ticket{};
                    auto result = profile_.h2.accept(h2_.get(), &ticket);
                    if (result != NX_READY) return result == NX_WAIT ? NX_READY : -1;
                    if (!valid_method(ticket)) {
                        profile_.h2.release(h2_.get(), ticket, 2);
                        continue;
                    }
                    auto id = static_cast<Id>(ticket.id);
                    auto [it, added] = channels_.try_emplace(id, Channel{ticket});
                    if (!added || open_response(it->second) != NX_READY) return -1;
                    next_ = id;
                    return NX_READY;
                }
            }

            auto inspect(Channel const& child, nx_http2_stream_view& view) noexcept -> bool {
                return !child.canceled && profile_.h2.inspect(h2_.get(), child.ticket, &view) == NX_READY;
            }

            auto stage_wire() -> bool {
                if (output_size_) return true;
                auto prefix = padded_ ? 4u : 0u;
                std::size_t count = 0;
                if (profile_.h2.output(h2_.get(), output_.data() + prefix, output_capacity, &count) != NX_READY)
                    return false;
                if (!count) return true;
                if (padded_) {
                    auto pad = padding(profile_.host);
                    output_[0] = static_cast<Byte>(count >> 8);
                    output_[1] = static_cast<Byte>(count);
                    output_[2] = static_cast<Byte>(pad >> 8);
                    output_[3] = static_cast<Byte>(pad);
                    std::fill_n(output_.data() + prefix + count, pad, 0);
                    count += prefix + pad;
                    --padded_;
                }
                output_size_ = count;
                return true;
            }

            auto send(Channel& child, Input input, bool finish, Id& ticket) -> int {
                nx_http2_stream_view view{};
                if (!inspect(child, view) || child.local_end) return -1;
                if (child.write && !(view.flags & NX_HTTP2_STREAM_FLUSHED)) return NX_WAIT;
                if (child.write == UINT32_MAX) return -1;
                child.send_buffer.assign(input.begin(), input.end());
                auto rc = profile_.h2.send(h2_.get(), child.ticket, child.send_buffer.data(), child.send_buffer.size(), finish);
                if (rc != NX_READY) return rc;
                ++child.write;
                child.local_end = finish;
                ticket = static_cast<Id>(child.ticket.id) << 32 | child.write;
                return NX_READY;
            }

            static auto copy_input(nx_http2_stream_view const& view, Output output, std::size_t skip = 0) noexcept
                -> std::size_t {
                auto pos = std::size_t{0};
                for (auto const& part : view.input) {
                    if (skip >= part.size) { skip -= part.size; continue; }
                    auto count = std::min(part.size - skip, output.size() - pos);
                    if (count) std::copy_n(part.data + skip, count, output.data() + pos);
                    pos += count;
                    skip = 0;
                }
                return pos;
            }

        public:
            explicit Session(Profile const& profile)
                : profile_(profile), h2_(profile.h2.create(profile.client, &profile.plan), profile.h2.close),
                  preface_pending_(profile.client), ready_(profile.client) {
                if (!preface_pending_) return;
                output_[0] = 1;
                output_[1] = protocol;
                output_[2] = profile.padding;
                output_size_ = 3;
                if (profile.padding) {
                    auto extent = padding(profile.host);
                    output_[3] = static_cast<Byte>(extent >> 8);
                    output_[4] = static_cast<Byte>(extent);
                    std::fill_n(output_.data() + 5, extent, 0);
                    output_size_ = extent + 5;
                    padded_ = padding_chunks;
                    padding_.enable(true);
                }
            }
            explicit operator bool() const noexcept { return bool(h2_); }

            auto poll(nx_multiplex_state& result) -> int {
                result = {.wake_ms = UINT64_MAX, .principal = NX_MULTIPLEX_NO_USER};
                if (!ready_) return NX_READY;
                auto available = profile_.h2.available(h2_.get());
                if (available < 0 || poll_accept() != NX_READY || !stage_wire()) return -1;
                result.flags = NX_MULTIPLEX_READY | NX_MULTIPLEX_RECEIVING;
                if (available == NX_FINISH) result.flags |= NX_MULTIPLEX_EXHAUSTED;
                if (profile_.client && available == NX_READY) result.flags |= NX_MULTIPLEX_AVAILABLE;
                if (next_) result.flags |= NX_MULTIPLEX_ACCEPT;
                if (output_size_) {
                    result.wire = output_.data();
                    result.length = output_size_;
                    if (!preface_pending_) result.flags |= NX_MULTIPLEX_DATA;
                }
                return NX_READY;
            }

            auto feed(Input wire, std::size_t& used) -> int {
                auto size = wire.size();
                if (!ready_) {
                    auto result = preface_.consume(wire, protocol, profile_.padding);
                    used = size - wire.size();
                    if (result < 0) return -1;
                    if (result == NX_READY) {
                        ready_ = true;
                        padded_ = preface_.padded() ? padding_chunks : 0;
                        padding_.enable(preface_.padded());
                    }
                    return wire.empty() ? NX_READY : NX_MORE;
                }
                auto result = padding_.consume(wire, [&](Input& bytes) {
                    while (!bytes.empty()) {
                        std::size_t count = 0;
                        if (profile_.h2.receive(h2_.get(), bytes.data(), bytes.size(), &count) != NX_READY ||
                            !count || count > bytes.size()) return -1;
                        bytes = bytes.subspan(count);
                    }
                    return NX_READY;
                });
                used = size - wire.size();
                return result;
            }

            auto commit() noexcept -> int {
                if (!std::exchange(output_size_, 0)) return -1;
                if (std::exchange(preface_pending_, false)) return NX_READY;
                profile_.h2.written(h2_.get());
                return NX_READY;
            }

            auto open(nx_destination const& target, Id& id, Id& ticket) -> int {
                if (!id) {
                    nx_http2_stream_ticket opened{};
                    auto result = profile_.h2.open(h2_.get(), request_fields.data(), request_fields.size(), &opened);
                    if (result != NX_READY) return result;
                    auto assigned = static_cast<Id>(opened.id);
                    try {
                        if (assigned && channels_.try_emplace(assigned, Channel{opened}).second) id = assigned;
                    } catch (...) {}
                    if (!id) {
                        profile_.h2.release(h2_.get(), opened, 2);
                        return -1;
                    }
                }
                auto* child = find(id);
                if (!child || child->request_sent) return -1;
                auto [request, length] = stream_request(target);
                if (!length) return -1;
                auto result = send(*child, Input(request).first(length), false, ticket);
                if (result == NX_READY) child->request_sent = true;
                return result;
            }

            auto accept(Id& id) noexcept -> int {
                id = next_.value_or(0);
                next_.reset();
                return id ? NX_READY : NX_WAIT;
            }

            auto target(Id id, nx_destination& target) noexcept -> int {
                auto* child = find(id);
                nx_http2_stream_view view{};
                if (!child || !inspect(*child, view) || child->route_ready) return -1;
                std::array<Byte, max_prefix> prefix;
                auto count = copy_input(view, prefix);
                std::size_t used = 0;
                auto result = stream_request(Input(prefix).first(count), target, child->flags, used);
                if (result == NX_WAIT) return count < max_prefix && !(view.flags & NX_HTTP2_STREAM_RECEIVE_END) ? NX_WAIT : -1;
                if (result != NX_READY || profile_.h2.consume(h2_.get(), child->ticket, used) != NX_READY) return -1;
                child->route_ready = true;
                return NX_READY;
            }

            auto result(Id id, bool connected, Id& ticket) -> int {
                auto* child = find(id);
                if (!child || !child->response_ready) return -1;
                constexpr Byte success[]{0};
                constexpr Byte failure[]{1, 11, 'd', 'i', 'a', 'l', ' ', 'f', 'a', 'i', 'l', 'e', 'd'};
                auto result = send(*child, connected ? Input(success) : Input(failure), !connected, ticket);
                if (result == NX_READY) child->rejected = !connected;
                return result;
            }

            auto read(Id id, Output bytes, std::size_t& count) noexcept -> int {
                auto* child = find(id);
                nx_http2_stream_view view{};
                if (!child || !inspect(*child, view)) return -1;
                std::size_t skip = 0;
                if (profile_.client && !child->remote_status) {
                    if (view.status != 200) return view.status >= 200 ? -1 : NX_WAIT;
                    if (!view.input[0].size) return view.flags & NX_HTTP2_STREAM_RECEIVE_END ? -1 : NX_WAIT;
                    if (view.input[0].data[0] != 0) return -1;
                    child->remote_status = true;
                    skip = 1;
                }
                count = copy_input(view, bytes, skip);
                if ((count || skip) && profile_.h2.consume(h2_.get(), child->ticket, count + skip) != NX_READY) return -1;
                return count || (view.flags & NX_HTTP2_STREAM_RECEIVE_END) ? NX_READY : NX_WAIT;
            }

            auto write(Id id, Input input, std::size_t& used, Id& ticket) -> int {
                auto* child = find(id);
                if (!child) return -1;
                auto bytes = input.first(std::min(input.size(), profile_.plan.max_write));
                auto result = send(*child, bytes, false, ticket);
                if (result == NX_READY) used = bytes.size();
                return result;
            }

            auto finish(Id id, Id& ticket) -> int {
                auto* child = find(id);
                if (!child) return -1;
                if (child->local_end) return NX_READY;
                return send(*child, {}, true, ticket);
            }

            auto release(Id id) noexcept -> void {
                auto* child = find(id);
                if (!child) return;
                cancel(id);
                channels_.erase(id);
            }

            auto cancel(Id id) noexcept -> void {
                auto* child = find(id);
                if (!child || child->canceled) return;
                nx_http2_stream_view view{};
                auto intact = inspect(*child, view);
                auto both = NX_HTTP2_STREAM_RECEIVE_END | NX_HTTP2_STREAM_SEND_END;
                auto reset = intact && (view.flags & both) == both ? 0 : child->rejected ? 1 : 2;
                child->canceled = true;
                profile_.h2.release(h2_.get(), child->ticket, reset);
            }

            auto closed(Id id) noexcept -> int {
                auto* child = find(id);
                nx_http2_stream_view view{};
                return !child || !inspect(*child, view) || (view.flags & NX_HTTP2_STREAM_CLOSED);
            }

            auto flushed(Id tick) noexcept -> int {
                auto* child = find(tick >> 32);
                nx_http2_stream_view view{};
                if (!child || !inspect(*child, view)) return -1;
                return child->write > std::uint32_t(tick) || (view.flags & NX_HTTP2_STREAM_FLUSHED) ? NX_READY : NX_WAIT;
            }

            auto flags(Id id) noexcept -> std::uint32_t {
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
        .worker = [](void const* profile) -> void* { return const_cast<void*>(profile); },
        .destroy_worker = [](void*) {},
        .create = [](void* profile) -> void* {
            try {
                auto instance = std::make_unique<Session>(*static_cast<Profile const*>(profile));
                return *instance ? instance.release() : nullptr;
            } catch (...) { return nullptr; }
        },
        .destroy = [](void* raw) { delete static_cast<Session*>(raw); },
        .poll = [](void* raw, Id, nx_multiplex_state* result) -> int {
            try { return state(raw).poll(*result); } catch (...) { return -1; }
        },
        .feed = [](void* raw, Byte* input, std::size_t size, std::size_t* used) -> int {
            *used = 0;
            return state(raw).feed({input, size}, *used);
        },
        .commit = [](void* raw) -> int { return state(raw).commit(); },
        .open = [](void* raw, nx_destination const* dest, Id, Id* id, Id* ticket) -> int {
            try { return state(raw).open(*dest, *id, *ticket); } catch (...) {
                if (*id) state(raw).cancel(*id);
                return -1;
            }
        },
        .accept = [](void* raw, Id* id) -> int { return state(raw).accept(*id); },
        .target = [](void* raw, Id id, nx_destination* dest) -> int { return state(raw).target(id, *dest); },
        .result = [](void* raw, Id id, int connected, Id* ticket) -> int {
            try { return state(raw).result(id, connected, *ticket); } catch (...) { return -1; }
        },
        .read = [](void* raw, Id id, Byte* out, std::size_t cap, std::size_t* size) -> int {
            *size = 0;
            return state(raw).read(id, {out, cap}, *size);
        },
        .write = [](void* raw, Id id, Byte const* in, std::size_t size, std::size_t* used, Id* ticket) -> int {
            try { *used = 0; return state(raw).write(id, {in, size}, *used, *ticket); } catch (...) { return -1; }
        },
        .finish = [](void* raw, Id id, Id* ticket) -> int {
            try { return state(raw).finish(id, *ticket); } catch (...) { return -1; }
        },
        .cancel = [](void* raw, Id id) { state(raw).cancel(id); },
        .release = [](void* raw, Id id) { state(raw).release(id); },
        .closed = [](void const* raw, Id id) -> int { return state(const_cast<void*>(raw)).closed(id); },
        .retry = [](void const*, nx_multiplex_attempt const* attempt) -> int {
            return attempt && !attempt->retry && attempt->reused && !attempt->opened ? NX_MULTIPLEX_RETRY : 0;
        },
        .flushed = [](void const* raw, Id ticket) -> int { return state(const_cast<void*>(raw)).flushed(ticket); },
    };

    auto stream_flags(void const* raw, Id id) noexcept -> std::uint32_t {
        return state(const_cast<void*>(raw)).flags(id);
    }
}
