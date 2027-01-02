module;
#include "../../../include/nexus/protocol_plugin.h"
#include "../../../include/nexus/protocol_listener.h"
#include "../../../include/nexus/protocol_packet_stream.h"
module relay.plugin;
import std;
import capy;
import corosio;
import net.datagram_frame;
import net.operation_token;
import utility;

namespace relay::plugin {
    static auto destination(nx_destination& d, corosio::endpoint target, std::string_view domain,
                            bool packets, net::ProxyAddress const* first) noexcept -> bool {
        d.network = packets ? NX_UDP : NX_TCP;
        if (packets && first) {
            if (!net::valid_proxy_address(*first)) return false;
            d.family = first->family == net::ProxyAddressFamily::ipv4 ? 4 :
                       first->family == net::ProxyAddressFamily::ipv6 ? 6 : 0;
            d.length = first->length;
            d.port = first->port;
            std::copy_n(first->bytes.begin(), first->length, d.host);
        } else if (!packets) {
            d.port = target.port();
            if (!domain.empty()) {
                if (domain.size() > sizeof(d.host)) return false;
                d.length = static_cast<std::uint8_t>(domain.size());
                std::ranges::copy(domain, d.host);
            } else if (target.address().is_v6()) {
                d.family = 6; d.length = 16;
                std::ranges::copy(target.address().to_v6().to_bytes(), d.host);
            } else {
                d.family = 4; d.length = 4;
                std::ranges::copy(target.address().to_v4().to_bytes(), d.host);
            }
        }
        return true;
    }

    auto Stream::handshake(nx_destination* accepted, Deadline until, std::stop_token parent,
                           corosio::endpoint endpoint, std::string_view domain, bool packets,
                           net::ProxyAddress const* first, nx_socket_address* bound) -> capy::task<bool> {
        bool const inbound = accepted != nullptr;
        nx_destination request{};
        if (!inbound && !destination(request, endpoint, domain, packets, first)) co_return false;
        auto& target = inbound ? *accepted : request;
        if ((state_ && !parked_) || established_ || interrupted_ || parent.stop_requested() ||
            (until && std::chrono::steady_clock::now() >= *until)) co_return false;
        rejected_ = false;
        auto setup = profile_.setup;
        if (bound && (!setup || !profile_.datagram_socket)) co_return false;
        std::array<std::uint64_t, 4> local;
        std::unique_ptr<std::uint64_t[]> large;
        std::uint64_t* scratch = nullptr;
        if (parked_) {
            if (packets) co_return false;
            parked_ = false;
        } else if (setup) {
            if (inbound) co_return false;
            if (setup->words > local.size()) {
                large = std::make_unique<std::uint64_t[]>(setup->words);
                scratch = large.get();
            } else if (setup->words) {
                local.fill(0);
                scratch = local.data();
            }
        } else if (auto t = profile_.transport) {
            auto limit = until ? static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                until->time_since_epoch()).count()) : UINT64_MAX;
            state_ = t->open(profile_.configuration, inbound ? NX_INBOUND : NX_OUTBOUND,
                             inbound ? nullptr : &target, limit);
        } else state_ = profile_.api->open(profile_.configuration);
        if (!state_ && !setup) co_return false;
        struct HandshakeGuard {
            Stream& stream;
            ~HandshakeGuard() {
                if (!stream.established_) stream.cancel_wait();
                stream.wait_stop_.reset();
            }
        } guard{*this};
        if (profile_.exchange) {
            if (inbound || packets || !co_await run_exchange(profile_, state_, raw_, until, parent)) co_return false;
            established_ = drain_ = true;
            co_return true;
        }
        std::size_t received = 0;
        auto capacity = std::size_t{profile_.handshake_capacity};
        auto const limit = std::max<std::size_t>(capacity, profile_.api->handshake_limit);
        ControlBuffer<320> buffer(capacity);
        // Handshake records can carry credentials. Clear the high-water
        // mark after the last write has completed, also on cancellation.
        std::size_t sensitive = 0;
        utility::scope_exit wipe{[&]() noexcept {
            if (sensitive) utility::secure_zero(buffer.get(), sensitive);
            if (setup && scratch) utility::secure_zero(scratch, setup->words * sizeof(*scratch));
        }};
        for (;;) {
            if (interrupted_ || parent.stop_requested() || (until && std::chrono::steady_clock::now() >= *until)) co_return false;
            std::size_t count = 0;
            auto op = setup
                ? setup->step(profile_.configuration, scratch, &target, buffer.get(), capacity, received, &count)
                : profile_.api->handshake(state_, &target, buffer.get(), capacity, received, &count);
            if (op < 0) {
                rejected_ = true;
                co_return false;
            }
            if (op == NX_WRITE) sensitive = std::max(sensitive, std::min(count, capacity));
            if (op == NX_READ || op == NX_READ_PREFIX) {
                if (op == NX_READ) received = 0;
                if (count <= received || count > limit) co_return false;
                if (count > capacity) {
                    buffer.grow(count, received, sensitive);
                    sensitive = std::min(sensitive, received);
                    capacity = count;
                }
                do {
                    auto n = co_await raw_.read(Bytes{buffer.get() + received, count - received}, until);
                    if (!n || !*n || *n > count - received || interrupted_ || parent.stop_requested())
                        co_return false;
                    received += *n;
                } while (op == NX_READ && received < count);
                continue;
            }
            received = 0;
            if (op == NX_READY) {
                if (setup && count) co_return false;
                if (bound && profile_.datagram_socket->bound(scratch, bound) != NX_READY) co_return false;
                if (profile_.direct) {
                    auto flags = profile_.direct(state_);
                    if (flags & ~(NX_STREAM_DIRECT_INPUT | NX_STREAM_DIRECT_OUTPUT)) co_return false;
                    direct_input_ = flags & NX_STREAM_DIRECT_INPUT;
                    direct_output_ = flags & NX_STREAM_DIRECT_OUTPUT;
                }
                if (profile_.transport && count) {
                    if (count > capacity) co_return false;
                    bool const buffered = !direct_input_ && profile_.api->decode &&
                        !(profile_.api->capabilities & NX_DECODE_IN_PLACE);
                    if (!buffered || capacity >= chunk) {
                        if (sensitive > count) utility::secure_zero(buffer.get() + count, sensitive - count);
                        rx_ = buffer.take();
                        if (rx_) sensitive = 0;
                    }
                    if (!rx_) {
                        rx_ = std::make_unique_for_overwrite<std::uint8_t[]>(buffered ? std::max(chunk, count) : count);
                        std::copy_n(buffer.get(), count, rx_.get());
                    }
                    early_ = true;
                    pending_ = {rx_.get(), count};
                }
                // A filter may have read beyond the handshake or a previous
                // logical EOF. Drain it before scheduling another socket read.
                drain_ = profile_.pool != nullptr;
                established_ = true;
                co_return true;
            }
            if (op == NX_FINISH && inbound && (profile_.api->capabilities & NX_LOCAL_SERVICE)) {
                finished_ = established_ = true;
                co_return true;
            }
            if (op == NX_WAIT) {
                if (!count || !until || count > std::numeric_limits<std::uint32_t>::max()) co_return false;
                auto now = std::chrono::steady_clock::now();
                auto pause = std::chrono::milliseconds(count);
                if (pause >= *until - now) co_return false;
                if (!wait_stop_) wait_stop_.emplace();
                std::stop_callback cancel_wait(parent, [this]() noexcept { wait_stop_->request_stop(); });
                auto [ec] = co_await net::OperationToken(corosio::delay(pause), *wait_stop_);
                if (ec || wait_stop_->stop_requested()) co_return false;
                continue;
            }
            if (op != NX_WRITE || !count || count > capacity) co_return false;
            if (!co_await raw_.send(Input{buffer.get(), count}, until)) co_return false;
        }
    }
}
