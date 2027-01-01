// The TUN pump owns the NAT table. Protect waits run on its routing executor,
// but completion and replay use the next pump timestamp, like ordinary sends.
export module cli.tun_udp_direct;
import std;
import capy;
import corosio;
import config;
import cli.tun_udp_quic;
import net.udp_dial;
import packet;
import relay;
import udp;
import udp.route;

export namespace cli::tun_enabled {
    struct TunUdpDirectOps {
        using Clock = std::chrono::steady_clock;
        struct Key {
            UdpQuicFlowKey tuple;
            auto operator<(Key const& other) const noexcept -> bool {
                auto fields = [](auto const& t) { return std::tie(t.ipv6, t.src_port, t.src_ip, t.dst_port, t.dst_ip); };
                return fields(tuple) < fields(other.tuple);
            }
        };
        // One contiguous payload allocation for an owned first batch. A single
        // datagram needs no offset storage, including an empty UDP payload.
        struct Batch {
            packet::Bytes payload;
            std::vector<std::size_t> ends;
            explicit Batch(std::span<UdpDatagramRef const> refs) {
                if (refs.size() > 1) {
                    ends.reserve(refs.size() - 1);
                    std::size_t total = 0;
                    for (auto const& ref : refs.first(refs.size() - 1)) ends.push_back(total += ref.payload.size());
                    payload.reserve(total + refs.back().payload.size());
                }
                for (auto const& ref : refs) payload.insert(payload.end(), ref.payload.begin(), ref.payload.end());
            }
        };
        struct Deferred {
            udp::FlowId id;
            bool ipv6, fragmented;
            packet::Bytes wire;
        };
        struct Pending {
            udp::FlowId id;
            std::uint64_t token;
            std::size_t bytes = 0;
            std::list<Deferred> queued{};
            CachedUdpRoute staged{};
            bool sent = false;
        };
        struct State {
            std::map<Key, Pending> waiting;
            std::list<Deferred> ready;
            std::vector<std::pair<Key, udp::FlowId>> completed;
        };

        // The bridge serializes sends per NAT mapping, not per destination.
        static auto mapping(UdpQuicFlowKey key, config::UdpNatBehavior policy) noexcept -> Key {
            if (policy == config::UdpNatBehavior::endpoint_independent) key.dst_ip = {};
            if (policy != config::UdpNatBehavior::address_port_dependent) key.dst_port = 0;
            return {key};
        }

        template<class Host>
        static auto retire(Host& h, bool v6, udp::FlowId id) noexcept -> void {
            auto& flows = v6 ? h.udp6_direct : h.udp4_direct;
            if (auto it = flows.find(id); it != flows.end()) {
                h.events.unwatch_udp(it->second->socket.native_handles());
                it->second->socket.close();
                flows.erase(id);
            }
        }

        template<class Host>
        static auto live(Host& h, bool v6, udp::FlowId id) noexcept -> bool {
            return (v6 ? h.udp6_direct : h.udp4_direct).contains(id);
        }

        template<class Host>
        static auto defer(Host& h, UdpQuicFlowKey const& key, packet::Bytes& wire, bool fragmented) -> bool {
            auto& waiting = h.udp_protection.waiting;
            if (waiting.empty()) return false;
            auto it = waiting.find(mapping(key, h.cfg.udp_mapping));
            if (it == waiting.end() || !live(h, key.ipv6, it->second.id)) return false;
            auto& p = it->second;
            if (p.queued.size() < TunUdpQuicPending::kMaxPendingPackets &&
                wire.size() <= TunUdpQuicPending::kMaxPendingBytes - p.bytes) {
                p.bytes += wire.size();
                p.queued.push_back({p.id, key.ipv6, fragmented, std::move(wire)});
            }
            return true;
        }

        template<class Host>
        static auto receive(Host& h, bool& fragmented) -> std::expected<std::optional<packet::Bytes>, packet::DeviceError> {
            auto& ready = h.udp_protection.ready;
            while (!ready.empty()) {
                auto p = std::move(ready.front());
                ready.pop_front();
                if (!live(h, p.ipv6, p.id)) continue;
                fragmented = p.fragmented;
                return std::optional{std::move(p.wire)};
            }
            return h.udp_link.receive(packet::Side::second);
        }

        template<class Host>
        static auto send(Host& h, std::shared_ptr<typename Host::UdpDirectFlow> flow, net::UdpEndpoint target,
            Batch batch, Clock::time_point deadline) -> capy::task<bool> {
            struct Guard {
                Host& host;
                typename Host::UdpDirectFlow& flow;
            } guard{h, *flow};
            auto current = [](void* ptr) noexcept {
                auto& g = *static_cast<Guard*>(ptr);
                return !g.host.stop_flag.load(std::memory_order_acquire) &&
                    !(g.host.pending_control.load(std::memory_order_acquire) & Host::reset_udp) &&
                    !g.flow.traffic.close_requested();
            };
            bool sent = false;
            std::size_t begin = 0;
            for (std::size_t i = 0; i <= batch.ends.size(); ++i) {
                if (!current(&guard)) break;
                auto end = i == batch.ends.size() ? batch.payload.size() : batch.ends[i];
                auto bytes = std::span(batch.payload).subspan(begin, end - begin);
                begin = end;
                auto ok = flow->socket.needs_protection(target)
                    ? co_await flow->socket.send_protected(h.routing.executor_context(), target, bytes, deadline, current, &guard)
                    : flow->socket.send(target, bytes, deadline);
                if (ok) {
                    sent = true;
                    flow->traffic.count(true, bytes.size(), false);
                } else if (ok.error() == std::errc::operation_canceled) break;
            }
            co_return sent;
        }

        template<class Host>
        static auto start(Host& h, std::shared_ptr<typename Host::UdpDirectFlow> const& flow, udp::FlowId id,
            UdpQuicFlowKey const& tuple, net::UdpEndpoint target, std::span<UdpDatagramRef const> batch,
            UdpQuicObservation& observation, Clock::time_point deadline) -> void {
            auto key = mapping(tuple, h.cfg.udp_mapping);
            auto& state = h.udp_protection;
            auto& pending = state.waiting.insert_or_assign(key, Pending{id, batch.front().token}).first->second;
            // No borrowed observation, packet span or map iterator crosses a suspension.
            observation.remember(pending.staged);
            // Reserve before launch so the completion hook never allocates.
            auto needed = state.completed.size() + state.waiting.size();
            if (needed > state.completed.capacity())
                state.completed.reserve(std::max(needed, 2 * state.completed.capacity()));
            auto finish = [&h, &state, key, id](bool sent) noexcept {
                auto it = state.waiting.find(key);
                if (it == state.waiting.end() || it->second.id != id) return;
                it->second.sent = sent;
                state.completed.emplace_back(key, id);
                h.notify_tx();
            };
            capy::run_async(h.routing.executor_context().get_executor(), finish,
                [finish](std::exception_ptr) noexcept { finish(false); })(send(h, flow, target, Batch(batch), deadline));
        }

        template<class Host>
        static auto drain(Host& h, std::uint64_t now) -> void {
            auto& state = h.udp_protection;
            for (std::size_t i = 0; i < state.completed.size(); ++i) {
                auto const& [key, id] = state.completed[i];
                auto it = state.waiting.find(key);
                if (it == state.waiting.end() || it->second.id != id) continue;
                auto entry = state.waiting.extract(it);
                auto& p = entry.mapped();
                bool v6 = key.tuple.ipv6;
                if (!live(h, v6, id)) continue;
                auto complete = [&](auto& bridge) { return bridge->complete(id, p.token, p.sent, now).has_value(); };
                bool ok = v6 ? complete(h.udp6) : complete(h.udp4);
                auto& direct = v6 ? h.udp6_direct : h.udp4_direct;
                auto owner = direct.find(id);
                if (owner == direct.end()) continue;
                if (ok && p.sent) {
                    auto& flow = *owner->second;
                    for (auto& item : p.staged.quic) flow.cached_route.remember_quic(std::move(item), now);
                    h.events.watch_udp(flow.socket.native_handles(), {v6, false, id});
                }
                // Even after denial the next datagram may retry with a fresh socket.
                state.ready.splice(state.ready.end(), p.queued);
            }
            state.completed.clear();
        }
    };
}
