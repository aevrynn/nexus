// Private accounting state for one authenticated SS-2022 UDP key owner.
export module ss_udp.listener_traffic;
import std;
import containers.flat_hash_map;
import containers.swiss_group;
import net.udp_socket;
import relay;
import shadowsocks.udp_dispatch;

export namespace shadowsocks::detail {
    class UdpListenerTraffic {
        struct FlowKey {
            UdpServerSessions const* owner = nullptr;
            std::uint64_t generation = 0;
            auto operator==(FlowKey const&) const noexcept -> bool = default;
        };
        struct FlowKeyHash {
            using is_avalanching = void;
            [[nodiscard]] auto operator()(FlowKey const& k) const noexcept -> std::size_t {
                return static_cast<std::size_t>(
                    containers::fast_hash_u64(reinterpret_cast<std::uintptr_t>(k.owner) ^
                                              containers::fast_hash_u64(k.generation)));
            }
        };
        struct Flow {
            UdpSessionHandle handle;
            relay::TrafficRegistration traffic;
        };
        std::span<relay::Server* const> listeners_;
        containers::FlatHashMap<FlowKey, Flow, FlowKeyHash> flows_;
        std::size_t capacity_=0;
        UdpDispatcher& dispatcher_;
        std::shared_ptr<relay::ShadowsocksDynamicUser> dynamic_user_;

        static auto key_of(UdpSessionHandle handle) noexcept -> FlowKey {
            return {handle.owner, handle.generation};
        }
        auto admit(UdpSessionHandle handle, UdpPeer peer) noexcept -> void {
            auto* listener = peer.ingress < listeners_.size() ? listeners_[peer.ingress] : nullptr;
            auto const key = key_of(handle);
            if ((!listener && !dynamic_user_) || flows_.contains(key)) return;
            if (capacity_ > 0 && flows_.size() >= capacity_) prune();
            if (capacity_ > 0 && flows_.size() >= capacity_) return;
            relay::TrafficRegistration traffic;
            if (listener) traffic = listener->track_traffic(relay::TrafficProtocol::shadowsocks_udp,
                relay::ConnectPath::datagrams, net::UdpEndpoint{peer.family, peer.address, peer.port}, 0, true);
            try {
                flows_.try_emplace(key, Flow{handle, std::move(traffic)});
            } catch (...) {
                return;
            }
            if (dynamic_user_) dynamic_user_->udp_sessions.fetch_add(1, std::memory_order_relaxed);
        }
        auto deliver(UdpSessionHandle handle, bool upstream, std::size_t bytes, std::size_t outbound) noexcept -> void {
            if (auto it = flows_.find(key_of(handle)); it != flows_.end())
                it->second.traffic.count(upstream, bytes, outbound != 0, outbound);
            if (dynamic_user_) dynamic_user_->record_datagram(upstream, bytes);
        }
    public:
        UdpListenerTraffic(UdpDispatcher& dispatcher, std::span<relay::Server* const> listeners, std::size_t capacity,
            std::shared_ptr<relay::ShadowsocksDynamicUser> dynamic_user = {})
            : listeners_(listeners), capacity_(capacity), dispatcher_(dispatcher), dynamic_user_(std::move(dynamic_user)) {
            flows_.reserve(std::min<std::size_t>(capacity ? capacity : 16, 64));
            dispatcher_.observe_traffic({this,
                [](void* self, UdpSessionHandle handle, UdpPeer peer) noexcept {
                    static_cast<UdpListenerTraffic*>(self)->admit(handle, peer);
                },
                [](void* self, UdpSessionHandle handle, bool upstream, std::size_t bytes, std::size_t outbound) noexcept {
                    static_cast<UdpListenerTraffic*>(self)->deliver(handle, upstream, bytes, outbound);
                }});
        }
        ~UdpListenerTraffic() {
            dispatcher_.observe_traffic({});
            if (dynamic_user_ && !flows_.empty())
                dynamic_user_->udp_sessions.fetch_sub(static_cast<std::uint32_t>(flows_.size()), std::memory_order_relaxed);
        }
        auto maintain(std::chrono::steady_clock::time_point now) noexcept -> void {
            bool kick = dynamic_user_ && !dynamic_user_->admits();
            for (auto& [key, flow] : flows_) if (kick || flow.traffic.close_requested())
                (void)dispatcher_.retire(flow.handle, now);
            prune();
        }
        auto prune() noexcept -> void {
            auto n = containers::erase_if(flows_, [&](auto const& kv) { return !dispatcher_.current(kv.second.handle); });
            if (dynamic_user_ && n > 0)
                dynamic_user_->udp_sessions.fetch_sub(static_cast<std::uint32_t>(n), std::memory_order_relaxed);
        }
    };
}
