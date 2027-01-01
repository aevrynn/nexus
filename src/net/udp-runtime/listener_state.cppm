// One dispatcher per serialized packet association owner in this generation.
export module net.udp_runtime.listener_state;
import std;
import containers.flat_hash_map;
import platform.socket_options;
import rules;
import net.udp_flow_dispatch;

export namespace net::udp_flow::detail {
    class UdpListenerState {
        friend class UdpListenerRegistry;
        UdpServerSessions const* owner_;
        UdpDispatcher dispatcher_;
        bool attached_ = false;
        std::optional<std::size_t> static_group_;
        UdpListenerState(rules::RouteProgram policy, platform::SocketBinding const& binding, UdpListenerReplay replay)
            : owner_(replay.sessions.get()), dispatcher_(std::move(policy), 0, 0, 0, 4 * 1024 * 1024, &binding, std::move(replay)) {}
    public:
        ~UdpListenerState() { if (attached_) std::terminate(); }
        UdpListenerState(UdpListenerState const&) = delete;
        auto operator=(UdpListenerState const&) -> UdpListenerState& = delete;
        [[nodiscard]] auto dispatcher() noexcept -> UdpDispatcher& { return dispatcher_; }
        [[nodiscard]] auto static_group() const noexcept -> std::optional<std::size_t> { return static_group_; }
        auto set_static_group(std::size_t index) noexcept -> void { static_group_ = index; }
        [[nodiscard]] auto attached() const noexcept -> bool { return attached_; }
        auto set_attached(bool value) noexcept -> void { attached_ = value; }
    };

    // The ingress already deduplicates credentials across generations. Index the
    // resulting owners directly and avoid retaining a second copy of each key.
    class UdpListenerRegistry {
        containers::FlatHashMap<UdpServerSessions const*, std::unique_ptr<UdpListenerState>> states_;
    public:
        [[nodiscard]] auto acquire(rules::RouteProgram const& policy, platform::SocketBinding const& binding,
            UdpListenerReplay replay) -> UdpListenerState* {
            auto* owner = replay.sessions.get();
            if (!owner) return nullptr;
            if (auto it = states_.find(owner); it != states_.end()) return it->second.get();
            auto state = std::unique_ptr<UdpListenerState>(new UdpListenerState(policy, binding, std::move(replay)));
            auto* ptr = state.get();
            states_.emplace(owner, std::move(state));
            return ptr;
        }
        auto release(UdpListenerState& state) noexcept -> void {
            if (!state.attached() && !state.static_group()) states_.erase(state.owner_);
        }
    };
}
