// Tunnel facade and factory declarations for proxy runtime.
module;
#include <proxy/proxy_macros.h>

export module relay:tunnel_facade;
import std;
import capy;
import corosio;
import config;
import relay.plugin;
import functional;
import proxy.v4;
import utility;
import net.connect_stage;
import net.datagram_frame;
import platform.socket_options;
import :types;

namespace relay {
    using TunnelConnectResult = net::ConnectResult;
    PRO_DEF_MEM_DISPATCH(TunnelConnectUntil, connect_until);
    PRO_DEF_MEM_DISPATCH(TunnelConnectDomainMember, connect_domain);
    struct TunnelConnectDomain : TunnelConnectDomainMember {
        using TunnelConnectDomainMember::operator();
        template<class T>
        requires (!requires(T& tunnel, std::string_view host, std::uint16_t port, Clock::time_point until) {
            tunnel.connect_domain(host, port, until);
        })
        static auto operator()(T&, std::string_view, std::uint16_t, Clock::time_point)
            -> capy::task<TunnelConnectResult> {
            co_return TunnelConnectResult::failed;
        }
    };
    PRO_DEF_MEM_DISPATCH(TunnelSend, send);
    PRO_DEF_MEM_DISPATCH(TunnelRead, read);
    PRO_DEF_MEM_DISPATCH(TunnelUpload, upload);
    PRO_DEF_MEM_DISPATCH(TunnelDownload, download);
    PRO_DEF_MEM_DISPATCH(TunnelCancel, cancel);
    PRO_DEF_MEM_DISPATCH(TunnelCloseOutput, close_output);
    PRO_DEF_MEM_DISPATCH(TunnelPacketTransport, packet_transport);
    PRO_DEF_MEM_DISPATCH(TunnelConnectPacketsMember, connect_packets);
    struct TunnelConnectPackets : TunnelConnectPacketsMember {
        using TunnelConnectPacketsMember::operator();
        template<class T>
        requires (!requires(T& tunnel, net::ProxyAddress const& peer, Clock::time_point until) {
            tunnel.connect_packets(peer, until);
        })
        static auto operator()(T& tunnel, net::ProxyAddress const&, Clock::time_point until)
            -> decltype(tunnel.connect_packets(until)) {
            return tunnel.connect_packets(until);
        }
    };
    struct TunnelFacade : pro::facade_builder
        ::add_convention<TunnelPacketTransport, net::PacketTransport() const noexcept>
        ::add_convention<TunnelConnectPackets, capy::task<TunnelConnectResult>(Clock::time_point),
            capy::task<TunnelConnectResult>(net::ProxyAddress const&, Clock::time_point)>
        ::add_convention<TunnelConnectUntil, capy::task<TunnelConnectResult>(io::endpoint, Clock::time_point)>
        ::add_convention<TunnelConnectDomain, capy::task<TunnelConnectResult>(std::string_view, std::uint16_t, Clock::time_point)>
        ::add_convention<TunnelSend, capy::task<bool>(std::span<std::uint8_t const>)>
        ::add_convention<TunnelRead, capy::task<std::expected<std::size_t, std::string>>(std::span<std::uint8_t>)>
        ::add_convention<TunnelUpload, capy::task<bool>()>
        ::add_convention<TunnelDownload, capy::task<bool>()>
        ::add_convention<TunnelCloseOutput, capy::task<bool>()>
        ::add_convention<TunnelCancel, void() noexcept>::build {};

    struct ProxyLowerStream {
        pro::proxy<TunnelFacade>& tunnel;
        auto read(std::span<std::uint8_t> bytes) { return tunnel->read(bytes); }
        auto send(std::span<std::uint8_t const> bytes) { return tunnel->send(bytes); }
        auto close_output() { return tunnel->close_output(); }
        auto cancel() noexcept -> void { tunnel->cancel(); }
    };

    struct PinnedEgress {
        struct State {
            std::string bind_interface;
            std::uint32_t interface_index = 0;
            bool network_namespace = false;
            bool routing_mark_only = false;
        };
        utility::IndirectOptional<State> state;
        [[nodiscard]] auto pinned() const noexcept -> bool { return static_cast<bool>(state); }
        [[nodiscard]] auto interface_name() const noexcept -> std::string_view {
            return state ? std::string_view(state->bind_interface) : std::string_view{};
        }
        [[nodiscard]] auto interface_index() const noexcept -> std::uint32_t {
            return state ? state->interface_index : 0;
        }
        [[nodiscard]] auto network_namespace() const noexcept -> bool {
            return state && state->network_namespace;
        }
        [[nodiscard]] auto routing_mark_only() const noexcept -> bool {
            return state && state->routing_mark_only;
        }
        [[nodiscard]] static auto from(platform::SocketBinding const& b) -> PinnedEgress {
            auto name = b.interface_name();
            bool ns = !b.network_namespace.empty();
            bool mark_only = !b.auto_detect_interface && b.routing_mark.value_or(0) != 0 && name.empty() && b.interface_index == 0;
            if (name.empty() && b.interface_index == 0 && !ns && !mark_only) return {};
            PinnedEgress out;
            out.state.emplace(State{std::string(name), b.interface_index, ns, mark_only});
            return out;
        }
    };
    // Heap-boxed optional move-only callable (8 bytes when unassigned) so
    // cold lifecycle/probe hooks do not inflate stateless outbound factories.
    template<class Sig>
    class IndirectMoveOnlyFunction {
        using Fn = functional::move_only_function<Sig>;
        std::unique_ptr<Fn> fn_{};
    public:
        constexpr IndirectMoveOnlyFunction() noexcept = default;
        constexpr IndirectMoveOnlyFunction(std::nullptr_t) noexcept {}
        IndirectMoveOnlyFunction(IndirectMoveOnlyFunction&&) noexcept = default;
        auto operator=(IndirectMoveOnlyFunction&&) noexcept -> IndirectMoveOnlyFunction& = default;
        auto operator=(std::nullptr_t) noexcept -> IndirectMoveOnlyFunction& { fn_.reset(); return *this; }
        template<class F>
            requires (!std::same_as<std::remove_cvref_t<F>, IndirectMoveOnlyFunction>) && std::constructible_from<Fn, F>
        IndirectMoveOnlyFunction(F&& f) {
            Fn wrapped(std::forward<F>(f));
            if (wrapped) fn_ = std::make_unique<Fn>(std::move(wrapped));
        }
        template<class F>
            requires (!std::same_as<std::remove_cvref_t<F>, IndirectMoveOnlyFunction>) && std::constructible_from<Fn, F>
        auto operator=(F&& f) -> IndirectMoveOnlyFunction& {
            Fn wrapped(std::forward<F>(f));
            if (wrapped) fn_ = std::make_unique<Fn>(std::move(wrapped));
            else fn_.reset();
            return *this;
        }
        [[nodiscard]] explicit operator bool() const noexcept { return static_cast<bool>(fn_); }
        auto reset() noexcept -> void { fn_.reset(); }
        template<class... Args>
            requires std::invocable<Fn const&, Args...>
        auto operator()(Args&&... args) const noexcept(std::is_nothrow_invocable_v<Fn const&, Args...>) -> decltype(auto) {
            return (*fn_)(std::forward<Args>(args)...);
        }
    };
    enum class ReclaimReason : std::uint8_t { memory, network };
    struct TunnelFactory {
        functional::move_only_function<pro::proxy<TunnelFacade>(Session&, io::io_context&, bool, TcpSocketOptions const*) const> create;
        std::uint32_t timeout_ms;
        // Both constructors borrow the immutable profile owned by create.
        functional::move_only_function<pro::proxy<TunnelFacade>(Session&, io::io_context&, TunnelFactory const&, bool) const> through;
        std::optional<std::size_t> detour;
        bool requires_direct_socket = false;
        bool self_detour = false;
        bool detour_direct = false;
        bool packet_dual_family = false;
        bool packet_fixed_peer = false;
        bool remote_domain_dial = false;
        IndirectMoveOnlyFunction<bool(OutboundContext const&, TunnelFactory const*, bool) const> start_context;
        IndirectMoveOnlyFunction<void(io::io_context&) const noexcept> stop_context, finish_context;
        IndirectMoveOnlyFunction<void(io::io_context&, ReclaimReason) const noexcept> reap_context;
        // Optional shutdown barrier for a consumer whose final packets use
        // a lower factory. Evaluated only while stopping, on this executor.
        IndirectMoveOnlyFunction<bool(io::io_context&) const noexcept> quiesced_context;
        // Optional explicit NIC pin for isolating this outbound from unrelated default-NIC resets.
        PinnedEgress pinned_egress{};
        // Optional native HTTP/transport probe hook for datagram-only tunnels (e.g. MASQUE CONNECT-UDP).
        IndirectMoveOnlyFunction<capy::task<std::optional<std::uint16_t>>(
            Session&, io::io_context&, OutboundProbe const&, TunnelFactory const*) const> probe_outbound;
        plugin::Handle plugin_profile;
        // Notify the shared endpoint even when this executor has no local
        // flow. Views may share a control plane across several executors.
        IndirectMoveOnlyFunction<void(std::uint64_t, std::uint64_t) const noexcept> network_change;
        // Only the terminal relay owns cancellation of the inbound socket.
        auto operator()(Session& session, io::io_context& context, bool relay_local = true) const -> pro::proxy<TunnelFacade>;
    };
    // Immutable compiled outbound factory table shareable across multiple
    // relay::Server listeners in the same generation without duplicating profiles.
    export class SharedOutbounds {
        friend class Server;
        std::vector<TunnelFactory> factories_;
        std::vector<EndpointMonitor> monitors_;
        std::optional<std::size_t> max_bootstrap_index_;
        std::optional<std::size_t> service_outbound_index_;
        std::uint64_t config_generation_ = 0;
        SharedOutbounds(std::vector<TunnelFactory> factories, std::optional<std::size_t> max_bootstrap_index,
            std::optional<std::size_t> service_outbound_index,
            std::uint64_t config_generation, std::vector<EndpointMonitor> monitors) noexcept
            : factories_(std::move(factories)), monitors_(std::move(monitors)), max_bootstrap_index_(max_bootstrap_index),
              service_outbound_index_(service_outbound_index), config_generation_(config_generation) {}
        [[nodiscard]] auto factories() const noexcept -> std::vector<TunnelFactory> const& { return factories_; }
    public:
        // Same lifetime as the factories. No process-global name registry
        // and no extra fields or dispatch in a tunnel or packet operation.
        [[nodiscard]] auto endpoint_monitors() const noexcept -> std::span<EndpointMonitor const> { return monitors_; }
        SharedOutbounds() = default;
        SharedOutbounds(SharedOutbounds const&) = delete;
        auto operator=(SharedOutbounds const&) -> SharedOutbounds& = delete;
        [[nodiscard]] auto config_generation() const noexcept -> std::uint64_t { return config_generation_; }
        [[nodiscard]] auto size() const noexcept -> std::size_t { return factories_.size(); }
        [[nodiscard]] auto empty() const noexcept -> bool { return factories_.empty(); }
        [[nodiscard]] auto max_bootstrap_index() const noexcept -> std::optional<std::size_t> { return max_bootstrap_index_; }
        [[nodiscard]] auto service_outbound_index() const noexcept -> std::optional<std::size_t> {
            return service_outbound_index_;
        }
    };
    export enum class PacketConnectResult { connected, retryable, failed, timeout };
    // A packet transport borrows its routing session and factory. Cancel and
    // drain its read/write tasks before destroying the transport or session.
}
