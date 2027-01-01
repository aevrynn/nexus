module;
#include "../../../include/nexus/protocol_quic_profile.h"
export module relay.quic_application_routes;
import std;
import capy;
import corosio;
import relay;
import relay.session_quota;
import relay.principal_limits;
import relay.quic_application_gateway;
import relay.quic_application_channel;
import quic.cid_registry;
import net.udp_socket;

export namespace relay::quic_app {
    struct TrafficLabels {
        TrafficProtocol tcp = TrafficProtocol::plugin;
        TrafficProtocol udp = TrafficProtocol::plugin_udp;
    };

    struct DriverRef {
        void* context;
        void (*signal)(void*, quic::SessionHandle, bool) noexcept;
        capy::async_event& event;
        quic::SessionHandle id;
        auto changed(this DriverRef const& self) noexcept -> capy::async_event& { return self.event; }
        auto notify(this DriverRef const& self, bool dispatch = false) noexcept -> void {
            self.signal(self.context, self.id, dispatch);
        }
    };

    // The physical owner holds this object through every child completion.
    // Application callbacks only enqueue work, never start a routing task
    // while the native packet parser still borrows the connection.
    class Peer {
        struct Datagrams;
        Server& server_;
        Binding const& binding_;
        TrafficLabels labels_;
        SessionQuota::Lease quota_;
        std::optional<SessionQuota::Lease> principal_;
        net::UdpEndpoint source_{};
        DriverRef driver_;
        std::string name_;
        std::unique_ptr<Datagrams> udp_;
        std::stop_source stop_;
        std::size_t children_{};
        std::size_t& unauthenticated_;
        bool counted_ = false, stopping_ = false;
        Gateway* gateway_{};

        auto release_admission() noexcept -> void;
        auto admit(std::string_view) noexcept -> bool;
        auto open(Flow) -> bool;
        auto deliver(Flow, Destination const&, Bytes) -> int;
        auto close(Flow) noexcept -> void;
        auto serve(Handle) -> capy::task<>;
        auto complete(Handle, bool) noexcept -> void;
    public:
        Peer(Server&, Binding const&, TrafficLabels, SessionQuota::Lease, corosio::endpoint, DriverRef, std::size_t&);
        Peer(Peer const&) = delete;
        auto operator=(Peer const&) -> Peer& = delete;
        ~Peer();
        auto routes() noexcept -> Routes;
        auto attach(Gateway& gateway) noexcept -> void {
            gateway_ = &gateway;
            counted_ = true;
            ++unauthenticated_;
        }
        auto stop() noexcept -> void;
        auto dispatch() -> void;
        auto maintain(Clock::time_point) noexcept -> void;
        [[nodiscard]] auto drained() const noexcept -> bool;
    };
}
