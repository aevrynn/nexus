module relay;
import std;
import net.connect_stage;
import proxy.v4;
import rules;
import relay.plugin;
import capy;
import corosio;

namespace relay {
    auto TunnelFactory::operator()(Session& session,corosio::io_context& context,bool relay_local) const -> pro::proxy<TunnelFacade> {
        // Host-routed plugin dials must not select their own factory, even
        // through a detour. Detour cycles are rejected when the graph is built.
        if (session.extras && session.extras->originating_plugin) {
            auto const* selected = this;
            for (;;) {
                auto const& profile = selected->plugin_profile;
                if (profile && (profile->parent ? profile->parent.get() : profile.get()) ==
                        session.extras->originating_plugin) return {};
                if (!selected->detour) break;
                if (!session.tunnel_factories || *selected->detour >= session.tunnel_factories->size()) return {};
                selected = &(*session.tunnel_factories)[*selected->detour];
            }
        }
        if (requires_direct_socket && (detour || detour_direct)) return {};
        if (!detour) return create(session,context,relay_local,detour_direct ? session.direct_tcp_options : nullptr);
        if (!through || !session.tunnel_factories || *detour>=session.tunnel_factories->size()) return {};
        if (timeout_ms>10000)
            session.handshake_deadline=std::max(session.handshake_deadline,session.started+std::chrono::milliseconds(timeout_ms)+std::chrono::seconds(1));
        return through(session,context,(*session.tunnel_factories)[*detour],relay_local);
    }

    auto LowerConnector::connect(Session& session, Clock::time_point deadline, Candidates& candidates,
                                 io::endpoint const* fixed) -> capy::task<TunnelConnectResult> {
        if (!factory) co_return tunnel ? TunnelConnectResult::connected : TunnelConnectResult::failed;
        if (session.closed || dns.canceled) co_return TunnelConnectResult::failed;
        if (Clock::now()>=deadline) co_return TunnelConnectResult::timeout;
        // A numeric host is a single candidate. Never submit it again after
        // an upper-layer handshake has exhausted the lower connection.
        if (fixed && !bootstrap) {
            if (candidates.resolved || !valid_bootstrap_endpoint(session, *fixed)) co_return TunnelConnectResult::retryable;
            candidates.resolved = true;
        } else if (!candidates.resolved) {
            session.connect_stage=net::ConnectStage::bootstrap;
            candidates.resolved=true;
            auto answer=bootstrap ? co_await resolve_bootstrap_owned(session,*context,dns,*bootstrap,std::string(host),port,deadline)
                                  : co_await resolve_local_owned(session,*context,dns,std::string(host),port,deadline);
            if (session.closed || dns.canceled) co_return TunnelConnectResult::failed;
            if (!answer || answer->empty())
                co_return Clock::now()>=deadline ? TunnelConnectResult::timeout : TunnelConnectResult::retryable;
            candidates.endpoints=std::move(*answer);
        }
        auto endpoints = fixed && !bootstrap ? std::span(fixed, 1) : std::span<io::endpoint const>(candidates.endpoints);
        while (candidates.next < endpoints.size()) {
            auto endpoint = endpoints[candidates.next++];
            if (!valid_destination(endpoint)) continue;
            if (Clock::now()>=deadline) co_return TunnelConnectResult::timeout;
            tunnel=(*factory)(session,*context,false);
            if (!tunnel) co_return TunnelConnectResult::failed;
            auto connected=co_await tunnel->connect_until(endpoint,deadline);
            if (session.closed || dns.canceled) co_return TunnelConnectResult::failed;
            if (connected==TunnelConnectResult::connected) co_return connected;
            tunnel->cancel(); tunnel={};
            // Retryable already exhausted the lower node's bootstrap/socket
            // candidates. Other addresses of this node cannot repair it.
            co_return connected;
        }
        co_return TunnelConnectResult::retryable;
    }

    auto Server::set_outbound_detours(std::span<OutboundDetour const> detours) -> std::expected<void,std::string> {
        if (!can_mutate_outbounds())
            return std::unexpected("stop the server before changing outbound detours");
        if (detours.size()>outbounds.size()) return std::unexpected("too many outbound detours");
        std::vector<policy::DependencyEdge> edges;
        edges.reserve(detours.size());
        std::vector<bool> seen(detours.empty() ? 0 : outbounds.size());
        for (auto [outbound,detour]:detours) {
            if (outbound<2 || outbound-2>=outbounds.size() || detour==1 || (detour>=2 && detour-2>=outbounds.size()))
                return std::unexpected("invalid outbound detour index");
            auto index=outbound-2;
            if (seen[index] || outbounds[index].requires_direct_socket ||
                (detour && !outbounds[index].through && !outbounds[index].self_detour))
                return std::unexpected("invalid or duplicate outbound detour, or socket settings on a layered node");
            seen[index]=true;
            if (detour) edges.push_back({index,detour-2});
        }
        if (!policy::validate_dependencies(outbounds.size(),edges)) return std::unexpected("outbound detour cycle");
        for (auto& factory:outbounds) { factory.detour.reset(); factory.detour_direct=false; }
        for (auto edge:edges) outbounds[edge.consumer].detour=edge.prerequisite;
        for (auto [outbound,detour]:detours) if (!detour) outbounds[outbound-2].detour_direct=true;
        return {};
    }

    auto Server::set_direct_tcp_options(TcpSocketOptions options) -> std::expected<void,std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing direct TCP options");
        if (!options.valid()) return std::unexpected("invalid direct TCP options");
        direct_tcp_options=options;
        return {};
    }

}
