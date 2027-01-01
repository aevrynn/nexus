module;
#include "../../../include/nexus/protocol_mesh.h"
module relay;
import std;
import corosio;
import relay.session_quota;
import tls.fingerprint;
import tls.profiles;
import quic.transport_options;
import :mesh_quic;
import :plugin_quic;
import :plugin_tcp;

namespace relay {
    struct plugin::MeshQuicConnection::State {
        tls::ShapedClientProfile profile;
        plugin::quic_host::Session session;
        bool busy=false;
        State(tls::ShapedClientProfile config,SessionQuota::Lease lease,corosio::endpoint local,
              corosio::endpoint peer,nx_quic_event event,void* context,std::size_t bytes)
            : profile(std::move(config)),session(std::move(lease),local,peer,event,context,bytes) {}
    };
    plugin::MeshQuicConnection::MeshQuicConnection(std::unique_ptr<State> state) noexcept
        : state_(std::move(state)) {}
    plugin::MeshQuicConnection::~MeshQuicConnection()=default;

    auto plugin::MeshQuicConnection::create(tls::ClientProfile profile,nx_socket_address const& local,
        nx_socket_address const& peer,std::uint32_t handshake_ms,nx_quic_event event,void* context)
        -> std::unique_ptr<MeshQuicConnection> {
        if (!local.port || !peer.port || !handshake_ms || !event || local.ip.family!=peer.ip.family)
            return {};
        auto source=plugin::tcp::endpoint(local);
        auto target=plugin::tcp::endpoint(peer);
        if (!source || !target) return {};
        auto options=plugin::quic_host::Registry::options(quic::CongestionControl::cubic,handshake_ms);
        auto shaped=tls::ShapedClientProfile::create(std::move(profile),tls::Fingerprint::native);
        if (!shaped || !options.valid()) return {};
        static SessionQuota quota(256);
        auto lease=quota.try_acquire();
        if (!lease) return {};
        auto state=std::make_unique<State>(std::move(*shaped),std::move(*lease),*source,*target,event,context,
                                           options.native_bytes);
        if (!state->session.start(state->profile,options)) return {};
        return std::unique_ptr<MeshQuicConnection>(new MeshQuicConnection(std::move(state)));
    }
    auto plugin::MeshQuicConnection::step(std::span<nx_quic_op> ops,std::uint32_t& delay_ms) noexcept -> bool {
        auto& state=*state_;
        if (state.busy || state.session.failed || state.session.closing) return false;
        state.busy=true;
        try { state.session.failed=!state.session.step(ops,delay_ms); }
        catch (...) { state.session.failed=true; }
        state.busy=false;
        return !state.session.failed;
    }
}
