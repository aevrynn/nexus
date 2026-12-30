module relay;
import std;
import capy;
import corosio;
import rules;
import grpc.headers;
import grpc.session;
import grpc.stream;
import grpc.multiplex;
import grpc.multiplex_channel;
import grpc.connection;
import tls.byte_stream;
import tls.corosio_application;
import trojan;
import trojan.stream;
import :grpc_pool;
import :transport_helpers;
import :trojan_inbound_common;

namespace relay::trojan_in {
    namespace {
        using GrpcLower = tls::detail::ByteStream<corosio::tcp_socket>;
        using GrpcChannel = grpc::MultiplexChannel<GrpcLower, grpc::detail::ByteStreamReadPolicy>;
        struct GrpcSlots { bool primary = true; };

        auto serve_trojan_rpc(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
            TrojanInboundProfile const& profile, GrpcChannel& channel, grpc::RpcTicket ticket, GrpcSlots& slots)
            -> capy::task<> {
            GrpcChannel::Stream rpc(channel, ticket);
            try {
                struct Primary { GrpcSlots& s; bool borrowed = false; ~Primary() { if (borrowed) s.primary = true; } } primary{slots};
                std::optional<SessionQuota::Lease> lease;
                if (session.quota) {
                    if (slots.primary) { slots.primary = false; primary.borrowed = true; }
                    else { lease = session.quota->try_acquire(); if (!lease) { rpc.cancel(); co_return; } }
                }
                transport_detail::GrpcByteStream<GrpcChannel::Stream> adapted{rpc, &session};
                Session child(context);
                child.quota = std::move(lease);
                init_multiplexed_child(child, session, Clock::now() + std::chrono::seconds(10));
                if (!child.admit_principal_child(session)) { rpc.cancel(); co_return; }
                struct Close { Session& child; ~Close() { child.close(); } } close{child};
                std::stop_callback sc(session.stop.get_token(), [&]() noexcept { child.close(); rpc.cancel(); });
                std::stop_callback sc_child(child.stop.get_token(), [&]() noexcept { rpc.cancel(); });
                trojan::detail::Inbound<corosio::tcp_socket, decltype(adapted)&> in(adapted, profile.users);
                auto accepted = co_await in.read_request(child.handshake_deadline);
                if (!accepted || child.closed) co_return;
                auto erased = trojan_in::TrojanInboundRef::from(in);
                co_await serve_trojan_stream(child, context, policy, profile, erased, child.handshake_deadline, *accepted);
            } catch (std::bad_alloc const&) {
                rpc.cancel({grpc::Error::allocation});
            } catch (...) {
                rpc.cancel({grpc::Error::canceled});
            }
            rpc.cancel();
        }
    }

    auto serve_trojan_grpc(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        TrojanInboundProfile const& profile, tls::detail::ApplicationConnection<corosio::tcp_socket>& connection)
        -> capy::task<> {
        GrpcLower lower(connection);
        auto proto = grpc::MultiplexSession::create(
            grpc::Role::server, profile.grpc->request, grpc::ResponsePolicy::standard, profile.grpc->limits);
        if (!proto) co_return;
        GrpcChannel channel(lower, std::move(*proto));
        session.relaying = true; session.touched = Clock::now();
        GrpcSlots slots;
        co_await grpc_pool::drive_server_channel(session, context, channel, [&](grpc::RpcTicket ticket) {
            return serve_trojan_rpc(session, context, policy, profile, channel, ticket, slots);
        });
    }
}
