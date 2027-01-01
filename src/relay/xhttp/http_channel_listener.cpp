module;
#include "../../../include/nexus/protocol_plugin.h"
module relay;
import std;
import config;
import relay.plugin;
import relay.module_loader;
import :stream_admission;
import :relay_pool;
import containers.flat_hash_set;
import proxy.v5;
import crypto;
import http.connect;
import http.header;
import http2.driver;
import http2.server_streams;
import http2.client_types;
import http2.headers;
import quic.transport_options;
import quic.h3_datagram_session;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.native_memory;
import quic.retry_admission;
import quic.retry_token;
import quic.tls_server;
import net.datagram_driver;
import tls.profiles;
import tls.server_credential;
import tls.ech_server;
import nghttp3;
import ngtcp2;
import memory.budget;
import net.socket_stream;
import net.unified_stream;
import reality.server_profile;
import reality.server_probe;
import reality.fallback;
import rules;
import socks5;
import tls.byte_stream;
import tls.corosio_application;
import tls.corosio_server_handshake;
import xhttp.client;
import xhttp.config;
import xhttp.server;
import xhttp.wire;
import relay.stream_relay;
import capy;
import corosio;
import :xhttp_http1;
import :reality_tcp_server;
import :xhttp_inbound_types;
import :xhttp_http1_ingress;
import :xhttp_http2_server;
import :xhttp_http3_listener;

namespace relay {
    namespace http_channel {
        auto serve(Session& session,corosio::io_context& context,rules::RouteProgram const& policy,
            InboundProfile& profile) -> capy::task<> {
            struct Done {
                Session& session;
                ~Done(){session.close();session.done=true;}
            } done{session};
            std::optional<tls::detail::ApplicationConnection<Socket>> connection;
            Socket socket;
            socket.bind(session.client);
            Lower lower(socket);
            if (profile.secure) {
                auto limit=session.started+std::chrono::seconds(10);
                std::string negotiated;
                auto accepted = co_await admission::establish(session, context, socket,
                                                               profile.stream, limit, negotiated);
                if (!accepted || session.closed) co_return;
                connection.emplace(socket,std::move(accepted->records),std::move(accepted->unread));
                if (!accepted->release_unread_reservation()) co_return;
                lower.attach(*connection);
            }
            if (profile.transport.endpoint.version==xhttp::HttpVersion::http1) {
                co_await process(session,context,policy,profile,lower);
                co_return;
            }
            http2::ClientLimits limits;
            limits.header_bytes=http::max_header_bytes;
            auto native=H2Session::create(limits);
            if (!native) co_return;
            H2Driver driver(lower,std::move(*native));
            RelaySlots slots;
            session.relaying=true;
            StreamTasks tasks;
            auto run=[&]() -> capy::task<capy::results<>> {
                auto result=co_await driver.run();
                session.close();
                co_return result;
            };
            auto accept_loop=[&]() -> capy::task<capy::results<>> {
                while (!session.closed) {
                    auto accepted=driver.protocol().accept();
                    if (!accepted) {
                        if (!co_await driver.wait_change()) break;
                        continue;
                    }
                    try {
                        tasks.start(context, run_h2_request(session, context, policy, profile, driver, slots, *accepted),
                                    session.stop.get_token());
                    } catch (...) {
                        driver.protocol().release(*accepted,true);
                        driver.wake();
                    }
                }
                co_return capy::results<>{};
            };
            try {(void)co_await capy::when_all(run(),accept_loop());}
            catch (...) {driver.cancel();}
            session.close();
            driver.cancel();
            if (tasks.active()) co_await tasks.drain();
        }
    }

    static auto load_http_channel(plugin::Handle filter, config::StreamInbound const& cfg,
                                  InboundTlsRuntime const& tls_rt, TrafficProtocol tcp, TrafficProtocol udp, bool preflight)
        -> std::expected<std::unique_ptr<http_channel::InboundProfile>, std::string> {
        if (!cfg.http_channel || !filter) return std::unexpected("missing HTTP channel profile");
        auto const& transport = *cfg.http_channel;
        auto carrier = module_descriptor(transport.module, NX_TRANSPORT);
        if (!carrier) return std::unexpected(std::move(carrier.error()));
        auto* wire = xhttp::wire(*carrier);
        if (!wire) return std::unexpected("missing HTTP channel extension");
        if (transport.endpoint.version == xhttp::HttpVersion::http3 &&
            (cfg.reality || !tls_rt.ech_key_file.empty() ||
             (!tls_rt.atomic_credential && cfg.certificate_provider.empty() && cfg.certificate_file.empty())))
            return std::unexpected("HTTP/3 channel requires a standard TLS credential without ECH");
        if (cfg.multiplex && cfg.multiplex->enabled)
            return std::unexpected("HTTP channel cannot use nested multiplexing");
        auto channel = http_channel::prepare(*wire, transport, true, cfg.reality.has_value());
        if (!channel) return std::unexpected(std::move(channel.error()));
        auto profile = std::make_unique<http_channel::InboundProfile>();
        profile->wire = wire;
        profile->transport = std::move(*channel);
        auto const& limits = profile->transport.limits;
        profile->budget = std::make_shared<memory::Budget>(limits.buffer_bytes + 128u * limits.buffered_posts);
        auto& stream = profile->stream;
        stream.policy.filter = std::move(filter);
        stream.tcp = tcp;
        stream.udp = udp;
        if (auto result = admission::load_security(stream, cfg, tls_rt, preflight); !result)
            return std::unexpected(std::move(result.error()));
        profile->secure = stream.reality || stream.credential || stream.atomic_credential;
        auto version = transport.endpoint.version;
        auto required = version == xhttp::HttpVersion::http3 ? "h3" :
                        version == xhttp::HttpVersion::http2 ? "h2" : "http/1.1";
        if (!tls_rt.alpn.empty() && (tls_rt.alpn.size() != 1 || tls_rt.alpn.front() != required))
            return std::unexpected("HTTP channel listener ALPN does not match the HTTP version");
        if (version != xhttp::HttpVersion::http1 || !tls_rt.alpn.empty()) stream.policy.required = required;
        return profile;
    }

    auto make_http_channel_inbound(plugin::Handle filter, config::StreamInbound const& cfg,
                                   InboundTlsRuntime const& tls_rt, TrafficProtocol tcp, TrafficProtocol udp, bool preflight)
        -> std::expected<InboundFactory, std::string> {
        auto profile = load_http_channel(std::move(filter), cfg, tls_rt, tcp, udp, preflight);
        if (!profile) return std::unexpected(std::move(profile.error()));
        if (preflight) return InboundFactory{};
        return InboundFactory{[profile = std::move(*profile)](Session& session, corosio::io_context& context,
                                                               rules::RouteProgram const& policy) {
            return http_channel::serve(session, context, policy, *profile);
        }};
    }

    auto make_http_channel_h3(Server& server, plugin::Handle filter,
                              config::StreamInbound const& cfg, InboundTlsRuntime const& tls_rt, TrafficProtocol tcp, TrafficProtocol udp)
        -> std::expected<std::shared_ptr<HttpChannelListener>, std::string> {
        auto profile = load_http_channel(std::move(filter), cfg, tls_rt, tcp, udp, false);
        if (!profile) return std::unexpected(std::move(profile.error()));
        auto& stream = (*profile)->stream;
        if (!stream.credential && !stream.atomic_credential)
            return std::unexpected("HTTP/3 channel requires a server credential");
        return std::make_shared<HttpChannelListener>(server, std::move(*profile),
            std::move(stream.credential), std::move(stream.atomic_credential));
    }

    auto Server::start_xhttp3(io::endpoint endpoint) -> std::expected<std::uint16_t, std::error_code> {
        if (!xhttp3_inbound || admission)
            return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
        if (auto active = activate_context(); !active) { stop(); return std::unexpected(active.error()); }
        try {
            if (auto fresh = xhttp3_inbound->restart_owner()) xhttp3_inbound = std::move(fresh);
            auto bound = xhttp3_inbound->start(endpoint);
            if (!bound) { stop(); return std::unexpected(bound.error()); }
            bound_listener = *bound;
            inbound_type = Inbound::admission;
            accepting = true;
            running = true;
            return bound->port();
        } catch (...) {
            stop();
            throw;
        }
    }
    auto Server::drain_xhttp3() noexcept -> void { if (xhttp3_inbound) xhttp3_inbound->drain(); }
    auto Server::stop_xhttp3() noexcept -> void { if (xhttp3_inbound) xhttp3_inbound->stop(); }
    auto Server::xhttp3_drained() const noexcept -> bool { return !xhttp3_inbound || xhttp3_inbound->drained(); }
}
