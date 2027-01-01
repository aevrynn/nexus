module;
#include "../../../include/nexus/protocol_http.h"
module relay;
import std;
import relay.principal_limits;
import relay.session_quota;
import proxy.v4;
import config;
import :http_stream;
import :http_h2_connect;
import :http_h2_server;
import http.connect;
import http2.headers;
import http2.server_streams;
import socks5;
import tls.byte_stream;
import tls.server_credential;
import tls.profiles;
import quic.transport_options;
import rules;
import capy;
import corosio;
import :http_inbound_helpers;
import :http_modern_h1;
import :modern_h3_inbound;

namespace relay::http_modern_detail {
    namespace {
        auto default_port_authority(std::string_view authority, std::string_view scheme) -> std::string {
            if (authority.empty()) return {};
            auto parsed = http::parse_destination_authority(authority);
            if (parsed.status == http::ConnectStatus::accepted) return std::string(authority);
            std::uint16_t p = (scheme == "https") ? 443 : 80;
            if (authority.starts_with('[') && authority.ends_with(']'))
                return std::string(authority) + ":" + std::to_string(p);
            if (!authority.contains(':'))
                return std::string(authority) + ":" + std::to_string(p);
            return std::string(authority);
        }

        auto handle_h2_stream(Session& parent, corosio::io_context& context, rules::RouteProgram const& policy,
                              HttpModernProfile const& profile,
                              http_stream::H2ServerStream<tls::detail::ByteStream<corosio::tcp_socket>>& stream) -> capy::task<> {
            auto info = stream.inspect();
            if (!info || info->failure) co_return;
            http_stream::Input request(info->headers, 2, info->remote_end);
            auto forward = [&](std::optional<std::string_view> user, Clock::time_point until) -> capy::task<> {
                auto fail = [&](std::uint16_t status) -> capy::task<> {
                    http_stream::Output out(*profile.http);
                    out.response(status);
                    co_await http_inbound::finish_response(stream, out, until);
                };
                auto const& m = request.message;
                if (m.protocol.size) { co_await fail(501); co_return; }
                auto authority = default_port_authority(http_stream::view(m.authority), http_stream::view(m.scheme));
                auto dst = http_stream::parse_connect_authority(authority);
                if (!dst) { co_await fail(400); co_return; }
                auto lease = parent.quota ? parent.quota->try_acquire() : std::nullopt;
                if (parent.quota && !lease) { co_await fail(503); co_return; }
                Session child(context);
                child.quota = std::move(lease);
                init_multiplexed_child(child, parent, until);
                auto admitted = user ? child.admit_principal(*user, PrincipalResource::stream)
                                     : child.admit_principal_child(parent);
                if (!admitted) { co_await fail(403); co_return; }
                child.begin_traffic(TrafficProtocol::http_forward, dst->port);
                std::stop_callback sc(parent.stop.get_token(), [&]() noexcept { child.close(); stream.cancel(); });
                auto code = co_await dial_destination(child, context, policy, *dst, until);
                if (code || child.closed) { co_await fail(code == 2 ? 403 : 502); co_return; }
                child.relaying = true;
                co_await forward_h2_request(child, stream, info->headers, http_stream::view(m.method),
                                            authority, http_stream::view(m.target), until);
            };
            co_await http_inbound::serve_request(parent, context, policy, stream, *profile.http, request,
                                                  TrafficProtocol::http_connect, forward);
        }
    }
}

namespace relay {
    auto validate_http_stream(config::HttpInbound const& cfg) -> std::expected<void, std::string> {
        auto prepared = http_stream::Profile::server(cfg, std::nullopt);
        if (!prepared) return std::unexpected(std::move(prepared.error()));
        return {};
    }

    auto Server::prepare_http_modern_inbound(config::HttpInbound const& cfg) -> std::expected<void, std::string> {
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty())
            return std::unexpected("stop the server before changing inbound");
        if (!cfg.has_tls) {
            if (cfg.plugin) return std::unexpected("HTTP stream plugins require TLS");
            http_modern_inbound = {};
            modern_h3_inbound.reset();
            http_modern_tcp_enabled = http_modern_h3_enabled = false;
            return {};
        }
        auto prepared = http_stream::Profile::server(cfg, credentials);
        if (!prepared) return std::unexpected(std::move(prepared.error()));
        // HTTP/2 workers and the restartable HTTP/3 listener have separate
        // lifetimes. Both use the immutable binding until their streams drain.
        std::shared_ptr<http_stream::Profile const> http = std::move(*prepared);
        auto profile = std::make_unique<http_modern_detail::HttpModernProfile>();
        if (auto ok = http_inbound::load_tls_inbound_fields(*profile, cfg, inbound_tls_runtime, "HTTP"); !ok)
            return std::unexpected(std::move(ok.error()));
        profile->http = http;
        profile->http2 = cfg.http2;
        profile->handshake_timeout_ms = cfg.handshake_timeout_ms;

        bool want_tcp = cfg.http2 || !cfg.http3;
        decltype(modern_h3_inbound) h3{nullptr, +[](ModernHttp3Inbound* p) noexcept { delete p; }};
        if (cfg.http3) {
            std::optional<tls::ServerCredential> credential;
            if (profile->credential) {
                if (want_tcp) {
                    auto cloned = profile->credential->clone();
                    if (!cloned) return std::unexpected("cannot duplicate HTTP/3 TLS credential");
                    credential.emplace(std::move(*cloned));
                } else {
                    credential = std::move(profile->credential);
                }
            }
            quic::TransportOptions options{std::chrono::milliseconds(cfg.handshake_timeout_ms),
                                            std::chrono::milliseconds(cfg.idle_timeout_ms), cfg.native_bytes,
                                            cfg.connect_udp || http->plan.h3_datagrams};
            if (!options.valid()) return std::unexpected("invalid HTTP/3 transport options");
            std::string alpn = profile->alpn.empty() ? "h3" : profile->alpn.front();
            h3.reset(new ModernHttp3Inbound(*this, std::move(credential), profile->atomic_credential,
                                           std::move(alpn), options, http, cfg.connect_udp));
        }
        InboundFactory tcp;
        if (want_tcp) {
            tcp = InboundFactory{[profile = std::move(profile)](Session& session, corosio::io_context& context,
                                                                 rules::RouteProgram const& policy) {
                return http_inbound::serve_tls_h2_inbound(session, context, policy, *profile, profile->http2,
                    http_modern_detail::serve_h1_tls, http_modern_detail::handle_h2_stream);
            }};
        }
        http_modern_inbound = std::move(tcp);
        modern_h3_inbound = std::move(h3);
        http_modern_tcp_enabled = want_tcp;
        http_modern_h3_enabled = cfg.http3;
        return {};
    }

    auto Server::start_modern_h3(corosio::endpoint ep) -> std::expected<std::uint16_t, std::error_code> {
        if (!modern_h3_inbound || admission) return std::unexpected(std::make_error_code(std::errc::operation_not_supported));
        if (!running) {
            if (auto active = activate_context(); !active) { stop(); return std::unexpected(active.error()); }
        }
        try {
            if (modern_h3_inbound->used_) {
                auto fresh = modern_h3_inbound->clone_fresh();
                if (!fresh) return std::unexpected(std::make_error_code(std::errc::invalid_argument));
                modern_h3_inbound = std::move(fresh);
            }
            auto bound = modern_h3_inbound->start(ep, [this]() { record_failure({FailureKind::accept_task, {}}); });
            if (!bound) { stop(); return std::unexpected(bound.error()); }
            if (!running) {
                bound_listener = *bound;
                accepting = true;
                running = true;
            }
            return bound->port();
        } catch (...) {
            stop();
            throw;
        }
    }

    auto Server::drain_modern_h3() noexcept -> void { if (modern_h3_inbound) modern_h3_inbound->drain(); }
    auto Server::stop_modern_h3() noexcept -> void { if (modern_h3_inbound) modern_h3_inbound->stop(); }
    auto Server::modern_h3_drained() const noexcept -> bool { return !modern_h3_inbound || modern_h3_inbound->drained(); }
}
