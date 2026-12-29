module relay;
import std;
import proxy.v4;
import config;
import naive.padding;
import naive.h2_connect;
import naive.h2_server;
import http.connect;
import http2.headers;
import tls.byte_stream;
import tls.server_credential;
import tls.profiles;
import quic.transport_options;
import rules;
import capy;
import corosio;
import :naive_inbound_helpers;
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
                              naive::H2ServerStream<tls::detail::ByteStream<corosio::tcp_socket>>& stream) -> capy::task<> {
            auto until = Clock::now() + std::chrono::seconds(10);
            auto info = stream.inspect();
            if (!info || info->failure) co_return;
            std::string method, authority, scheme, path, auth_hdr;
            for (auto const& h : info->headers) {
                if (h.name == ":method") method = h.value;
                else if (h.name == ":authority") authority = h.value;
                else if (h.name == ":scheme") scheme = h.value;
                else if (h.name == ":path") path = h.value;
                else if (naive::header_ci_equal(h.name, "proxy-authorization")) auth_hdr = h.value;
            }
            std::optional<std::string> authed_user;
            if (profile.creds) {
                if (!naive_in_detail::match_basic_single(auth_hdr, *profile.creds)) {
                    (void)co_await stream.respond_407(until);
                    co_return;
                }
                authed_user.emplace(reinterpret_cast<char const*>(profile.creds->username.data()), profile.creds->username_size);
            }
            auto fail_status = [&](std::string_view st) -> capy::task<> {
                std::array<http2::FieldView, 1> err{http2::FieldView{":status", st}};
                if (stream.respond(err, true)) (void)co_await stream.send_raw_chunk({}, true, until);
            };
            bool is_connect = (method == "CONNECT");
            if (!is_connect) authority = default_port_authority(authority, scheme);
            auto dst = naive::parse_connect_authority(authority);
            if (!dst) { co_await fail_status("400"); co_return; }
            auto lease = parent.quota ? parent.quota->try_acquire() : std::nullopt;
            if (parent.quota && !lease) { co_await fail_status("503"); co_return; }
            Session child(context);
            child.quota = std::move(lease);
            naive_in_detail::init_naive_child(child, parent, until);
            bool admitted = authed_user
                ? child.admit_principal(*authed_user, PrincipalResource::stream)
                : child.admit_principal_child(parent);
            if (!admitted) { co_await fail_status("403"); co_return; }
            child.begin_traffic(is_connect ? TrafficProtocol::http_connect : TrafficProtocol::http_forward, dst->port);
            if (!is_connect) {
                auto code = co_await dial_destination(child, context, policy, *dst, until);
                if (code != 0 || child.closed) { co_await fail_status(code == 2 ? "403" : "502"); co_return; }
                child.relaying = true;
                std::stop_callback sc(parent.stop.get_token(), [&]() noexcept { child.close(); stream.cancel(); });
                co_await forward_h2_request(child, stream, info->headers, method, authority, path, until);
                co_return;
            }
            if (child.ordered_tcp) {
                std::array<http2::FieldView, 1> ok{http2::FieldView{":status", "200"}};
                if (!stream.respond(ok, false)) co_return;
                auto code = co_await naive_in_detail::dial_naive_target(child, context, policy, *dst, stream);
                if (code != 0 || child.closed) co_return;
            } else {
                auto code = co_await naive_in_detail::dial_naive_target(child, context, policy, *dst, stream);
                if (code != 0 || child.closed) { co_await fail_status(code == 2 ? "403" : "502"); co_return; }
                std::array<http2::FieldView, 1> ok{http2::FieldView{":status", "200"}};
                if (!stream.respond(ok, false)) co_return;
            }
            co_await naive_in_detail::relay_h2_connect_stream(parent, child, stream);
        }
    }
}

namespace relay {
    auto make_http_modern_inbound_factory(config::HttpInbound const& cfg, std::optional<Credentials> const& creds, InboundTlsRuntime const& tls_rt)
        -> std::expected<InboundFactory, std::string> {
        auto profile = std::make_unique<http_modern_detail::HttpModernProfile>();
        if (auto ok = naive_in_detail::load_tls_inbound_fields(*profile, cfg, tls_rt, "HTTP"); !ok)
            return std::unexpected(ok.error());
        profile->creds = creds;
        profile->http2 = cfg.http2;
        profile->handshake_timeout_ms = cfg.handshake_timeout_ms;
        return InboundFactory{[profile = std::move(profile)](Session& s, corosio::io_context& ctx, rules::RouteProgram const& policy) {
            return naive_in_detail::serve_tls_h2_inbound(
                s, ctx, policy, *profile, profile->http2,
                [](Session& s2, corosio::io_context& c2, rules::RouteProgram const& p2,
                   http_modern_detail::HttpModernProfile const& pr,
                   tls::detail::ByteStream<corosio::tcp_socket>& ts) {
                    return http_modern_detail::serve_h1_tls(s2, c2, p2, pr, ts);
                },
                [](Session& s2, corosio::io_context& c2, rules::RouteProgram const& p2,
                   http_modern_detail::HttpModernProfile const& pr,
                   naive::H2ServerStream<tls::detail::ByteStream<corosio::tcp_socket>>& st) {
                    return http_modern_detail::handle_h2_stream(s2, c2, p2, pr, st);
                });
        }};
    }

    // HTTP CONNECT and Naive share this H3 listener and its worker lifecycle.
    auto Server::prepare_modern_h3_naive(config::NaiveInbound const& cfg) -> std::expected<void, std::string> {
        std::optional<tls::ServerCredential> static_cred;
        std::shared_ptr<tls::AtomicServerCredential> atomic_cred;
        if (inbound_tls_runtime.atomic_credential) {
            atomic_cred = std::static_pointer_cast<tls::AtomicServerCredential>(inbound_tls_runtime.atomic_credential);
        } else {
            auto cred = tls::load_server_credential(cfg.certificate_file, cfg.private_key_file);
            if (!cred) return std::unexpected("NaiveProxy H3 TLS credential: " + cred.error());
            static_cred.emplace(std::move(*cred));
        }
        auto users = naive_in_detail::load_naive_users(cfg.users);
        if (!users) return std::unexpected(users.error());
        quic::TransportOptions opts{std::chrono::milliseconds(cfg.handshake_timeout_ms),
                                    std::chrono::milliseconds(cfg.idle_timeout_ms), cfg.native_bytes, true};
        if (!opts.valid()) return std::unexpected("invalid NaiveProxy H3 transport options");
        std::string alpn = !cfg.alpn.empty() ? cfg.alpn.front()
                         : !inbound_tls_runtime.alpn.empty() ? inbound_tls_runtime.alpn.front() : "h3";
        auto* raw = new ModernHttp3Inbound(*this, std::move(static_cred), std::move(atomic_cred), std::move(alpn),
                                         opts, std::move(*users), std::nullopt,
                                         true, cfg.padding, false, cfg.fallback_status);
        modern_h3_inbound = {raw, +[](ModernHttp3Inbound* p) noexcept { delete p; }};
        return {};
    }

    auto Server::prepare_modern_h3_http(config::HttpInbound const& cfg, std::optional<Credentials> const& creds)
        -> std::expected<void, std::string> {
        std::optional<tls::ServerCredential> static_cred;
        std::shared_ptr<tls::AtomicServerCredential> atomic_cred;
        if (inbound_tls_runtime.atomic_credential) {
            atomic_cred = std::static_pointer_cast<tls::AtomicServerCredential>(inbound_tls_runtime.atomic_credential);
        } else {
            auto cred = tls::load_server_credential(cfg.certificate_file, cfg.private_key_file);
            if (!cred) return std::unexpected("HTTP/3 TLS credential: " + cred.error());
            static_cred.emplace(std::move(*cred));
        }
        quic::TransportOptions opts{std::chrono::milliseconds(cfg.handshake_timeout_ms),
                                    std::chrono::milliseconds(cfg.idle_timeout_ms), cfg.native_bytes, cfg.connect_udp};
        if (!opts.valid()) return std::unexpected("invalid HTTP/3 transport options");
        std::string alpn = !cfg.alpn.empty() ? cfg.alpn.front()
                         : !inbound_tls_runtime.alpn.empty() ? inbound_tls_runtime.alpn.front() : "h3";
        auto* raw = new ModernHttp3Inbound(*this, std::move(static_cred), std::move(atomic_cred), std::move(alpn),
                                         opts, {}, creds,
                                         false, false, cfg.connect_udp, 404);
        modern_h3_inbound = {raw, +[](ModernHttp3Inbound* p) noexcept { delete p; }};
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
