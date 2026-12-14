module relay;
import std;
import proxy.v4;
import config;
import naive.padding;
import naive.h2_connect;
import naive.h2_server;
import naive.h3_connect;
import http2.headers;
import http2.client_types;
import http2.server_streams;
import http2.driver;
import tls.profiles;
import tls.server_credential;
import tls.ech_server;
import tls.server_handshake_io;
import tls.corosio_server_handshake;
import tls.corosio_application;
import tls.byte_stream;
import quic.cid_registry;
import quic.native_memory;
import quic.datagram_port;
import quic.datagram_session;
import quic.retry_admission;
import quic.retry_token;
import quic.tls_server;
import net.datagram_driver;
import net.udp_connect;
import quic.transport_options;
import quic.h3_datagram_session;
import quic.h3_datagram;
import quic.connect_udp_target;
import platform.ip_address;
import rulefile;
import rules;
import sniff.tcp;
import sniff.tcp_io;
import sniff.route_tcp;
import uot;
import capy;
import corosio;
import :naive_inbound_helpers;
import :modern_h3_inbound;

namespace relay::naive_in_detail {
    namespace {
        struct NaiveH2Profile {
            std::optional<tls::ServerCredential> credential;
            std::shared_ptr<tls::AtomicServerCredential> atomic_credential;
            std::vector<std::string> alpn;
            std::shared_ptr<tls::EchServerKeys const> ech_keys;
            std::vector<naive::UserCredential> users;
            naive::UserIndex user_index;
            bool padding = true;
            std::uint16_t fallback_status = 404;
            std::uint32_t handshake_timeout_ms = 10000;
        };

        auto serve_h1_decoy(tls::detail::ByteStream<corosio::tcp_socket>& stream, std::uint16_t status,
                            Clock::time_point until) -> capy::task<> {
            std::array<std::uint8_t, 4096> buf{};
            std::string req;
            while (req.size() < 4096) {
                auto n = co_await stream.read(buf, until);
                if (!n || !*n) break;
                req.append(reinterpret_cast<char const*>(buf.data()), *n);
                if (req.contains("\r\n\r\n")) break;
            }
            auto body = naive::decoy_html_body(status);
            bool const head_only = req.starts_with("HEAD ");
            std::string resp = std::format(
                "HTTP/1.1 {} {}\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                status, status == 200 ? "OK" : "Not Found", body.size(), head_only ? std::string_view{} : body);
            (void)co_await stream.send({reinterpret_cast<std::uint8_t const*>(resp.data()), resp.size()}, until);
            (void)co_await stream.send({}, until);
        }

        auto handle_h2_stream(Session& parent, corosio::io_context& context, rules::RouteProgram const& policy,
                              NaiveH2Profile const& profile, naive::H2ServerStream<tls::detail::ByteStream<corosio::tcp_socket>>& stream)
            -> capy::task<> {
            auto until = Clock::now() + std::chrono::seconds(10);
            auto info = stream.inspect();
            if (!info || info->failure) co_return;
            std::string method, authority, auth_hdr, pad_req;
            bool saw_pad_req = false;
            bool has_pad_hdr = false;
            for (auto const& h : info->headers) {
                if (h.name == ":method") method = h.value;
                else if (h.name == ":authority") authority = h.value;
                else if (naive::header_ci_equal(h.name, "proxy-authorization")) auth_hdr = h.value;
                else if (naive::header_ci_equal(h.name, "padding-type-request")) { saw_pad_req = true; pad_req = h.value; }
                else if (naive::header_ci_equal(h.name, "padding") && !h.value.empty()) has_pad_hdr = true;
            }
            auto matched_user = naive::verify_basic_auth(auth_hdr, profile.users, profile.user_index);
            if (method != "CONNECT" || !matched_user) {
                (void)co_await stream.respond_decoy(profile.fallback_status, until, method == "HEAD");
                co_return;
            }
            auto dst = naive::parse_connect_authority(authority);
            if (!dst) {
                (void)co_await stream.respond_decoy(profile.fallback_status, until);
                co_return;
            }
            bool pad_on = profile.padding && (saw_pad_req ? naive::parse_padding_type_request(pad_req) : has_pad_hdr);
            auto lease = parent.quota ? parent.quota->try_acquire() : std::nullopt;
            if (parent.quota && !lease) {
                (void)co_await stream.respond_decoy(profile.fallback_status, until);
                co_return;
            }
            Session child(context);
            child.quota = std::move(lease);
            init_naive_child(child, parent, until);
            if (!child.admit_principal(*matched_user, PrincipalResource::stream)) {
                (void)co_await stream.respond_decoy(profile.fallback_status, until);
                co_return;
            }
            child.begin_traffic(TrafficProtocol::naive, dst->port);
            if (!child.ordered_tcp) {
                if (co_await dial_naive_target(child, context, policy, *dst, stream) != 0 || child.closed) {
                    (void)co_await stream.respond_decoy(profile.fallback_status, until);
                    co_return;
                }
            }
            std::string pad_hdr = pad_on ? naive::generate_padding_header() : std::string{};
            if (pad_on) {
                std::array<http2::FieldView, 3> ok{
                    http2::FieldView{":status", "200"},
                    http2::FieldView{"padding", pad_hdr},
                    http2::FieldView{"padding-type-reply", "1"},
                };
                if (!stream.respond(ok, false)) co_return;
            } else {
                std::array<http2::FieldView, 1> ok{http2::FieldView{":status", "200"}};
                if (!stream.respond(ok, false)) co_return;
            }
            stream.arm_padding(pad_on);
            if (child.ordered_tcp) {
                if (co_await dial_naive_target(child, context, policy, *dst, stream) != 0 || child.closed) co_return;
            }
            co_await relay_h2_connect_stream(parent, child, stream);
        }
    }
}

namespace relay {
    auto make_naive_h2_inbound_factory(config::NaiveInbound const& cfg, InboundTlsRuntime const& tls_rt) -> std::expected<InboundFactory, std::string> {
        auto profile = std::make_unique<naive_in_detail::NaiveH2Profile>();
        if (auto ok = naive_in_detail::load_tls_inbound_fields(*profile, cfg, tls_rt, "NaiveProxy"); !ok)
            return std::unexpected(ok.error());
        auto users = naive_in_detail::load_naive_users(cfg.users);
        if (!users) return std::unexpected(users.error());
        profile->users = std::move(*users);
        profile->user_index = naive::UserIndex(profile->users);
        profile->padding = cfg.padding;
        profile->fallback_status = cfg.fallback_status;
        profile->handshake_timeout_ms = cfg.handshake_timeout_ms;
        return InboundFactory{[profile = std::move(profile)](Session& s, corosio::io_context& ctx, rules::RouteProgram const& policy) {
            return naive_in_detail::serve_tls_h2_inbound(
                s, ctx, policy, *profile, true,
                [](Session&, corosio::io_context&, rules::RouteProgram const&,
                   naive_in_detail::NaiveH2Profile const& pr,
                   tls::detail::ByteStream<corosio::tcp_socket>& ts) {
                    return naive_in_detail::serve_h1_decoy(ts, pr.fallback_status, Clock::now() + std::chrono::seconds(10));
                },
                [](Session& s2, corosio::io_context& c2, rules::RouteProgram const& p2,
                   naive_in_detail::NaiveH2Profile const& pr,
                   naive::H2ServerStream<tls::detail::ByteStream<corosio::tcp_socket>>& st) {
                    return naive_in_detail::handle_h2_stream(s2, c2, p2, pr, st);
                });
        }};
    }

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
