module relay;
import std;
import proxy.v4;
import config;
import naive.padding;
import naive.h2_connect;
import naive.h2_server;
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
#ifdef NEXUS_PROTOCOL_MODULES
#define make_naive_h2_inbound_factory nx_naive_h2_inbound
#endif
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
}
