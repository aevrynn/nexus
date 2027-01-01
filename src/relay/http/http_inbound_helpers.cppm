module;
#include "../../../include/nexus/protocol_http.h"
module relay:http_inbound_helpers;
import std;
import sniff.tcp_io;
import config;
import :http_stream;
import :http_h2_connect;
import :http_h2_server;
import :http_h2_stream_io;
import http.header;
import http.connect;
import http2.headers;
import http2.client_types;
import http2.server_streams;
import tls.profiles;
import tls.server_credential;
import tls.ech_server;
import tls.server_handshake_io;
import tls.corosio_server_handshake;
import tls.corosio_application;
import tls.byte_stream;
import rules;
import socks5;
import sniff.tcp;
import relay.stream_relay;
import relay.session_quota;
import relay.principal_limits;
import :traffic_interface;
import capy;
import corosio;
import :types;
import :session_interface;
import :relay_pool;
import :internal_decls;

namespace relay::http_inbound {
    template<class In>
    auto sniff_stream(void* stream, sniff::TcpSniffer& sniffer, Clock::time_point deadline)
        -> capy::task<sniff::TcpReadResult> {
        auto& in = *static_cast<In*>(stream);
        std::array<std::uint8_t, 4096> bytes{};
        for (;;) {
            auto st = sniffer.limit();
            if (st.status != sniff::TcpStatus::need_more) co_return {sniff::TcpReadStop::classified, st, {}};
            if (Clock::now() >= deadline) co_return {sniff::TcpReadStop::deadline, st, {}};
            auto count = co_await in.read(std::span(bytes).first(std::min(bytes.size(), sniffer.remaining())), deadline);
            if (!count) co_return {sniff::TcpReadStop::io_error, sniffer.current(), std::make_error_code(std::errc::io_error)};
            if (!*count) co_return {sniff::TcpReadStop::eof, sniffer.finish(), {}};
            auto step = sniffer.feed(std::span(bytes).first(*count));
            if (step.consumed != *count)
                co_return {sniff::TcpReadStop::io_error, step, std::make_error_code(std::errc::protocol_error)};
        }
    }

    template<class In>
    auto dial_target(Session& child, corosio::io_context& context, rules::RouteProgram const& policy,
                           socks5::Request const& target, In& incoming) -> capy::task<std::uint8_t> {
        if (child.ordered_tcp) {
            bool ok = co_await route_ordered_stream_tcp(child, context, target, &incoming, &sniff_stream<In>);
            co_return ok ? std::uint8_t{0} : std::uint8_t{1};
        }
        co_return co_await dial_destination(child, context, policy, target);
    }

    template<class Profile, class Cfg>
    auto load_tls_inbound_fields(Profile& profile, Cfg const& cfg, InboundTlsRuntime const& tls_rt,
                                 std::string_view label) -> std::expected<void, std::string> {
        if (tls_rt.atomic_credential) {
            profile.atomic_credential = std::static_pointer_cast<tls::AtomicServerCredential>(tls_rt.atomic_credential);
        } else {
            auto cred = tls::load_server_credential(cfg.certificate_file, cfg.private_key_file);
            if (!cred) return std::unexpected(std::string(label) + " TLS credential: " + cred.error());
            profile.credential.emplace(std::move(*cred));
        }
        profile.alpn = !cfg.alpn.empty() ? cfg.alpn : tls_rt.alpn;
        auto const& ech_path = !cfg.ech_key_file.empty() ? cfg.ech_key_file : tls_rt.ech_key_file;
        if (!ech_path.empty()) {
            auto ech = tls::load_ech_server_keys_file(ech_path);
            if (!ech) return std::unexpected(std::string(label) + " ECH key: " + ech.error());
            profile.ech_keys = std::move(*ech);
        }
        return {};
    }

    template<class Stream>
    auto finish_response(Stream& stream, http_stream::Output& out, Clock::time_point until) -> capy::task<> {
        if (out.data.message.status && stream.reply(out, true))
            (void)co_await stream.finish_local(out.body(), until);
    }

    template<class Stream>
    auto relay_stream(Session& parent, Session& child, Stream& stream) -> capy::task<> {
        child.relaying = true;
        child.touched = parent.touched = Clock::now();
        auto upload = stream_relay::direction(child, stream_relay::upload(child, stream));
        auto download = stream_relay::direction(child, stream_relay::download(child, stream));
        if constexpr (requires { stream.inspect(); }) {
            // Watch resets even if both traffic directions currently wait
            // on the destination. Normal FIN does not cancel buffered bytes.
            auto watch = [&]() -> capy::task<capy::results<>> {
                while (!child.closed) {
                    auto state = stream.inspect();
                    if (!state || state->failure) break;
                    if (state->local_end && state->remote_end) co_return capy::results<>{};
                    if (!co_await stream.wait()) break;
                }
                child.close();
                co_return capy::results<>{};
            };
            (void)co_await capy::when_all(watch(), std::move(upload), std::move(download));
        } else {
            (void)co_await capy::when_all(std::move(upload), std::move(download));
        }
    }

    // One admission and route path for a logical HTTP stream. A provider
    // handles its own response ordering and local replies. Plain CONNECT
    // and the protocol-independent transport share quota and cancellation.
    template<class Stream, class Other>
    auto serve_request(Session& parent, corosio::io_context& context, rules::RouteProgram const& policy,
                       Stream& stream, http_stream::Profile const& profile, http_stream::Input const& input,
                       TrafficProtocol traffic, Other other) -> capy::task<> {
        using http_stream::Action;
        using http_stream::Event;
        using http_stream::view;
        auto until = Clock::now() + std::chrono::milliseconds(profile.plan.handshake_ms);
        auto& exchange = stream.exchange();
        http_stream::Output out(profile);
        auto authority = view(input.message.authority);
        std::optional<std::string_view> principal;
        if (profile.extension()) {
            auto step = exchange.start(profile, input.message, out);
            if (step == Action::local) {
                co_await finish_response(stream, out, until);
                co_return;
            }
            if (step != Action::admit) co_return;
            authority = view(out.data.destination);
            if (out.data.principal.size) principal = view(out.data.principal);
        } else {
            if (profile.authenticating()) {
                principal = profile.verify(input.field("proxy-authorization"));
                if (!principal) {
                    out.response(407, "Basic realm=\"Nexus\"");
                    co_await finish_response(stream, out, until);
                    co_return;
                }
            }
            if (view(input.message.method) != "CONNECT" || input.message.protocol.size) {
                co_await other(principal, until);
                co_return;
            }
        }
        bool replied = false, connected = false;
        auto denied = [&](std::uint16_t status) {
            if (profile.extension()) return exchange.next(Event::denied, out);
            if (replied) return Action::abort;
            out.response(status);
            return Action::local;
        };
        auto dst = http_stream::parse_connect_authority(authority);
        if (!dst) {
            if (denied(400) == Action::local) co_await finish_response(stream, out, until);
            co_return;
        }
        auto lease = parent.quota ? parent.quota->try_acquire() : std::nullopt;
        if (parent.quota && !lease) {
            if (denied(503) == Action::local) co_await finish_response(stream, out, until);
            co_return;
        }
        Session child(context);
        child.quota = std::move(lease);
        init_multiplexed_child(child, parent, until);
        auto admitted = principal ? child.admit_principal(*principal, PrincipalResource::stream)
                                  : child.admit_principal_child(parent);
        if (!admitted) {
            if (denied(403) == Action::local) co_await finish_response(stream, out, until);
            co_return;
        }
        std::stop_callback stop(parent.stop.get_token(), [&]() noexcept { child.close(); stream.cancel(); });
        child.begin_traffic(profile.extension() ? TrafficProtocol::plugin : traffic, dst->port);
        auto advance = [&](Event event) {
            if (profile.extension()) return exchange.next(event, out, static_cast<bool>(child.ordered_tcp));
            if (connected && replied) return Action::relay;
            if (!replied && (connected || child.ordered_tcp)) {
                out.response(200);
                return Action::reply;
            }
            return Action::dial;
        };
        auto step = advance(Event::admitted);
        for (;;) {
            switch (step) {
            case Action::dial: {
                if (connected) co_return;
                auto code = co_await dial_target(child, context, policy, *dst, stream);
                connected = !code && !child.closed;
                step = connected ? advance(Event::dialed) : denied(code == 2 ? 403 : 502);
                if (!connected && step != Action::local) co_return;
                break;
            }
            case Action::reply:
                if (replied || !out.data.message.status || !out.body().empty() || !stream.reply(out, false)) co_return;
                replied = true;
                step = advance(Event::replied);
                break;
            case Action::local:
                if (!replied) co_await finish_response(stream, out, until);
                co_return;
            case Action::relay:
                if (connected && replied) co_await relay_stream(parent, child, stream);
                co_return;
            default: co_return;
            }
        }
    }

    template<class Profile, class H1Handler, class H2Handler>
    auto serve_tls_h2_inbound(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
                              Profile const& profile, bool allow_h2,
                              H1Handler on_h1, H2Handler on_h2) -> capy::task<> {
        struct Done { Session& s; ~Done() { s.close(); s.done = true; } } done{session};
        auto ms = [](Clock::time_point t) {
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(t.time_since_epoch()).count());
        };
        auto deadline = session.started + std::chrono::milliseconds(profile.handshake_timeout_ms);
        session.handshake_deadline = std::max(session.handshake_deadline, deadline);
        std::optional<tls::ServerCredential> dyn_cred;
        tls::ServerCredential const* active_cred = nullptr;
        if (profile.atomic_credential) {
            auto cur = profile.atomic_credential->clone_current();
            if (!cur) co_return;
            dyn_cred.emplace(std::move(*cur));
            active_cred = &*dyn_cred;
        } else if (profile.credential) {
            active_cred = &*profile.credential;
        } else {
            co_return;
        }
        std::array<std::string_view, 2> both{"h2", "http/1.1"};
        std::array<std::string_view, 1> h1only{"http/1.1"};
        std::vector<std::string_view> custom_alpn;
        auto prefs = allow_h2 ? std::span<std::string_view const>(both) : std::span<std::string_view const>(h1only);
        if (!profile.alpn.empty()) {
            custom_alpn.reserve(profile.alpn.size());
            for (auto const& p : profile.alpn) custom_alpn.push_back(p);
            prefs = custom_alpn;
        }
        auto hs = tls::make_server_handshake(*active_cred, ms(session.started), ms(deadline), {}, prefs, true, profile.ech_keys);
        if (!hs) co_return;
        auto accepted = co_await tls::detail::server_handshake(session.client, *hs, {});
        if (!accepted || session.closed) co_return;
        auto neg_bytes = hs->negotiated_alpn();
        std::string_view neg(reinterpret_cast<char const*>(neg_bytes.data()), neg_bytes.size());
        tls::detail::ApplicationConnection<corosio::tcp_socket> app(session.client, std::move(accepted->records), std::move(accepted->unread));
        tls::detail::ByteStream<corosio::tcp_socket> tls_stream(app);
        if (neg != "h2") {
            co_await on_h1(session, context, policy, profile, tls_stream);
            co_return;
        }
        auto limits = http_stream::make_h2_limits();
        limits.header_bytes = http::max_header_bytes;
        auto srv = http2::ServerStreams::create(limits);
        if (!srv) co_return;
        using Driver = http_stream::H2ServerDriver<tls::detail::ByteStream<corosio::tcp_socket>>;
        Driver driver(tls_stream, std::move(*srv));
        session.relaying = true;
        StreamTasks tasks;
        auto run_drv = [&]() -> capy::task<capy::results<>> {
            auto r = co_await driver.run();
            session.close();
            co_return r;
        };
        auto run_child = [&](http2::StreamTicket ticket) -> capy::task<> {
            http_stream::H2ServerStream<tls::detail::ByteStream<corosio::tcp_socket>> st(driver, ticket);
            try { co_await on_h2(session, context, policy, profile, st); }
            catch (...) { st.cancel(); }
        };
        auto accept_loop = [&]() -> capy::task<capy::results<>> {
            while (!session.closed) {
                auto ticket = driver.protocol().accept();
                if (!ticket) {
                    if (!co_await driver.wait_change()) break;
                    continue;
                }
                try {
                    tasks.start(context, run_child(*ticket), session.stop.get_token());
                } catch (...) {
                    driver.protocol().release(*ticket, true);
                    driver.wake();
                }
            }
            co_return capy::results<>{};
        };
        try { (void)co_await capy::when_all(run_drv(), accept_loop()); }
        catch (...) { driver.cancel(); }
        session.close();
        driver.cancel();
        if (tasks.active()) co_await tasks.drain();
    }
}
