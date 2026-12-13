module relay:naive_inbound_helpers;
import std;
import config;
import crypto;
import naive.padding;
import naive.h2_connect;
import naive.h2_server;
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
import rulefile;
import rules;
import socks5;
import sniff.tcp;
import relay.stream_relay;
import capy;
import corosio;
import :types;
import :session_interface;
import :internal_decls;

namespace relay::naive_in_detail {
    inline auto load_naive_users(std::span<config::NaiveUser const> src)
        -> std::expected<std::vector<naive::UserCredential>, std::string> {
        std::vector<naive::UserCredential> out;
        out.reserve(src.size());
        for (auto const& u : src) {
            auto pw = rulefile::read_password_file(u.password_file);
            if (!pw) return std::unexpected("NaiveProxy user password-file: " + pw.error());
            out.emplace_back(u.name, u.username, *pw);
            crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(pw->data()), pw->size()));
        }
        return out;
    }

    inline auto match_basic_single(std::string_view header, Credentials const& creds) -> bool {
        std::string_view user(reinterpret_cast<char const*>(creds.username.data()), creds.username_size);
        std::string_view pass(reinterpret_cast<char const*>(creds.password.data()), creds.password_size);
        std::array<naive::UserCredential, 1> list{naive::UserCredential{std::string(user), std::string(user), std::string(pass)}};
        return naive::verify_basic_auth(header, list).has_value();
    }

    template<class In>
    auto sniff_naive_stream(void* stream, sniff::TcpSniffer& sniffer, Clock::time_point deadline)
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
    auto dial_naive_target(Session& child, corosio::io_context& context, rules::RouteProgram const& policy,
                           socks5::Request const& target, In& incoming) -> capy::task<std::uint8_t> {
        if (child.ordered_tcp) {
            bool ok = co_await route_ordered_stream_tcp(child, context, target, &incoming, &sniff_naive_stream<In>);
            co_return ok ? std::uint8_t{0} : std::uint8_t{1};
        }
        co_return co_await dial_destination(child, context, policy, target);
    }

    inline auto init_naive_child(Session& child, Session& parent, Clock::time_point deadline) -> void {
        init_multiplexed_child(child, parent, deadline);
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
    auto relay_h2_connect_stream(Session& parent, Session& child, Stream& stream) -> capy::task<> {
        child.relaying = true;
        child.touched = parent.touched = Clock::now();
        std::stop_callback sc(parent.stop.get_token(), [&]() noexcept { child.close(); stream.cancel(); });
        auto watch = [&]() -> capy::task<capy::results<>> {
            while (!child.closed && !stream.failure() && co_await stream.wait()) {}
            child.close();
            co_return capy::results<>{};
        };
        (void)co_await capy::when_all(
            watch(),
            stream_relay::direction(child, stream_relay::upload(child, stream)),
            stream_relay::direction(child, stream_relay::download(child, stream)));
    }

    template<class Profile, class H1Handler, class H2Handler>
    auto serve_tls_h2_inbound(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
                              Profile const& profile, bool allow_h2,
                              H1Handler&& on_h1, H2Handler&& on_h2) -> capy::task<> {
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
        auto limits = naive::make_h2_limits();
        limits.header_bytes = http::max_header_bytes;
        auto srv = http2::ServerStreams::create(limits);
        if (!srv) co_return;
        using Driver = naive::H2ServerDriver<tls::detail::ByteStream<corosio::tcp_socket>>;
        Driver driver(tls_stream, std::move(*srv));
        session.relaying = true;
        std::size_t active_children = 0;
        capy::async_event child_done;
        auto on_child_done = [&]() noexcept {
            if (active_children > 0) --active_children;
            child_done.set();
        };
        auto run_drv = [&]() -> capy::task<capy::results<>> {
            auto r = co_await driver.run();
            session.close();
            co_return r;
        };
        auto run_child = [&](http2::StreamTicket ticket) -> capy::task<> {
            naive::H2ServerStream<tls::detail::ByteStream<corosio::tcp_socket>> st(driver, ticket);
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
                ++active_children;
                try {
                    capy::run_async(context.get_executor(),
                        [on_child_done]() noexcept { on_child_done(); },
                        [on_child_done](std::exception_ptr) noexcept { on_child_done(); })(
                        run_child(*ticket));
                } catch (...) {
                    on_child_done();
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
        while (active_children > 0) {
            child_done.clear();
            if (active_children == 0) break;
            auto [ec] = co_await child_done.wait();
            if (ec && active_children > 0) co_await capy::yield_to_executor();
        }
    }
}
