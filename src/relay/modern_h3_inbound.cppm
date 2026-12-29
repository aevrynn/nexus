module relay:modern_h3_inbound;
import std;
import functional;
import naive.padding;
import naive.h3_connect;
import tls.profiles;
import tls.server_credential;
import tls.byte_stream;
import quic.cid_registry;
import quic.native_memory;
import quic.datagram_port;
import quic.datagram_session;
import quic.retry_admission;
import quic.retry_token;
import quic.tls_server;
import net.datagram_driver;
import platform.socket_options;
import platform.udp_batch;
import quic.transport_options;
import quic.h3_datagram_session;
import relay.stream_relay;
import nghttp3;
import ngtcp2;
import capy;
import corosio;
import :types;
import :session_interface;
import :internal_decls;
import :server_interface;
import :naive_inbound_helpers;
import :modern_h3_connect_udp;
import :quic_retry_inbound;

namespace relay {
    struct ModernHttp3Inbound {
        using Registry = quic::CidRegistry<0, quic::server_cid_slots>;
        using Hooks = naive::H3ConnectHooks<Registry, true, naive::kH3StreamCapacity, true>;
        using Tls = quic::TlsServer;
        using Application = quic::Http3DatagramSession<Tls, Hooks, true>;
        using Native = quic::DatagramSession<Tls, Application>;
        using Endpoint = corosio::endpoint;
        static constexpr std::size_t capacity = 0;

        struct Bundle {
            ModernHttp3Inbound& owner;
            quic::SessionHandle id;
            Session parent;
            std::optional<tls::ServerCredential> dynamic_credential;
            Tls tls;
            Hooks hooks;
            quic::NativeMemory<> memory;
            Application app;
            Native session;
            bool working = false;

            Bundle(ModernHttp3Inbound& listener, Registry& reg, quic::SessionHandle handle, Endpoint const& peer,
                   SessionQuota::Lease lease, std::optional<tls::ServerCredential> dyn_cred)
                : owner(listener), id(handle), parent(owner.context_), dynamic_credential(std::move(dyn_cred)),
                  tls(dynamic_credential ? *dynamic_credential : *owner.credential_, owner.alpn_),
                  hooks(reg, handle, owner.driver_.changed()), memory(owner.transport_.native_bytes),
                  app(tls, hooks, true, memory.http3(), owner.transport_.enable_datagrams), session(tls, app, owner.local_) {
                owner.server_.attach_session(parent, std::move(lease));
                parent.relaying = true;
                parent.datagram_source = traffic_endpoint(peer);
                parent.ingress = owner.server_.transparent_metadata(*parent.datagram_source);
            }
            auto stop() noexcept -> void {
                parent.close();
                app.request_stop();
            }
        };

        using Transport = quic::TransportProfile<naive::kH3StreamCapacity, naive::kH3Window>;
        using Factory = quic_inbound_detail::RetrySessionFactory<
            ModernHttp3Inbound, Native, std::unique_ptr<Bundle>, Transport, capacity>;
        using Port = quic::DatagramPort<Factory, capacity, quic::server_cid_slots, 8, true>;
        using Driver = net::DatagramDriver<Port>;

        auto is_draining() const noexcept -> bool { return draining_; }
        auto acquire_session() { return server_.acquire_session(); }
        auto transport_options() const noexcept -> quic::TransportOptions const& { return transport_; }
        auto clone_inbound_credential() -> std::optional<std::optional<tls::ServerCredential>> {
            std::optional<tls::ServerCredential> dyn_cred;
            if (atomic_credential_) {
                auto cur = atomic_credential_->clone_current();
                if (!cur) return std::nullopt;
                dyn_cred.emplace(std::move(*cur));
            } else if (!credential_) {
                return std::nullopt;
            }
            return dyn_cred;
        }
        auto emplace_bundle(std::unique_ptr<Bundle>& entry, Registry& reg, quic::SessionHandle id,
                            Endpoint const& peer, SessionQuota::Lease&& lease,
                            std::optional<tls::ServerCredential>&& dyn_cred) -> void {
            entry = std::make_unique<Bundle>(*this, reg, id, peer, std::move(lease), std::move(dyn_cred));
        }
        auto on_session_started(quic::SessionHandle id, Bundle& entry) -> void { start_bundle(id, entry); }

        Server& server_;
        corosio::io_context& context_;
        std::optional<tls::ServerCredential> credential_;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential_;
        std::string alpn_{"h3"};
        quic::TransportOptions transport_;
        std::vector<naive::UserCredential> users_;
        naive::UserIndex user_index_;
        std::optional<Credentials> http_creds_;
        bool is_naive_ = false, padding_ = false, connect_udp_ = false;
        std::uint16_t fallback_status_ = 404;
        corosio::udp_socket socket_;
        Endpoint local_;
        Factory factory_{*this};
        Port port_{factory_};
        Driver driver_{socket_, port_};
        bool draining_ = false, stopped_ = false, running_ = false, used_ = false;

        ModernHttp3Inbound(Server& s, std::optional<tls::ServerCredential> cred,
                           std::shared_ptr<tls::AtomicServerCredential> atomic_cred, std::string alpn,
                           quic::TransportOptions opts,
                           std::vector<naive::UserCredential> users, std::optional<Credentials> http_creds,
                           bool is_naive, bool padding, bool connect_udp, std::uint16_t fallback_status)
            : server_(s), context_(s.executor_context()), credential_(std::move(cred)),
              atomic_credential_(std::move(atomic_cred)), alpn_(alpn.empty() ? "h3" : std::move(alpn)),
              transport_(opts), users_(std::move(users)), user_index_(users_), http_creds_(std::move(http_creds)),
              is_naive_(is_naive), padding_(padding), connect_udp_(connect_udp), fallback_status_(fallback_status),
              socket_(context_) {}

        auto clone_fresh() -> std::unique_ptr<ModernHttp3Inbound, void(*)(ModernHttp3Inbound*)> {
            std::optional<tls::ServerCredential> cred;
            if (credential_) {
                auto cloned = credential_->clone();
                if (!cloned) return {nullptr, +[](ModernHttp3Inbound*) {}};
                cred.emplace(std::move(*cloned));
            }
            auto* p = new ModernHttp3Inbound(server_, std::move(cred), atomic_credential_, alpn_, transport_, users_, http_creds_,
                                             is_naive_, padding_, connect_udp_, fallback_status_);
            return {p, +[](ModernHttp3Inbound* ptr) noexcept { delete ptr; }};
        }

        template<class H3H>
        auto send_decoy(H3H& h, std::uint16_t status, Clock::time_point until, bool head_only = false) -> capy::task<> {
            auto s = std::to_string(status);
            auto body = naive::decoy_html_body(status);
            auto len = std::to_string(body.size());
            std::array<nghttp3::nghttp3_nv, 4> hdrs{
                naive::h3_nv(":status", s),
                naive::h3_nv("content-type", "text/html; charset=utf-8"),
                naive::h3_nv("server", "nginx"),
                naive::h3_nv("content-length", len),
            };
            if (head_only) { (void)h.respond(hdrs, false); co_return; }
            if (h.respond(hdrs, true))
                (void)co_await h.send_raw({reinterpret_cast<std::uint8_t const*>(body.data()), body.size()}, true, until);
        }

        template<class H3H>
        auto handle_h3_stream(Bundle& bundle, H3H& h) -> capy::task<> {
            auto until = Clock::now() + std::chrono::seconds(10);
            auto* s = h.state();
            if (!s) co_return;
            std::string method, authority, protocol, path, auth_hdr, pad_req;
            bool saw_pad_req = false;
            bool has_pad_hdr = false;
            for (auto const& f : s->headers) {
                if (f.name == ":method") method = f.value;
                else if (f.name == ":authority") authority = f.value;
                else if (f.name == ":protocol") protocol = f.value;
                else if (f.name == ":path") path = f.value;
                else if (naive::header_ci_equal(f.name, "proxy-authorization")) auth_hdr = f.value;
                else if (naive::header_ci_equal(f.name, "padding-type-request")) { saw_pad_req = true; pad_req = f.value; }
                else if (naive::header_ci_equal(f.name, "padding") && !f.value.empty()) has_pad_hdr = true;
            }
            if (is_naive_) {
                auto matched_user = naive::verify_basic_auth(auth_hdr, users_, user_index_);
                if (method != "CONNECT" || !protocol.empty() || !matched_user) {
                    co_await send_decoy(h, fallback_status_, until, method == "HEAD");
                    co_return;
                }
                auto dst = naive::parse_connect_authority(authority);
                if (!dst) { co_await send_decoy(h, fallback_status_, until); co_return; }
                bool pad_on = padding_ && (saw_pad_req ? naive::parse_padding_type_request(pad_req) : has_pad_hdr);
                auto lease = bundle.parent.quota ? bundle.parent.quota->try_acquire() : std::nullopt;
                if (bundle.parent.quota && !lease) { co_await send_decoy(h, fallback_status_, until); co_return; }
                Session child(context_);
                child.quota = std::move(lease);
                naive_in_detail::init_naive_child(child, bundle.parent, until);
                if (!child.admit_principal(*matched_user, PrincipalResource::stream)) { co_await send_decoy(h, fallback_status_, until); co_return; }
                child.begin_traffic(TrafficProtocol::naive, dst->port);
                auto const& policy = bundle.parent.route_snapshot ? bundle.parent.route_snapshot->matcher : server_.routing_policy();
                if (!child.ordered_tcp) {
                    if (co_await naive_in_detail::dial_naive_target(child, context_, policy, *dst, h) != 0 || child.closed) {
                        co_await send_decoy(h, fallback_status_, until);
                        co_return;
                    }
                }
                std::string pad_hdr = pad_on ? naive::generate_padding_header() : std::string{};
                if (pad_on) {
                    std::array<nghttp3::nghttp3_nv, 3> hdrs{
                        naive::h3_nv(":status", "200"), naive::h3_nv("padding", pad_hdr), naive::h3_nv("padding-type-reply", "1")};
                    if (!h.respond(hdrs, true)) co_return;
                } else {
                    std::array<nghttp3::nghttp3_nv, 1> hdrs{naive::h3_nv(":status", "200")};
                    if (!h.respond(hdrs, true)) co_return;
                }
                h.arm_padding(pad_on);
                if (child.ordered_tcp) {
                    if (co_await naive_in_detail::dial_naive_target(child, context_, policy, *dst, h) != 0 || child.closed) co_return;
                }
                child.relaying = true;
                child.touched = bundle.parent.touched = Clock::now();
                std::stop_callback sc(bundle.parent.stop.get_token(), [&]() noexcept { child.close(); });
                (void)co_await capy::when_all(
                    stream_relay::direction(child, stream_relay::upload(child, h)),
                    stream_relay::direction(child, stream_relay::download(child, h)));
                co_return;
            }
            std::optional<std::string> user_copy;
            if (http_creds_) {
                if (!naive_in_detail::match_basic_single(auth_hdr, *http_creds_)) {
                    co_await naive_in_detail::send_h3_status(h, "407", "Basic realm=\"Nexus\"", until);
                    co_return;
                }
                user_copy.emplace(reinterpret_cast<char const*>(http_creds_->username.data()), http_creds_->username_size);
            }
            if (method == "CONNECT" && protocol == "connect-udp" && connect_udp_) {
                co_await naive_in_detail::serve_connect_udp_stream(
                    server_, bundle.parent, context_, h, path,
                    user_copy ? std::optional<std::string_view>(*user_copy) : std::nullopt, until);
                co_return;
            }
            if (method != "CONNECT" || !protocol.empty()) {
                co_await naive_in_detail::send_h3_status(h, "501", {}, until);
                co_return;
            }
            auto dst = naive::parse_connect_authority(authority);
            if (!dst) { co_await naive_in_detail::send_h3_status(h, "400", {}, until); co_return; }
            auto lease = bundle.parent.quota ? bundle.parent.quota->try_acquire() : std::nullopt;
            if (bundle.parent.quota && !lease) { co_await naive_in_detail::send_h3_status(h, "503", {}, until); co_return; }
            Session child(context_);
            child.quota = std::move(lease);
            naive_in_detail::init_naive_child(child, bundle.parent, until);
            bool admitted = user_copy
                ? child.admit_principal(*user_copy, PrincipalResource::stream)
                : child.admit_principal_child(bundle.parent);
            if (!admitted) { co_await naive_in_detail::send_h3_status(h, "403", {}, until); co_return; }
            child.begin_traffic(TrafficProtocol::http3_connect, dst->port);
            auto const& policy = bundle.parent.route_snapshot ? bundle.parent.route_snapshot->matcher : server_.routing_policy();
            if (child.ordered_tcp) {
                std::array<nghttp3::nghttp3_nv, 1> ok_hdrs{naive::h3_nv(":status", "200")};
                if (!h.respond(ok_hdrs, true)) co_return;
                auto code = co_await naive_in_detail::dial_naive_target(child, context_, policy, *dst, h);
                if (code != 0 || child.closed) co_return;
            } else {
                auto code = co_await naive_in_detail::dial_naive_target(child, context_, policy, *dst, h);
                if (code != 0 || child.closed) {
                    co_await naive_in_detail::send_h3_status(h, code == 2 ? "403" : "502", {}, until);
                    co_return;
                }
                std::array<nghttp3::nghttp3_nv, 1> ok_hdrs{naive::h3_nv(":status", "200")};
                if (!h.respond(ok_hdrs, true)) co_return;
            }
            child.relaying = true;
            child.touched = bundle.parent.touched = Clock::now();
            std::stop_callback sc(bundle.parent.stop.get_token(), [&]() noexcept { child.close(); });
            (void)co_await capy::when_all(
                stream_relay::direction(child, stream_relay::upload(child, h)),
                stream_relay::direction(child, stream_relay::download(child, h)));
        }

        auto bundle_worker(Bundle& bundle) -> capy::task<capy::results<>> {
            while (!bundle.parent.closed && !bundle.hooks.dead) {
                std::optional<std::int64_t> accepted;
                for (auto& [sid, st] : bundle.hooks.streams) {
                    if ((st.complete || st.failed) && !st.accepted && !st.retired) {
                        st.accepted = true;
                        accepted = sid;
                        break;
                    }
                }
                if (!accepted) {
                    if (draining_ && bundle.hooks.streams.empty()) break;
                    driver_.changed().clear();
                    if (bundle.parent.closed || bundle.hooks.dead) break;
                    (void)co_await driver_.changed().wait();
                    continue;
                }
                naive::H3StreamHandle<Bundle, Driver> h(bundle, driver_, *accepted, false);
                if (!h.state() || h.state()->failed) continue;
                try { co_await handle_h3_stream(bundle, h); }
                catch (...) { h.release(); }
            }
            co_return capy::results<>{};
        }

        auto run_bundle(Bundle& bundle) -> capy::task<> {
            std::stop_callback stop_parent(bundle.parent.stop.get_token(), [this, &bundle]() noexcept {
                bundle.hooks.stopping();
                driver_.notify();
            });
            std::vector<capy::task<capy::results<>>> workers;
            workers.reserve(8);
            for (unsigned i = 0; i < 8; ++i) workers.push_back(bundle_worker(bundle));
            (void)co_await capy::when_all(std::move(workers));
        }

        auto start_bundle(quic::SessionHandle id, Bundle& bundle) -> void {
            auto finished = [this, id]() noexcept {
                if (id.slot >= factory_.sessions.size()) return;
                auto& entry = factory_.sessions[id.slot];
                if (!entry || entry->id != id) return;
                entry->working = false;
                entry->stop();
                (void)port_.request_retire(id);
                port_.maintain();
                driver_.notify();
            };
            bundle.working = true;
            try {
                capy::run_async(context_.get_executor(), [finished]() noexcept { finished(); },
                                [finished](std::exception_ptr) noexcept { finished(); })(run_bundle(bundle));
            } catch (...) {
                bundle.working = false;
                throw;
            }
        }

        auto start(Endpoint ep, functional::move_only_function<void() const> failure) -> std::expected<Endpoint, std::error_code> {
            used_ = true;
            return quic_inbound_detail::start_udp_retry_driver(
                factory_.retry, socket_, context_, driver_, local_, running_, stopped_,
                [this]() noexcept { stop(); }, ep, std::move(failure));
        }
        auto drain() noexcept -> void {
            draining_ = true;
            for (auto& s : factory_.sessions) if (s && s->hooks.streams.empty()) s->stop();
            driver_.notify();
        }
        auto drained() const noexcept -> bool {
            return !running_ && !driver_.running() && std::ranges::none_of(factory_.sessions, [](auto const& s) { return static_cast<bool>(s); });
        }
        auto stop() noexcept -> void {
            if (std::exchange(stopped_, true)) return;
            draining_ = true;
            for (auto& s : factory_.sessions) if (s) s->stop();
            driver_.finish();
        }
    };
}
