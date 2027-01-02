module;
#include "../../../include/nexus/protocol_http.h"
#include "../../../include/nexus/protocol_http_datagram.h"
module relay:modern_h3_inbound;
import std;
import :http_h3_stream_io;
import relay.principal_limits;
import relay.session_quota;
import relay.plugin;
import functional;
import :http_stream;
import http2.headers;
import :http_h3_connect;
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
import :traffic_interface;
import :session_interface;
import :relay_pool;
import :internal_decls;
import :server_interface;
import :http_inbound_helpers;
import :modern_h3_datagrams;
import :quic_retry_inbound;

namespace relay {
    struct ModernHttp3Inbound {
        using Registry = quic::CidRegistry<0, quic::server_cid_slots>;
        using Hooks = http_stream::H3ConnectHooks<Registry, true, http_stream::kH3StreamCapacity, true>;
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
                hooks.datagrams = owner.http_->datagrams;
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

        using Transport = quic::TransportProfile<http_stream::kH3StreamCapacity, http_stream::kH3Window>;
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
        // A drained listener can be restarted with fresh transport
        // resources while preserving the bound authentication profile.
        std::shared_ptr<http_stream::Profile const> http_;
        corosio::udp_socket socket_;
        Endpoint local_;
        Factory factory_{*this};
        Port port_{factory_};
        Driver driver_{socket_, port_};
        bool draining_ = false, stopped_ = false, running_ = false, used_ = false;

        ModernHttp3Inbound(Server& s, std::optional<tls::ServerCredential> cred,
                           std::shared_ptr<tls::AtomicServerCredential> atomic_cred, std::string alpn,
                           quic::TransportOptions opts, std::shared_ptr<http_stream::Profile const> http)
            : server_(s), context_(s.executor_context()), credential_(std::move(cred)),
              atomic_credential_(std::move(atomic_cred)), alpn_(alpn.empty() ? "h3" : std::move(alpn)),
              transport_(opts), http_(std::move(http)), socket_(context_) {}

        auto clone_fresh() -> std::unique_ptr<ModernHttp3Inbound, void(*)(ModernHttp3Inbound*)> {
            std::optional<tls::ServerCredential> cred;
            if (credential_) {
                auto cloned = credential_->clone();
                if (!cloned) return {nullptr, +[](ModernHttp3Inbound*) {}};
                cred.emplace(std::move(*cloned));
            }
            auto fresh = std::make_unique<ModernHttp3Inbound>(server_, std::move(cred), atomic_credential_,
                                                              alpn_, transport_, http_);
            return {fresh.release(), +[](ModernHttp3Inbound* ptr) noexcept { delete ptr; }};
        }

        using Stream = http_stream::H3StreamHandle<Bundle, Driver>;
        auto handle_h3_stream(Bundle& bundle, std::int64_t id) -> capy::task<> {
            Stream h(bundle, driver_, id);
            auto* state = h.state();
            if (!state || state->failed) co_return;
            auto const& policy = bundle.parent.route_snapshot ? bundle.parent.route_snapshot->matcher : server_.routing_policy();
            http_stream::Input request(state->headers, 3, state->remote_end);
            auto other = [&](std::optional<std::string_view> user, Clock::time_point until) -> capy::task<> {
                nx_destination destination{};
                auto result = http_->datagrams
                    ? http_->datagrams->target(plugin::host_services(), &request.message, &destination) : 0;
                if (result == 1) {
                    co_await http_inbound::serve_datagram_stream(server_, bundle.parent, context_, h,
                        destination, user, until);
                } else {
                    co_await http_inbound::send_h3_status(h, result ? "400" : "501", until);
                }
            };
            co_await http_inbound::serve_request(bundle.parent, context_, policy, h, *http_, request,
                                                  TrafficProtocol::http3_connect, other);
        }

        // A failed launch retires only its stream. Keep this handler out of
        // the connection coroutine so other streams can continue to drain.
        auto start_stream(StreamTasks& tasks, Bundle& bundle, std::int64_t id) noexcept -> void {
            try {
                tasks.start(context_, handle_h3_stream(bundle, id), bundle.parent.stop.get_token());
            } catch (...) {
                Stream dropped(bundle, driver_, id);
            }
        }

        auto run_bundle(Bundle& bundle) -> capy::task<> {
            std::stop_callback stop_parent(bundle.parent.stop.get_token(), [this, &bundle]() noexcept {
                bundle.hooks.stopping();
                driver_.notify();
            });
            StreamTasks tasks;
            try {
                while (!bundle.parent.closed && !bundle.hooks.dead) {
                    auto& streams = bundle.hooks.streams;
                    auto pending = std::ranges::find_if(streams, [](auto const& slot) {
                        auto const& stream = slot.second;
                        return (stream.complete || stream.failed) && !stream.accepted && !stream.retired;
                    });
                    if (pending == streams.end()) {
                        if (draining_ && streams.empty()) break;
                        auto& event = driver_.changed();
                        event.clear();
                        if (auto [error] = co_await event.wait(); error) break;
                        continue;
                    }
                    auto id = pending->first;
                    pending->second.accepted = true;
                    if (pending->second.failed) {
                        Stream dropped(bundle, driver_, id);
                        continue;
                    }
                    bundle.parent.touched = Clock::now();
                    start_stream(tasks, bundle, id);
                }
            } catch (...) {
                bundle.stop();
            }
            bundle.parent.close();
            if (tasks.active()) co_await tasks.drain();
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
