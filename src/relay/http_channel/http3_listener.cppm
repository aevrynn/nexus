module relay:http_channel_http3_listener;
import std;
import :http_h3_stream_io;
import relay.session_quota;
import quic.transport_options;
import quic.h3_datagram_session;
import net.datagram_driver;
import platform.socket_options;
import platform.udp_batch;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.native_memory;
import quic.retry_admission;
import quic.retry_token;
import quic.tls_server;
import tls.server_credential;
import ngtcp2;
import capy;
import corosio;
import :types;
import :relay_pool;
import :session_interface;
import :server_interface;
import :http_channel_http1;
import :http_channel_http3_streams;
import :http_channel_http3_channel;
import :http_channel_inbound_types;
import :http_channel_http2_server;
import :http_channel_http3_server;
import :quic_retry_inbound;

namespace relay {
    class HttpChannelListener {
        using Profile = http_channel::InboundProfile;
        using Registry = quic::CidRegistry<0, quic::server_cid_slots>;
        using Hooks = http_channel::Http3Streams<Registry, true, 16>;
        using Tls = quic::TlsServer;
        using Application = quic::Http3DatagramSession<Tls, Hooks, false>;
        using Native = quic::DatagramSession<Tls, Application>;
        using Endpoint = corosio::endpoint;
        static constexpr std::size_t capacity = 0;

        struct Bundle {
            HttpChannelListener& owner;
            quic::SessionHandle id;
            Session parent;
            std::optional<tls::ServerCredential> dynamic_credential;
            Tls tls;
            Hooks hooks;
            quic::NativeMemory<> memory;
            Application app;
            Native session;
            bool working = false;

            Bundle(HttpChannelListener& listener, Registry& registry, quic::SessionHandle handle, Endpoint const& peer,
                   SessionQuota::Lease lease, std::optional<tls::ServerCredential> dyn_cred)
                : owner(listener), id(handle), parent(owner.context_), dynamic_credential(std::move(dyn_cred)),
                  tls(dynamic_credential ? *dynamic_credential : *owner.credential_, owner.alpn_),
                  hooks(registry, handle, owner.driver_.changed()), memory(owner.transport_.native_bytes),
                  app(tls, hooks, true, memory.http3()), session(tls, app, owner.local_) {
                owner.server_.attach_session(parent, std::move(lease));
                parent.relaying = true;
                parent.touched = Clock::now();
                parent.datagram_source = traffic_endpoint(peer);
                parent.ingress = owner.server_.transparent_metadata(*parent.datagram_source);
            }
            auto stop() noexcept -> void {
                parent.close();
                app.request_stop();
            }
            template<class Channel>
            auto request(Channel& channel, http_channel::RelaySlots& slots, std::int64_t stream_id) -> capy::task<> {
                http_channel::Http3Request request(channel, parent, stream_id);
                if (parent.closed || request.failure()) co_return;
                auto const& policy = parent.route_snapshot ? parent.route_snapshot->matcher : owner.server_.routing_policy();
                try { co_await http_channel::handle_request(parent, owner.context_, policy, *owner.profile_, request, slots); }
                catch (...) { request.cancel(); }
            }
            auto start_request(StreamTasks& tasks, auto& channel, http_channel::RelaySlots& slots,
                               std::int64_t stream_id) noexcept -> void {
                try {
                    tasks.start(owner.context_, request(channel, slots, stream_id), parent.stop.get_token());
                } catch (...) {
                    channel.release(stream_id);
                }
            }
            auto run() -> capy::task<> {
                http_channel::Http3Channel channel(*this, owner.driver_);
                http_channel::RelaySlots slots;
                StreamTasks tasks;
                try {
                    while (!parent.closed && !hooks.dead) {
                        auto next = std::ranges::find_if(hooks.streams, [](auto const& slot) {
                            auto const& stream = slot.second;
                            return (stream.complete || stream.failed) && !stream.accepted && !stream.retired;
                        });
                        if (next == hooks.streams.end()) {
                            if (owner.draining_ && hooks.streams.empty()) break;
                            if (!co_await channel.wait()) break;
                            continue;
                        }
                        auto stream_id = next->first;
                        next->second.accepted = true;
                        parent.touched = Clock::now();
                        start_request(tasks, channel, slots, stream_id);
                    }
                } catch (...) { stop(); }
                parent.close();
                if (tasks.active()) co_await tasks.drain();
            }
        };
        using Transport = quic::TransportProfile<Hooks::stream_capacity(), http_stream::kH3Window>;
        using Factory = quic_inbound_detail::RetrySessionFactory<
            HttpChannelListener, Native, std::unique_ptr<Bundle>, Transport, capacity>;
        using Port = quic::DatagramPort<Factory, capacity, quic::server_cid_slots, 8, true>;
        using Driver = net::DatagramDriver<Port>;
        friend Factory;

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
        auto on_session_started(quic::SessionHandle id, Bundle& entry) -> void { start_tasks(id, entry); }

        Server& server_;
        corosio::io_context& context_;
        std::unique_ptr<Profile> profile_;
        std::optional<tls::ServerCredential> credential_;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential_;
        std::string alpn_{"h3"};
        quic::TransportOptions transport_;
        corosio::udp_socket socket_;
        Endpoint local_;
        Factory factory_{*this};
        Port port_{factory_};
        Driver driver_{socket_, port_};
        bool draining_ = false, stopped_ = false, running_ = false;

        auto start_tasks(quic::SessionHandle id, Bundle& bundle) -> void {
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
                capy::run_async(context_.get_executor(), bundle.parent.stop.get_token(), finished,
                    [finished](std::exception_ptr) noexcept { finished(); })(bundle.run());
            } catch (...) {
                bundle.working = false;
                throw;
            }
        }
    public:
        HttpChannelListener(Server& server, std::unique_ptr<Profile> profile, std::optional<tls::ServerCredential> credential,
                      std::shared_ptr<tls::AtomicServerCredential> atomic_credential = {}, std::string alpn = "h3")
            : server_(server), context_(server.executor_context()), profile_(std::move(profile)),
              credential_(std::move(credential)), atomic_credential_(std::move(atomic_credential)),
              alpn_(alpn.empty() ? "h3" : std::move(alpn)), socket_(context_) { transport_.enable_datagrams = false; }
        ~HttpChannelListener() { stop(); }
        auto restart_owner() -> std::shared_ptr<HttpChannelListener> {
            if (!stopped_) return {};
            return std::make_shared<HttpChannelListener>(server_, std::move(profile_), std::move(credential_),
                std::move(atomic_credential_), alpn_);
        }
        auto start(Endpoint endpoint) -> std::expected<Endpoint, std::error_code> {
            return quic_inbound_detail::start_udp_retry_driver(
                factory_.retry, socket_, context_, driver_, local_, running_, stopped_,
                [this]() noexcept { stop(); }, endpoint, [this] { server_.record_failure({FailureKind::accept_task,{}}); });
        }
        auto drain() noexcept -> void {
            draining_ = true;
            driver_.notify();
        }
        auto drained() const noexcept -> bool {
            return !running_ && !driver_.running() &&
                   std::ranges::none_of(factory_.sessions, [](auto const& s) { return static_cast<bool>(s); });
        }
        auto stop() noexcept -> void {
            if (std::exchange(stopped_, true)) return;
            draining_ = true;
            for (auto& session : factory_.sessions) if (session) session->stop();
            driver_.finish();
        }
    };
}
