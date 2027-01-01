module;
#include "../../../include/nexus/protocol_quic_profile.h"
export module relay.quic_application_client;
import std;
import crypto;
import containers.flat_id_map;
import relay.quic_application;
import relay.quic_application_wire;
import relay.quic_application_channel;
export import relay.quic_application_client_profile;
import quic.ech_config;
import quic.native_memory;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.transport_options;
import net.datagram_driver;
import net.unified_datagram;
import net.udp_connect;
import net.udp_rebind;
import platform.socket_options;
import ngtcp2;
import capy;
import corosio;

export namespace relay::quic_app {
    class Client {
        using Socket = net::UnifiedDatagramSocket;
        using Registry = quic::CidRegistry<1, 8>;
        using App = Application<ClientProfile::Tls, Registry>;
        using Session = quic::DatagramSession<ClientProfile::Tls, App>;
        struct Bundle {
            std::unique_ptr<ClientProfile::Tls> tls;
            quic::NativeMemory<> memory;
            App app;
            Session session;
            Bundle(std::unique_ptr<ClientProfile::Tls> value, Registry& registry, quic::SessionHandle owner,
                   Routes routes, corosio::endpoint const& local, Binding const& binding)
                : tls(std::move(value)), memory(binding.transport.native_bytes),
                  app(*tls, registry, owner, binding, routes, memory.http3()), session(*tls, app, local) {}
        };
        struct Factory {
            using Session = Client::Session;
            std::unique_ptr<Bundle> bundle;
            std::vector<Byte> ech_retry_configs;
            bool joined = false;
            int failure = 0;
            auto admit(ngtcp2::ngtcp2_pkt_hd const&, corosio::endpoint const&, Clock::time_point) const noexcept -> bool {
                return false;
            }
            auto create(quic::SessionHandle, Registry&, Bytes, ngtcp2::ngtcp2_pkt_hd const&, corosio::endpoint const&,
                        Clock::time_point) noexcept -> std::expected<Session*, int> {
                return std::unexpected(ngtcp2::err_callback_failure);
            }
            auto application_drained(quic::SessionHandle, Session const&) const noexcept -> bool { return joined; }
            auto failed(quic::SessionHandle, int error) noexcept -> void { failure = error; }
            auto destroy(quic::SessionHandle, Session&) noexcept -> void {
                if (bundle && bundle->tls) {
                    auto rc = bundle->tls->ech_retry_configs();
                    if (!rc.empty()) ech_retry_configs.assign(rc.begin(), rc.end());
                }
                bundle.reset();
            }
        };
        using Port = quic::DatagramPort<Factory, 1, 8, 8, true>;
    public:
        using Driver = net::DatagramDriver<Wire<Port>, Socket>;
        using Channel = TcpChannel;
        struct Packet {
            Destination peer;
            std::vector<Byte> bytes;
        };
        // The caller owns this object in its read coroutine. Unregister
        // by generation on every exit, including cancellation. No pointer
        // into the relocating association map survives a suspension.
        class Reader {
            friend class Client;
            Client& client_;
            Flow flow_;
            std::span<Byte> bytes_;
            std::size_t written_{};
        public:
            Reader(Client& client, Flow flow, std::span<Byte> bytes) noexcept
                : client_(client), flow_(flow), bytes_(bytes) {
                if (auto* q = client.queue(flow); q && !q->reader) q->reader = this;
            }
            Reader(Reader const&) = delete;
            auto operator=(Reader const&) -> Reader& = delete;
            ~Reader() {
                if (auto* q = client_.queue(flow_); q && q->reader == this) q->reader = nullptr;
            }
            auto written(this Reader const& self) noexcept -> std::size_t { return self.written_; }
        };
    private:
        struct Queue {
            std::uint64_t generation;
            std::unique_ptr<std::deque<Packet>> packets;
            Reader* reader{};
            bool closed{};
            explicit Queue(std::uint64_t gen) : generation(gen) {}
        };

        ClientProfile const& profile_;
        corosio::io_context& context_;
        Socket socket_;
        corosio::endpoint local_{}, peer_{};
        containers::FlatIdMap<std::uint64_t, Queue> inbox_;
        std::size_t buffered_{}, count_{};
        Factory factory_;
        Port port_{factory_};
        Wire<Port> wire_{port_, profile_.binding()};
        Driver driver_{socket_, wire_};
        net::UdpRebind rebind_;
        bool started_{};

        auto queue(Flow flow) noexcept -> Queue* {
            auto it = inbox_.find(flow.id);
            if (it == inbox_.end() || it->second.generation != flow.generation) return nullptr;
            return &it->second;
        }
        auto release(std::size_t bytes) noexcept -> void {
            auto const& binding = profile_.binding();
            if (bytes && binding.factory->reserve_payload)
                binding.factory->release_payload(binding.configuration(), bytes);
            buffered_ -= bytes;
        }
        auto deliver(Flow flow, Destination const& peer, Bytes bytes) -> int {
            auto* q = queue(flow);
            if (!q || q->closed) return NX_QUIC_DENIED;
            if (auto* reader = q->reader; reader && (!q->packets || q->packets->empty())) {
                // nx_uot_write is atomic on a short destination. Once a
                // packet is queued, later arrivals must not overtake it.
                auto available = reader->bytes_.subspan(reader->written_);
                if (auto n = datagram(peer, bytes).write(available)) {
                    reader->written_ += n;
                    driver_.changed().set();
                    return NX_QUIC_OK;
                }
            }
            auto const& binding = profile_.binding();
            auto cap = binding.settings.queued_packets;
            if (count_ >= (cap ? cap : 1024) ||
                (!cap && (buffered_ + bytes.size() > 1024 * 1024 ||
                          (inbox_.size() > 1 && q->packets && q->packets->size() >= 512)))) return NX_QUIC_BLOCKED;
            if (bytes.size() && binding.factory->reserve_payload &&
                binding.factory->reserve_payload(binding.configuration(), bytes.size())) return NX_QUIC_BLOCKED;
            if (!q->packets) q->packets = std::make_unique<std::deque<Packet>>();
            q->packets->push_back({peer, {bytes.begin(), bytes.end()}});
            buffered_ += bytes.size();
            ++count_;
            driver_.changed().set();
            return NX_QUIC_OK;
        }

        auto routes() noexcept -> Routes {
            return {
                .context = this,
                .deliver = [](void* p, Flow f, Destination const& peer, Bytes bytes) noexcept -> int {
                    return static_cast<Client*>(p)->deliver(f, peer, bytes);
                },
                .close = [](void* p, Flow f) noexcept {
                    auto& self = *static_cast<Client*>(p);
                    if (auto* queue = self.queue(f)) queue->closed = true;
                    self.driver_.changed().set();
                },
                .changed = [](void* p, bool) noexcept { static_cast<Client*>(p)->driver_.notify(); }
            };
        }

        static auto next_lane() noexcept -> Byte {
            static std::atomic<Byte> lane{};
            static Byte const seed = [] {
                Byte random{};
                (void)crypto::random_bytes({&random, 1});
                return random;
            }();
            return static_cast<Byte>(seed + lane.fetch_add(1, std::memory_order_relaxed));
        }
        auto start_prepared(corosio::endpoint peer, quic::EchConfig const* ech, platform::SocketDeadline deadline)
            -> std::expected<void, std::string> {
            local_ = socket_.local_endpoint();
            auto reserved = port_.registry().reserve();
            if (!reserved) { socket_.close(); return std::unexpected("QUIC connection capacity exhausted"); }
            struct Reservation {
                Client& owner;
                quic::SessionHandle id;
                bool committed = false;
                ~Reservation() {
                    if (committed) return;
                    owner.factory_.bundle.reset();
                    (void)owner.port_.registry().release(id);
                    owner.socket_.close();
                }
            } reservation{*this, *reserved};
            std::array<Byte, 8> source_bytes;
            std::array<Byte, 16> destination_bytes;
            if (!crypto::random_bytes(source_bytes) || !crypto::random_bytes(destination_bytes) ||
                !port_.registry().insert(*reserved, source_bytes))
                return std::unexpected("cannot create QUIC connection identifiers");
            destination_bytes[0] = next_lane();
            auto tls = profile_.tls_client(peer, ech);
            if (!tls) return std::unexpected(tls.error());
            auto const& binding = profile_.binding();
            auto settings = Profile::settings(binding.transport, binding.overhead);
            auto parameters = binding.parameters();
            if (!settings || !parameters) return std::unexpected("invalid QUIC transport configuration");
            if (auto result = wire_.initialize(peer.port()); !result) return result;
            auto& bundle = factory_.bundle;
            bundle = std::make_unique<Bundle>(std::move(*tls), port_.registry(), *reserved, routes(), local_, binding);
            if (!bundle->app.configured()) return std::unexpected("QUIC application rejected the transport");
            ngtcp2::ngtcp2_cid source{}, destination{};
            ngtcp2::ngtcp2_cid_init(&source, source_bytes.data(), source_bytes.size());
            ngtcp2::ngtcp2_cid_init(&destination, destination_bytes.data(), destination_bytes.size());
            auto now = Clock::now();
            if (now >= deadline) return std::unexpected("QUIC connection deadline expired");
            if (deadline != platform::SocketDeadline::max())
                settings->handshake_timeout = std::min(settings->handshake_timeout, static_cast<std::uint64_t>(
                    std::chrono::duration_cast<std::chrono::nanoseconds>(deadline - now).count()));
            auto rc = bundle->session.start(false, destination, source, peer, *settings, *parameters,
                                            bundle->memory.transport(), now);
            if (rc || !port_.attach(*reserved, bundle->session)) return std::unexpected("cannot initialize QUIC connection");
            auto keepalive = static_cast<std::uint64_t>(binding.settings.keepalive_ms) * 1000000;
            ngtcp2_abi::ngtcp2_conn_set_keep_alive_timeout(bundle->session.transport().native(), keepalive);
            reservation.committed = true;
            peer_ = peer;
            started_ = true;
            driver_.notify();
            return {};
        }
    public:
        Client(corosio::io_context& context, ClientProfile const& profile)
            : profile_(profile), context_(context), socket_(context) {}
        Client(Client const&) = delete;
        auto operator=(Client const&) -> Client& = delete;
        ~Client() {
            if (factory_.bundle) { finish(); joined(); }
            release(buffered_);
        }
        auto socket() noexcept -> Socket& { return socket_; }
        auto driver() noexcept -> Driver& { return driver_; }
        auto application() noexcept -> Gateway& { return factory_.bundle->app; }

        auto start(corosio::endpoint peer, platform::SocketBinding const* binding, quic::EchConfig const* ech,
                   platform::SocketDeadline deadline, std::error_code* socket_error) -> std::expected<void, std::string> {
            if (started_) return std::unexpected("QUIC client already started");
            auto prepared = net::prepare_datagram_client(socket_, peer, binding, deadline, socket_error);
            if (!prepared) return prepared;
            return start_prepared(peer, ech, deadline);
        }
        auto start_protected(corosio::endpoint peer, platform::SocketBinding const& binding,
                             quic::EchConfig const* ech, platform::SocketDeadline deadline,
                             std::error_code& error) -> capy::task<std::expected<void, std::string>> {
            if (started_) co_return std::unexpected("QUIC client already started");
            error = co_await net::prepare_protected_udp(socket_, peer, binding, deadline);
            if (error) co_return std::unexpected(error.message());
            co_return start_prepared(peer, ech, deadline);
        }
        auto run() -> capy::task<capy::results<>> { return driver_.run(); }
        auto ready(Clock::time_point deadline) -> capy::task<bool> {
            while (factory_.bundle && !application().stopping()) {
                if (application().available()) co_return true;
                driver_.changed().clear();
                auto [error] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (error || !driver_.running()) co_return false;
            }
            co_return false;
        }
        auto retryable_handshake(Clock::time_point deadline) const noexcept -> bool {
            if (factory_.bundle && factory_.bundle->app.handshake_complete()) return false;
            if (factory_.failure) return factory_.failure == ngtcp2::err_handshake_timeout;
            auto const& failure = driver_.failure();
            if (!failure) return Clock::now() >= deadline;
            auto* socket = std::get_if<net::DatagramFailure>(&*failure);
            return socket && (platform::network::retry_interface_error(socket->system) ||
                              socket->system == std::errc::connection_refused);
        }
        auto ech_retry_configs() const noexcept -> Bytes {
            if (factory_.bundle && factory_.bundle->tls) {
                auto rc = factory_.bundle->tls->ech_retry_configs();
                if (!rc.empty()) return rc;
            }
            return factory_.ech_retry_configs;
        }
        auto can_active_migrate() const noexcept -> bool {
            return started_ && !socket_.is_layered() && driver_.running() && factory_.bundle &&
                factory_.bundle->app.authenticated() && factory_.bundle->session.can_active_migrate();
        }
        auto migrate(platform::SocketBinding const* binding) -> std::expected<void, std::string> {
            if (!can_active_migrate()) return std::unexpected("QUIC connection cannot actively migrate");
            return rebind_.migrate(context_, socket_, driver_, local_, peer_, binding, platform::SocketDeadline::max(),
                [this](corosio::endpoint const& next) {
                    return can_active_migrate() && factory_.bundle->session.migrate_immediate(next, peer_, Clock::now());
                });
        }
        auto open(Destination const& target) -> std::expected<Opened, int> {
            auto result = application().open_outbound(target);
            if (result && !result->channel) {
                auto [it, created] = inbox_.try_emplace(result->flow.id, result->flow.generation);
                if (!created) {
                    application().close_flow(result->flow);
                    return std::unexpected(NX_QUIC_ERROR);
                }
            }
            driver_.notify();
            return result;
        }
        auto packet(Flow flow) noexcept -> Packet const* {
            auto* q = queue(flow);
            return !q || !q->packets || q->packets->empty() ? nullptr : &q->packets->front();
        }
        auto consume(Flow flow) noexcept -> void {
            auto& q = *queue(flow);
            release(q.packets->front().bytes.size());
            --count_;
            q.packets->pop_front();
        }
        auto active(Flow flow) noexcept -> bool {
            auto* q = queue(flow);
            return q && !q->closed && driver_.running() && !application().stopping();
        }
        auto close_udp(Flow flow) noexcept -> void {
            if (auto* q = queue(flow)) {
                if (q->packets) {
                    count_ -= q->packets->size();
                    std::size_t bytes{};
                    for (auto const& packet : *q->packets) bytes += packet.bytes.size();
                    release(bytes);
                }
                inbox_.erase(flow.id);
            }
            if (factory_.bundle) application().close_flow(flow);
        }
        auto begin_shutdown() noexcept -> void { rebind_.cancel(); port_.begin_shutdown(); driver_.notify(); }
        auto shutdown_drained() const noexcept -> bool { return port_.quiescent(); }
        auto shutdown_failed() const noexcept -> bool {
            return port_.shutdown_unsent() || port_.shutdown_failure().has_value() || driver_.failure().has_value();
        }
        auto finish() noexcept -> void {
            rebind_.cancel();
            driver_.changed().set();
            driver_.finish();
        }
        auto joined() noexcept -> void {
            factory_.joined = true;
            if (driver_.drained()) { port_.stop(); port_.drain(); }
            else port_.maintain();
            driver_.changed().set();
        }
        auto drained() const noexcept -> bool { return !driver_.running() && port_.drained(); }
    };
}
