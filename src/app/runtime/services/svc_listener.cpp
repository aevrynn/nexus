module;
#include "../../../../include/nexus/protocol_services.h"
module cli.proxy_services;
import std;
import capy;
import corosio;
import containers.flat_hash_map;
import cli.svc_listener_state;
import logging;
import logging.cli;
import relay.plugin;
import tls.profiles;
import tls.server_credential;
import tls.corosio_server_handshake;
import cli.mesh_outbound;
import websocket.frame;
import websocket.handshake;

namespace cli::service_listener {
    namespace {
        struct Listener {
            corosio::io_context& io;
            nx_service_listener_v2 const& api;
            void* config;
            nx_service_plan plan;
            nx_service_channel_v1 channel;
            websocket::Frames const* frames;
            websocket::Handshake const* upgrade;
            std::optional<tls::ServerCredential> credential;
            std::vector<Destination> destinations;
            std::vector<mesh_outbound::ActivityPin> endpoint_pins;
            decltype(nx_service_channel_v1::known_peer) lookup_peer;
            corosio::tcp_acceptor acceptor;
            std::optional<corosio::udp_socket> udp;
            containers::FlatHashMap<std::uint64_t, Connection*> clients;
            std::stop_source cancellation;
            std::size_t tasks{}, pending{};
            bool restart{}, active{};
            std::uint64_t next_id{1};

            Listener(corosio::io_context& executor, nx_service_listener_v2 const& listener, void* application,
                     Binding&& binding, decltype(nx_service_channel_v1::known_peer) known)
                : io(executor), api(listener), config(application), plan(binding.plan),
                  channel{NX_SERVICE_CHANNEL_ABI, sizeof(nx_service_channel_v1), this, send,
                          (plan.flags & NX_SERVICE_PEER_DIRECTORY) ? known_peer : nullptr, json_fields},
                  frames(binding.frames), upgrade(binding.handshake), credential(std::move(binding.credential)), destinations(std::move(binding.destinations)),
                  lookup_peer(known), acceptor(io) {
                endpoint_pins.reserve(plan.peer_endpoint_count);
                for (auto tag:std::span(plan.peer_endpoints,plan.peer_endpoint_count))
                    endpoint_pins.push_back(mesh_outbound::pin_activity(std::string(view(tag))));
            }

            static auto known_peer(void* context,nx_option_text tag,std::uint8_t const* key,std::size_t length) noexcept -> int {
                if (!tag.data || !tag.size) return 0;
                auto& self=*static_cast<Listener*>(context);
                auto names=std::span(self.plan.peer_endpoints,self.plan.peer_endpoint_count);
                return std::ranges::contains(names,view(tag),[](auto endpoint){return view(endpoint);}) &&
                    self.lookup_peer(context,tag,key,length);
            }

            Listener(Listener const&) = delete;
            auto operator=(Listener const&) -> Listener& = delete;

            static auto cancel(void* context, bool restart) noexcept -> void {
                auto& self = *static_cast<Listener*>(context);
                if (!restart) self.restart = false;
                if (self.cancellation.stop_requested()) return;
                if (!self.active && restart) return;
                self.restart = restart;
                self.active = false;
                self.cancellation.request_stop();
                self.acceptor.cancel();
                if (self.udp) self.udp->cancel();
                for (auto& [id, client] : self.clients) client->close();
            }

            auto completed(this Listener& self) noexcept -> void {
                if (--self.tasks || !self.restart) return;
                // The last old-generation completion owns this transition.
                // Reuse the bound ports and private identity, but never the
                // previous session ids, timers or pending HTTP decisions.
                self.restart = false;
                self.cancellation = std::stop_source{};
                start(&self);
            }

            ~Listener() {
                // Do not stop a shared context. TLS, upgrades, timers and
                // outbound HTTP requests share this cancellation scope.
                cancel(this, false);
                acceptor.close();
                if (udp) udp->close();
                while (tasks) {
                    if (io.stopped()) io.restart();
                    (void)io.run_one();
                }
            }

            static auto send(void* context, std::uint64_t id, std::uint8_t const* prefix, std::size_t header,
                             std::uint8_t const* body, std::size_t size, int finish) noexcept -> int {
                auto& self = *static_cast<Listener*>(context);
                if (self.cancellation.stop_requested() || (header && !prefix) || (size && !body) ||
                    size > PTRDIFF_MAX - 10 || header > PTRDIFF_MAX - 10 - size) return 0;
                auto it = self.clients.find(id);
                if (it == self.clients.end()) return 0;
                return it->second->enqueue({prefix, header}, {body, size}, self.plan.queue_limit, finish != 0);
            }

            auto submit(this Listener& self, capy::task<> task) -> void {
                ++self.tasks;
                auto done = [&self]() noexcept { self.completed(); };
                try {
                    capy::run_async(self.io.get_executor(), self.cancellation.get_token(), done,
                        [&self](std::exception_ptr) noexcept {
                            cancel(&self, false);
                            self.completed();
                        })(std::move(task));
                } catch (...) {
                    --self.tasks;
                    throw;
                }
            }

            auto tick(this Listener& self) -> capy::task<> {
                while (!self.cancellation.stop_requested()) {
                    auto [error] = co_await corosio::delay(std::chrono::milliseconds(self.plan.timer_ms));
                    if (error || self.cancellation.stop_requested()) break;
                    self.api.timer(self.config, now());
                }
            }

            auto packets(this Listener& self) -> capy::task<> {
                auto& socket = *self.udp;
                auto data = std::make_unique_for_overwrite<std::uint8_t[]>(self.plan.datagram_bytes);
                auto buffer = std::span(data.get(), self.plan.datagram_bytes);
                while (!self.cancellation.stop_requested()) {
                    corosio::endpoint from;
                    auto [error, n] = co_await socket.recv_from(capy::mutable_buffer(buffer.data(), buffer.size()), from);
                    if (self.cancellation.stop_requested()) break;
                    if (error) {
                        auto [stopped] = co_await corosio::delay(std::chrono::milliseconds(100));
                        if (stopped) break;
                        continue;
                    }
                    if (n > buffer.size()) continue;
                    nx_socket_address source{.port = from.port()};
                    if (from.address().is_v4()) {
                        source.ip.family = 4;
                        std::ranges::copy(from.address().to_v4().to_bytes(), source.ip.bytes);
                    } else {
                        source.ip.family = 6;
                        std::ranges::copy(from.address().to_v6().to_bytes(), source.ip.bytes);
                    }
                    nx_buffer out{buffer.data(), buffer.size()};
                    if (self.api.datagram(self.config, &source, buffer.data(), n, &out) <= 0) continue;
                    if (out.base != buffer.data() || out.capacity != buffer.size() || !nx_buffer_valid(&out)) continue;
                    (void)co_await socket.send_to(capy::const_buffer(out.base + out.offset, out.length), from);
                }
            }

            static auto write_loop(Connection& connection) -> capy::task<capy::results<>> {
                while (!connection.closed) {
                    if (connection.queue.empty()) {
                        if (connection.draining) break;
                        connection.wake.clear();
                        auto [error] = co_await connection.wake.wait();
                        if (error) break;
                        continue;
                    }
                    if (!co_await connection.stream.send(connection.queue.begin_write())) break;
                    connection.queue.finish_write();
                }
                connection.close();
                co_return capy::results<>{};
            }

            auto request(this Listener& self, Connection& connection, void* session, nx_service_request next)
                -> capy::task<int> {
                // A displaced connection may be waiting on an independent
                // outbound socket. Cancel it immediately, keeping storage
                // alive until the request and its stop callback have drained.
                std::stop_source stop;
                std::stop_callback shutdown{self.cancellation.get_token(), [&stop]() noexcept { stop.request_stop(); }};
                connection.pending_request = &stop;
                struct Reset {
                    Connection& connection;
                    ~Reset() { connection.pending_request = nullptr; }
                } reset{connection};
                while (next.destination < self.destinations.size() && !stop.stop_requested()) {
                    auto reply = co_await capy::run(stop.get_token())(
                        post(self.io, self.destinations[next.destination], next));
                    if (connection.closed || connection.draining || stop.stop_requested()) break;
                    nx_http_message response{.body = http_text(reply.body), .status = reply.status, .version = 1};
                    next = {};
                    std::size_t consumed{};
                    auto status = self.api.step(session, nullptr, 0, &consumed, &response, &next);
                    if (consumed) break;
                    if (status != NX_WAIT) co_return status;
                }
                co_return -1;
            }

            auto read_loop(this Listener& self, Connection& connection, void* session)
                -> capy::task<capy::results<>> {
                std::array<std::uint8_t, 16640> buffer;
                Bytes data;
                while (!connection.closed && !connection.draining && !self.cancellation.stop_requested()) {
                    if (data.empty()) {
                        auto n = co_await connection.stream.read(buffer);
                        if (!n || !*n) break;
                        data = std::span(buffer).first(*n);
                        if (connection.closed || connection.draining || self.cancellation.stop_requested()) break;
                    }
                    std::size_t consumed{};
                    nx_service_request request{};
                    auto status = self.api.step(session, data.data(), data.size(), &consumed, nullptr, &request);
                    if (!consumed || consumed > data.size()) break;
                    data = data.subspan(consumed);
                    // An asynchronous exchange pauses only the requesting
                    // reader. Keep the already read suffix until it resumes.
                    if (status == NX_WAIT) status = co_await self.request(connection, session, request);
                    if (status != NX_READY) break;
                }
                if (!connection.draining || self.cancellation.stop_requested()) connection.close();
                co_return capy::results<>{};
            }

            auto serve(this Listener& self, Socket socket) -> capy::task<> {
                struct Pending {
                    Listener& state;
                    bool active{true};
                    auto leave(this Pending& guard) noexcept -> void {
                        if (std::exchange(guard.active, false)) --guard.state.pending;
                    }
                    ~Pending() { leave(); }
                } pending{self};
                if (self.cancellation.stop_requested()) co_return;
                Connection connection(socket);
                auto& stream = connection.stream;
                auto deadline = Clock::now() + std::chrono::milliseconds(self.plan.handshake_ms);
                if (self.credential) {
                    auto start = now();
                    auto handshake = tls::make_server_handshake(*self.credential, start, start + self.plan.handshake_ms);
                    if (!handshake) co_return;
                    auto result = co_await tls::detail::server_handshake(socket, *handshake);
                    if (!result) co_return;
                    stream.transport.enable_tls(*result);
                }
                Upgrade decision{.status = 101};
                if (self.plan.upgrade.size) {
                    decision = co_await read_upgrade(stream, self.api, self.config, self.plan, self.upgrade, deadline);
                    if (!decision.status) co_return;
                }
                if (self.cancellation.stop_requested()) co_return;
                if (decision.status == 101 && self.plan.max_streams && self.clients.size() >= self.plan.max_streams)
                    decision.status = 503;
                if (decision.status != 101) {
                    if (self.plan.upgrade.size) {
                        auto wire = decision.response(self.plan);
                        (void)co_await stream.transport.send(bytes(wire), deadline);
                    }
                    co_return;
                }

                if (!decision.websocket_response.empty())
                    stream.use_websocket(*self.frames, self.plan.flags & NX_SERVICE_TEXT_FRAMES);
                auto id = self.next_id++;
                self.clients.try_emplace(id, &connection);
                pending.leave();
                struct Membership {
                    Listener& listener;
                    std::uint64_t id;
                    ~Membership() { listener.clients.erase(id); }
                } member{self, id};
                if (self.plan.upgrade.size) {
                    std::string plain;
                    auto wire = decision.websocket_response;
                    if (wire.empty()) { plain = decision.response(self.plan); wire = plain; }
                    if (!co_await stream.transport.send(bytes(wire), deadline)) co_return;
                    decision.response_owner.reset();
                }
                if (self.cancellation.stop_requested()) co_return;
                std::unique_ptr<void, decltype(self.api.close)> session{self.api.open(self.config, id), self.api.close};
                if (!session) co_return;
                (void)co_await capy::when_all(write_loop(connection), self.read_loop(connection, session.get()));
            }

            auto accept(this Listener& self) -> capy::task<> {
                while (!self.cancellation.stop_requested()) {
                    auto [error, socket] = co_await self.acceptor.accept();
                    if (self.cancellation.stop_requested()) break;
                    if (error) {
                        // Transient system resource pressure must not strand
                        // the listener or cause repeated immediate accepts.
                        auto [stopped] = co_await corosio::delay(std::chrono::milliseconds(100));
                        if (stopped) break;
                        continue;
                    }
                    if (self.plan.max_pending && self.pending >= self.plan.max_pending) continue;
                    ++self.pending;
                    self.submit(self.serve(std::move(socket)));
                }
            }

            [[nodiscard]] auto bind(this Listener& self, ListenerInfo& info) -> std::expected<void, std::string> {
                auto address = endpoint(self.plan.stream);
                if (auto ec = self.acceptor.open(address.address().family())) return std::unexpected("open: " + ec.message());
                if (auto ec = corosio::set_listener_address_reuse(self.acceptor)) return std::unexpected("option: " + ec.message());
                if (auto ec = self.acceptor.bind(address)) return std::unexpected("bind: " + ec.message());
                if (auto ec = self.acceptor.listen()) return std::unexpected("listen: " + ec.message());
                info.stream_port = self.acceptor.local_endpoint().port();

                if (self.plan.datagram.ip.family) {
                    auto address = endpoint(self.plan.datagram);
                    self.udp.emplace(self.io);
                    if (auto ec = self.udp->open(address.address().family())) return std::unexpected("UDP open: " + ec.message());
                    if (auto ec = self.udp->bind(address)) return std::unexpected("UDP bind: " + ec.message());
                    info.datagram_port = self.udp->local_endpoint().port();
                }
                auto key = attach(self.api, self.config, self.channel, view(self.plan.state_file));
                if (!key) return std::unexpected(std::move(key.error()));
                info.public_key = std::move(*key);
                return {};
            }

            static auto start(void* state) -> void {
                auto& self = *static_cast<Listener*>(state);
                if (self.active || self.cancellation.stop_requested()) return;
                self.active = true;
                self.submit(self.accept());
                if (self.udp) self.submit(self.packets());
                if (self.plan.timer_ms) self.submit(self.tick());
            }
        };
    }
}

namespace cli::svc_detail {
    auto PluginServiceState::attach_listener(this PluginServiceState& self, corosio::io_context& io)
        -> std::expected<void, std::string> {
        using namespace service_listener;
        auto const* api = nx_service_listener(self.profile->api->service);
        auto binding = Binding::prepare(*api, self.profile->configuration);
        if (!binding) return std::unexpected(std::move(binding.error()));
        auto instance = std::make_unique<Listener>(io, *api, self.profile->configuration, std::move(*binding), known_peer);
        if (auto bound = instance->bind(self.info); !bound) return bound;
        self.logs.emit(logging::Level::info, logging::Domain::core, 101, {},
            "service={} listening on TCP port {} (tls={}, UDP port={})", self.name,
            self.info.stream_port, instance->credential.has_value(), self.info.datagram_port);
        self.activate = Listener::start;
        self.cancel = Listener::cancel;
        self.listener = ServiceHandle::create(std::move(instance));
        return {};
    }
}
