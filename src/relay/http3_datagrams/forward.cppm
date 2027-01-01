module;
#include "../../../include/nexus/protocol_quic_tunnel.h"
export module relay.http3_datagrams.forward;
import std;
import relay;
import relay.session_quota;
import relay.http3_datagrams.binding;
import relay.http3_datagrams.streams;
import relay.http3_datagrams.network;
import relay.http3_datagrams.session;
import quic.tls_server;
import nghttp3;
import net.udp_socket;
import platform.socket_fast_io;
import platform.socket_options;
import dns.local_config;
import dns.corosio_local;
import capy;
import corosio;

export namespace relay::http3_datagrams {
    struct ListenerConfig {
        Binding binding;
        std::size_t native_bytes;
        std::chrono::milliseconds dns_timeout;
        relay::TrafficProtocol udp, ip;
    };

    // Owned by one listener, shared by its serial executor. Only a blocked
    // association needs private receive storage across a suspension.
    struct ListenerResources {
        std::unique_ptr<std::uint8_t[]> buffer;
        bool device_bound = false;
        auto scratch(this ListenerResources& self) -> std::span<std::uint8_t> {
            if (!self.buffer) self.buffer = std::make_unique_for_overwrite<std::uint8_t[]>(65535);
            return {self.buffer.get(), 65535};
        }
    };

    // DNS resolution and UDP readiness share a single cancellable task per
    // fixed peer. The stream and the task retire independently. A completion
    // checks the plugin's generation before reporting a candidate or status.
    class ServerHost {
        struct Flow {
            std::int64_t stream;
            SessionQuota::Lease quota;
            TrafficRegistration traffic;
            bool ip;
        };
        struct Association {
            nx_quic_flow flow;
            std::int64_t stream;
            nx_destination target;
            std::uint32_t flags;
            std::unique_ptr<dns::detail::DirectLocalResolver> resolver;
            std::stop_source stop;
            net::UdpSocket socket;
            net::UdpEndpoint peer{};
            corosio::udp_socket watch;
            capy::async_event writable;
            bool done = false, blocked = false;

            Association(corosio::io_context& context, nx_quic_flow flow, nx_quic_target target, std::uint32_t flags)
                : flow(flow), stream(target.stream), target(*target.address), flags(flags), watch(context) {}
            auto cancel(this Association& self) noexcept -> void {
                if (self.done || !self.stop.request_stop()) return;
                if (self.resolver) self.resolver->cancel();
                self.watch.cancel();
                self.writable.set();
            }
        };
        corosio::io_context& context_;
        ListenerConfig const& config_;
        dns::LocalSnapshotSource& snapshots_;
        Server& accounting_;
        net::UdpEndpoint source_;
        std::vector<std::optional<Flow>> flows_;
        std::vector<std::unique_ptr<Association>> routes_;
        std::size_t active_ = 0;
        ListenerResources& resources_;

        auto find(this ServerHost& self, std::int64_t id) noexcept -> std::optional<Flow>* {
            for (auto& item : self.flows_) if (item && item->stream == id) return &item;
            return nullptr;
        }
        auto lookup(this ServerHost& self, nx_quic_flow flow) noexcept -> Association* {
            for (auto const& item : self.routes_)
                if (item && !item->done && item->flow.id == flow.id && item->flow.generation == flow.generation)
                    return item.get();
            return nullptr;
        }
        auto admit(this ServerHost& self, std::int64_t stream, std::uint16_t port, bool ip) -> bool {
            if (self.hooks.stopped || (ip && self.resources_.device_bound)) return false;
            auto slot = std::ranges::find_if(self.flows_, [](auto const& f) { return !f; });
            if (slot == self.flows_.end()) return false;
            auto quota = self.accounting_.acquire_session();
            if (!quota) return false;
            auto protocol = ip ? self.config_.ip : self.config_.udp;
            slot->emplace(stream, std::move(*quota),
                self.accounting_.track_traffic(protocol, ConnectPath::datagrams, self.source_, port, true), ip);
            if (ip) self.resources_.device_bound = true;
            return true;
        }
        auto close(this ServerHost& self, std::int64_t id) noexcept -> void {
            if (auto* slot = self.find(id)) {
                if ((*slot)->ip) self.resources_.device_bound = false;
                slot->reset();
            }
        }
        auto count(this ServerHost& self, std::int64_t id, bool upstream, std::size_t size) noexcept -> void {
            if (auto* slot = self.find(id)) (*slot)->traffic.count(upstream, size, false);
        }
        auto deliver(this ServerHost& self, nx_quic_flow flow, Bytes bytes) -> int {
            auto* item = self.lookup(flow);
            if (!item || item->stop.stop_requested() || !item->peer.port) return NX_QUIC_ERROR;
            auto sent = item->socket.send(item->peer, bytes);
            if (sent) {
                self.count(item->stream, true, bytes.size());
                return NX_QUIC_OK;
            }
            auto error = sent.error();
            if (error == std::errc::message_size || error == std::errc::resource_unavailable_try_again ||
                error == std::errc::operation_would_block) return NX_QUIC_BLOCKED;
            return NX_QUIC_ERROR;
        }
        auto choose(this ServerHost& self, Association& item, std::uint8_t family,
                    std::array<std::uint8_t, 16> const& ip) -> bool {
            nx_socket_address peer{.ip = {.family = family}, .port = item.target.port};
            std::ranges::copy(ip, peer.ip.bytes);
            if (self.config_.binding.tunnel->allow_peer(self.hooks.connection, item.flow, &peer) != 1)
                return false;
            item.peer = {family, ip, peer.port};
            return true;
        }
        auto resolve(this ServerHost& self, Association& item) -> capy::task<bool> {
            auto const& dst = item.target;
            if (dst.family) {
                std::array<std::uint8_t, 16> ip{};
                std::copy_n(dst.host, dst.length, ip.begin());
                co_return self.choose(item, dst.family, ip);
            }
            auto snapshot = self.snapshots_.acquire();
            if (!snapshot) co_return false;
            item.resolver = std::make_unique<dns::detail::DirectLocalResolver>(self.context_, snapshot->config,
                snapshot->hosts, dns::detail::AddressStrategy::prefer_ipv4);
            auto result = co_await item.resolver->resolve(
                std::string(reinterpret_cast<char const*>(dst.host), dst.length), Clock::now() + self.config_.dns_timeout);
            item.resolver.reset();
            if (item.stop.stop_requested() || !result) co_return false;
            for (auto const& candidate : *result) {
                if (candidate.size != 4 && candidate.size != 16) continue;
                if (self.choose(item, candidate.size == 4 ? 4 : 6, candidate.bytes)) co_return true;
            }
            co_return false;
        }
        static auto bind_socket(Association& item) -> bool {
            if (!item.socket.bind({.family = item.peer.family})) return false;
            auto handle = item.socket.socket_handle();
            if ((item.flags & NX_QUIC_DONT_FRAGMENT) && !platform::disable_udp_fragmentation(handle)) return false;
            auto duplicate = platform::duplicate_socket_handle(handle);
            if (!duplicate) return false;
            using Native = decltype(item.watch.native_handle());
            if (*duplicate > static_cast<std::uintptr_t>(std::numeric_limits<Native>::max()) ||
                item.watch.assign(static_cast<Native>(*duplicate))) {
                platform::close_unadopted_socket(*duplicate);
                return false;
            }
            return true;
        }
        auto abort(this ServerHost& self, std::int64_t id) noexcept -> void {
            auto* stream = self.hooks.streams.find(id);
            if (!stream || stream->closed) return;
            self.hooks.streams.abort(*stream, nghttp3::h3_request_cancelled);
            if (!self.hooks.application.stopping() && self.hooks.application.flush_pending()) self.stop();
            self.hooks.changed();
        }
        auto run(this ServerHost& self, Association& item) -> capy::task<> {
            // route_udp is a synchronous submission. Even a numeric target
            // must not complete inside the plugin's admission callback.
            co_await capy::yield_to_executor();
            if (item.stop.stop_requested()) co_return;
            bool resolved = co_await self.resolve(item);
            if (item.stop.stop_requested()) co_return;
            auto* connection = self.hooks.connection;
            auto& tunnel = *self.config_.binding.tunnel;
            auto ready = resolved && bind_socket(item);
            auto result = tunnel.upstream_ready(connection, item.flow, ready ? NX_QUIC_OK : NX_QUIC_DENIED);
            if (result || self.hooks.application.flush_pending()) { self.stop(); co_return; }
            self.hooks.changed();
            if (!ready) co_return;
            Packet retained;
            while (!item.stop.stop_requested()) {
                auto [ec] = co_await item.watch.wait(corosio::wait_type::read);
                if (item.stop.stop_requested()) co_return;
                if (ec) break;
                auto buffer = self.resources_.scratch();
                auto packet = item.socket.receive(buffer);
                if (!packet) break;
                if (!*packet || !(**packet).valid || (**packet).source != item.peer) continue;
                auto payload = Bytes(buffer).first((**packet).size);
                for (;;) {
                    item.writable.clear();
                    auto rc = tunnel.send(connection, item.flow, nullptr, {payload.data(), payload.size()}, now_ns());
                    if (rc == NX_QUIC_OK) {
                        self.count(item.stream, false, payload.size());
                        self.hooks.changed();
                        break;
                    }
                    if (rc != NX_QUIC_BLOCKED) { self.abort(item.stream); co_return; }
                    if (payload.data() == buffer.data()) {
                        retained.assign_range(payload);
                        payload = retained;
                    }
                    item.blocked = true;
                    auto [interrupted] = co_await item.writable.wait();
                    item.blocked = false;
                    if (item.stop.stop_requested() || interrupted) co_return;
                }
            }
            self.abort(item.stream);
        }
        auto begin(this ServerHost& self, nx_quic_flow flow, nx_quic_target target, std::uint32_t flags) -> int {
            auto const& dst = *target.address;
            if (!dst.port || !dst.length || dst.network != NX_UDP ||
                (dst.family && !((dst.family == 4 && dst.length == 4) || (dst.family == 6 && dst.length == 16))))
                return NX_QUIC_ERROR;
            auto slot = std::ranges::find_if(self.routes_, [](auto const& item) { return !item || item->done; });
            if (slot == self.routes_.end()) return NX_QUIC_BLOCKED;
            *slot = std::make_unique<Association>(self.context_, flow, target, flags);
            auto* item = slot->get();
            ++self.active_;
            auto finish = [&self, item]() noexcept {
                item->done = true;
                item->watch.close();
                item->socket.close();
                --self.active_;
                self.hooks.changed();
            };
            try {
                capy::run_async(self.context_.get_executor(), item->stop.get_token(), finish,
                    [&self, item, finish](std::exception_ptr) noexcept {
                        if (!item->stop.stop_requested()) self.abort(item->stream);
                        finish();
                    })(self.run(*item));
            } catch (...) {
                finish();
                return NX_QUIC_ERROR;
            }
            return NX_QUIC_OK;
        }
        auto callbacks(this ServerHost& self, Device* port) -> Forward {
            return {
                .context = &self,
                .open = [](void* raw, std::int64_t id, std::uint16_t port, bool ip) {
                    return static_cast<ServerHost*>(raw)->admit(id, port, ip);
                },
                .close = [](void* raw, std::int64_t id) noexcept { static_cast<ServerHost*>(raw)->close(id); },
                .route = [](void* raw, nx_quic_flow flow, nx_quic_target target, std::uint32_t flags) {
                    return static_cast<ServerHost*>(raw)->begin(flow, target, flags);
                },
                .deliver = [](void* raw, nx_quic_flow flow, Bytes input) {
                    return static_cast<ServerHost*>(raw)->deliver(flow, input);
                },
                .cancel = [](void* raw, nx_quic_flow flow) noexcept {
                    if (auto* item = static_cast<ServerHost*>(raw)->lookup(flow)) item->cancel();
                },
                .writable = [](void* raw, std::int64_t id) noexcept {
                    for (auto const& item : static_cast<ServerHost*>(raw)->routes_)
                        if (item && item->blocked && item->stream == id) item->writable.set();
                },
                .stopping = [](void* raw) noexcept {
                    for (auto const& route : static_cast<ServerHost*>(raw)->routes_) if (route) route->cancel();
                },
                .device = port
            };
        }

    public:
        Session<quic::TlsServer> hooks;
        ServerHost(corosio::io_context& context, quic::TlsServer& tls, ListenerConfig const& config,
                   dns::LocalSnapshotSource& snapshots, nghttp3::nghttp3_mem const& memory, Registry registry,
                   Notification notify, Device* port, Server& accounting, net::UdpEndpoint source,
                   ListenerResources& resources)
            : context_(context), config_(config), snapshots_(snapshots), accounting_(accounting), source_(source),
              flows_(config.binding.settings.max_streams), routes_(flows_.size()), resources_(resources),
              hooks(tls, config.binding, memory, registry, notify, true, callbacks(port)) {}

        auto poll_ip(this ServerHost& self) -> bool {
            auto id = self.hooks.ip_stream;
            auto* stream = self.hooks.streams.find(id);
            if (!stream || !stream->port || self.hooks.stopped) return true;
            auto& port = *stream->port;
            auto rc = port.poll([&](Bytes packet) {
                nx_ip_packet value{packet.data(), packet.size(), static_cast<std::uint8_t>(packet.front() >> 4)};
                auto sent = self.config_.binding.ip->send_ip(self.hooks.connection, id, port.generation(),
                    port.network.revision, &value, 1);
                if (sent == 1) self.count(id, false, packet.size());
                return sent;
            });
            if (auto uploaded = port.received()) self.count(id, true, uploaded);
            return rc;
        }
        auto maintain(this ServerHost& self) -> void {
            for (auto const& item : self.flows_)
                if (item && item->traffic.close_requested()) self.abort(item->stream);
            for (auto const& item : self.routes_) if (item && item->blocked) item->writable.set();
        }
        auto withdraw_ip(this ServerHost& self) noexcept -> void {
            if (!self.hooks.connection || !self.config_.binding.has_link()) return;
            if (self.config_.binding.ip->withdraw(self.hooks.connection)) self.stop();
            else self.hooks.changed();
        }
        auto stop(this ServerHost& self) noexcept -> void {
            self.hooks.stopping();
            self.hooks.application.request_stop();
        }
        [[nodiscard]] auto drained(this ServerHost const& self) noexcept -> bool {
            return self.hooks.stopped && !self.active_;
        }
        [[nodiscard]] auto clean(this ServerHost const& self) noexcept -> bool {
            return self.drained() && self.hooks.application.clean();
        }
    };
}
