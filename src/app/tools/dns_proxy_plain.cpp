module cli.dns_transports;
import std;
import capy;
import corosio;
import containers.flat_hash_map;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import net.connect_stage;
import cli.routed_packet_socket;
import relay;
import relay.session_quota;

namespace cli {
    namespace {
        using Clock = std::chrono::steady_clock;
        using Error = dns::detail::UdpError;
        using Answer = std::expected<dns::Response, Error>;
        using Snapshot = std::shared_ptr<dns::detail::TransportSnapshot const>;
        using Endpoint = corosio::endpoint;
        using Context = corosio::io_context;

        auto timed_out(DetourTimeout stage) noexcept -> std::unexpected<Error> {
            detour_timeout_counts()[std::to_underlying(stage)].fetch_add(1, std::memory_order_relaxed);
            return std::unexpected(Error::timeout);
        }

        auto record_connect_timeout(relay::Session const& session) noexcept -> void {
            detour_connect_timeout_counts()[std::to_underlying(session.connect_stage)].fetch_add(1, std::memory_order_relaxed);
        }

        struct Route {
            std::size_t outbound;
            dns::detail::TransportSnapshotRef snapshot;
            std::weak_ptr<relay::SharedOutbounds const> outbounds;
            bool require_outbounds;

            auto server(Context& io) const noexcept -> relay::Server* {
                if (!require_outbounds) return relay::Server::from_context(io);
                auto pinned = outbounds.lock();
                if (!pinned) return nullptr;
                relay::ScopedDnsOutboundsSelector select(pinned.get(), true);
                return relay::Server::from_context(io);
            }
        };

        // The TCP exchange also handles a valid TC reply. The original deadline,
        // server, route generation and transaction ID survive the UDP attempt.
        auto query_tcp(Context& io, relay::Server& server, std::size_t outbound, Snapshot snapshot,
                       Endpoint peer, dns::Question const& question, std::uint16_t id, dns::Bytes encoded,
                       Clock::time_point deadline, dns::InputBudget& budget,
                       std::stop_token stop, std::stop_token network) -> capy::task<Answer> {
            if (stop.stop_requested() || network.stop_requested()) co_return std::unexpected(Error::canceled);
            if (Clock::now() >= deadline) co_return std::unexpected(Error::timeout);
            auto lease = server.acquire_session();
            if (!lease) co_return std::unexpected(Error::budget_exhausted);
            relay::Session session(io);
            server.attach_session(session, std::move(*lease));
            session.dns_transport_override = std::move(snapshot);
            session.relaying = true;
            auto cancel = [&]() noexcept { session.close(); };
            struct Guard { relay::Session& s; ~Guard() { s.close(); } } guard{session};
            std::stop_callback network_changed(network, cancel);
            std::stop_callback canceled(stop, cancel);
            auto connected = co_await server.open_stream(session, outbound, peer, deadline);
            if (stop.stop_requested() || network.stop_requested()) co_return std::unexpected(Error::canceled);
            if (connected == relay::PacketConnectResult::timeout || Clock::now() >= deadline) {
                record_connect_timeout(session);
                co_return timed_out(DetourTimeout::connect);
            }
            if (connected != relay::PacketConnectResult::connected || !session.tunnel)
                co_return std::unexpected(Error::transport);

            // A single timer covers the entire exchange. Read the length first
            // so the response is budgeted before allocating its only buffer.
            auto stage = DetourTimeout::send;
            auto exchange = [&]() -> capy::task<Answer> {
                auto size = encoded.size();
                encoded.insert(encoded.begin(), {static_cast<std::uint8_t>(size >> 8), static_cast<std::uint8_t>(size)});
                if (!co_await session.tunnel->send(encoded)) co_return std::unexpected(Error::transport);
                stage = DetourTimeout::receive;
                dns::Bytes{}.swap(encoded);
                std::array<std::uint8_t, 2> header;
                std::span<std::uint8_t> dst(header);
                dns::Bytes body;
                std::optional<dns::InputBudget::Lease> held;
                for (;;) {
                    auto count = co_await session.tunnel->read(dst);
                    if (!count || !*count || *count > dst.size()) co_return std::unexpected(Error::transport);
                    dst = dst.subspan(*count);
                    if (!dst.empty()) continue;
                    if (!body.empty()) break;
                    auto length = (std::size_t{header[0]} << 8) | header[1];
                    if (length < 12) co_return std::unexpected(Error::protocol);
                    held = budget.acquire(length);
                    if (!held) co_return std::unexpected(Error::budget_exhausted);
                    body.resize(length);
                    dst = body;
                }
                auto parsed = dns::parse_owned_response(std::move(body), id, question);
                if (!parsed) co_return std::unexpected(parsed.error() == dns::MessageError::truncated
                    ? Error::truncated : Error::protocol);
                co_return std::move(*parsed);
            };
            auto [expired, result] = co_await endpoint_dns_wire::await_with_deadline(exchange(), deadline, cancel);
            if (stop.stop_requested() || network.stop_requested()) co_return std::unexpected(Error::canceled);
            if (expired || Clock::now() >= deadline) co_return timed_out(stage);
            if (!result) co_return std::unexpected(Error::transport);
            co_return std::move(*result);
        }

        struct Request {
            dns::Question const& question;
            std::size_t maximum;
            Clock::time_point deadline;
            dns::Bytes outgoing;
            capy::async_event wake;
            std::optional<Answer> answer;
            std::optional<dns::InputBudget::Lease> memory;
            bool submitted = false, sent = false;
        };

        // One I/O owner, one writer and one reader. Only concurrent requests
        // share the tunnel. The last consumer leaves no idle session behind.
        class Batch {
            std::shared_ptr<Route const> route_;
            relay::Server& server_;
            Endpoint peer_;
            relay::Session session_;
            Clock::time_point first_deadline_;
            std::unique_ptr<relay::PacketTunnel> tunnel_;
            RoutedPacketSocket socket_;
            // Null entries retire transaction IDs for this tunnel. A late
            // packet must never complete a more recent request.
            containers::FlatHashMap<std::uint16_t, Request*> requests_;
            std::vector<std::uint16_t> writes_;
            std::size_t active_ = 0;
            capy::async_event changed_, drained_;
            bool started_ = false, connected_ = false, draining_ = false, closed_ = false;
            bool connect_timeout_counted_ = false;
            struct Cancel {
                Batch& batch;
                auto operator()() const noexcept -> void { batch.close(Error::canceled); }
            };
            std::stop_callback<Cancel> stopped_, changed_network_;

            auto deliver(std::uint16_t id, Answer answer) noexcept -> void {
                auto slot = requests_.find(id);
                auto* request = std::exchange(slot->second, nullptr);
                --active_;
                request->answer.emplace(std::move(answer));
                request->wake.set();
                if (!active_) close(Error::canceled);
            }

            auto read() -> capy::task<capy::results<>> {
                while (!closed_) {
                    dns::Bytes bytes;
                    Endpoint source;
                    auto [ec, n] = co_await socket_.recv_owned(bytes, source);
                    if (closed_) break;
                    if (ec) { close(Error::transport); break; }
                    if (source != peer_ || n < 12 || n != bytes.size()) continue;
                    auto id = static_cast<std::uint16_t>((unsigned{bytes[0]} << 8) | bytes[1]);
                    auto slot = requests_.find(id);
                    if (slot == requests_.end() || !slot->second) continue;
                    auto& request = *slot->second;
                    if (!request.submitted || n > request.maximum) continue;
                    auto held = dns::default_upstream_receive_budget().acquire(n);
                    if (!held) { deliver(id, std::unexpected(Error::budget_exhausted)); continue; }
                    auto parsed = dns::parse_owned_response(std::move(bytes), id, request.question);
                    if (parsed) {
                        request.memory = std::move(held);
                        deliver(id, std::move(*parsed));
                    } else if (parsed.error() == dns::MessageError::truncated) {
                        deliver(id, std::unexpected(Error::truncated));
                    }
                }
                co_return capy::results<>{};
            }

            auto write() -> capy::task<capy::results<>> {
                std::size_t next = 0;
                while (!closed_) {
                    if (next == writes_.size()) {
                        writes_.clear();
                        next = 0;
                        changed_.clear();
                        auto [ec] = co_await changed_.wait();
                        if (ec) { close(Error::canceled); break; }
                        continue;
                    }
                    auto id = writes_[next++];
                    auto* request = requests_.find(id)->second;
                    if (!request || Clock::now() >= request->deadline) continue;
                    request->submitted = true;
                    // The waiter may be canceled while this frame is in flight.
                    auto bytes = std::move(request->outgoing);
                    auto [ec, sent] = co_await socket_.send_to({bytes.data(), bytes.size()}, peer_);
                    if (ec || sent != bytes.size()) { close(Error::transport); break; }
                    if (auto* live = requests_.find(id)->second) live->sent = true;
                }
                co_return capy::results<>{};
            }

            auto run() -> capy::task<> {
                if (closed_) co_return;
                tunnel_ = server_.open_packet_tunnel(session_, route_->outbound);
                if (!tunnel_) { close(Error::transport); co_return; }
                // Each waiter owns its deadline. Do not make a later waiter's
                // dial fail merely because the first waiter timed out.
                auto until = tunnel_->connection_deadline(Clock::time_point::max());
                auto connected = co_await tunnel_->connect_until(net::packet_peer_address(peer_), until);
                if (closed_) co_return;
                if (connected == relay::PacketConnectResult::connected) session_.connect_stage = net::ConnectStage::prepare;
                if (connected != relay::PacketConnectResult::connected ||
                    !socket_.attach(*tunnel_, tunnel_->transport(), peer_) || !co_await socket_.prepare(until)) {
                    close(connected == relay::PacketConnectResult::timeout || Clock::now() >= until
                        ? Error::timeout : Error::transport);
                    co_return;
                }
                connected_ = true;
                (void)co_await capy::when_all(read(), write());
            }

        public:
            Batch(Context& io, relay::Server& server, relay::SessionQuota::Lease lease, Endpoint peer,
                  std::shared_ptr<Route const> route, Snapshot snapshot, std::stop_token network, Clock::time_point deadline)
                : route_(std::move(route)), server_(server), peer_(peer), session_(io), first_deadline_(deadline), socket_(io),
                  stopped_(session_.stop.get_token(), Cancel{*this}), changed_network_(network, Cancel{*this}) {
                server.attach_session(session_, std::move(lease));
                session_.dns_transport_override = std::move(snapshot);
                session_.relaying = true;
            }

            auto timeout_stage(Request const& request) noexcept -> DetourTimeout {
                // A stream with a stalled write or a lost response must not
                // pull future queries into the same timeout. Let peers finish.
                draining_ = true;
                if (!connected_) {
                    // A single stalled tunnel may affect many requests, each
                    // with a different deadline. Sample its first timeout once.
                    if (!std::exchange(connect_timeout_counted_, true)) record_connect_timeout(session_);
                    return DetourTimeout::connect;
                }
                return request.sent ? DetourTimeout::receive : DetourTimeout::send;
            }
            auto accepts(Route const& route, relay::Server const& server, Endpoint peer) const noexcept -> bool {
                return !closed_ && !draining_ && &route == route_.get() && &server == &server_ && peer == peer_ &&
                    requests_.size() <= std::numeric_limits<std::uint16_t>::max();
            }
            auto ready() const noexcept -> bool { return connected_; }
            auto can_wait(Clock::time_point now, Clock::time_point deadline) const noexcept -> bool {
                // Reuse a fresh dial for concurrent queries. Give an earlier
                // deadline or a dial past half its original budget a fresh path.
                return deadline >= first_deadline_ && now - session_.started < first_deadline_ - now;
            }
            auto close(Error error) noexcept -> void {
                if (std::exchange(closed_, true)) return;
                socket_.close();
                if (tunnel_) tunnel_->cancel();
                if (!session_.closed) session_.close();
                changed_.set();
                for (auto& entry : requests_) {
                    if (auto* request = std::exchange(entry.second, nullptr)) {
                        request->answer.emplace(std::unexpected(error));
                        request->wake.set();
                    }
                }
                active_ = 0;
            }
            auto leave(std::uint16_t id) noexcept -> void {
                if (auto* request = std::exchange(requests_.find(id)->second, nullptr)) {
                    if (Clock::now() >= request->deadline) draining_ = true;
                    if (!--active_) close(Error::canceled);
                }
            }
            auto submit(std::uint16_t id, Request& request) -> std::uint16_t {
                while (requests_.contains(id)) ++id;
                request.outgoing[0] = static_cast<std::uint8_t>(id >> 8);
                request.outgoing[1] = static_cast<std::uint8_t>(id);
                writes_.push_back(id);
                try { requests_.emplace(id, &request); }
                catch (...) { writes_.pop_back(); throw; }
                ++active_;
                changed_.set();
                return id;
            }
            auto start(Context& io, std::shared_ptr<Batch> const& self) -> void {
                if (std::exchange(started_, true)) return;
                auto done = [self]() noexcept {
                    self->close(Error::transport);
                    self->drained_.set();
                };
                try {
                    capy::run_async(io.get_executor(), done,
                        [done](std::exception_ptr) noexcept { done(); })(run());
                } catch (...) {
                    done();
                    throw;
                }
            }

            static auto wait(capy::async_event& wake, Clock::time_point until) -> capy::task<std::error_code> {
                auto [ec] = co_await corosio::timeout(wake.wait(), until);
                co_return ec;
            }
            auto drain_if_closed() -> capy::task<> {
                if (closed_) (void)co_await drained_.wait();
            }
        };

        class Batches final : public capy::execution_context::service {
            std::vector<std::weak_ptr<Batch>> active_;
            auto shutdown() noexcept -> void override {
                for (auto const& ref : active_) if (auto batch = ref.lock()) batch->close(Error::canceled);
                active_.clear();
            }

        public:
            explicit Batches(capy::execution_context&) {}
            auto acquire(Context& io, relay::Server& server, Endpoint peer, std::shared_ptr<Route const> const& route,
                         Snapshot const& snapshot, std::stop_token network, Clock::time_point now,
                         Clock::time_point deadline) -> std::shared_ptr<Batch> {
                std::shared_ptr<Batch> candidate;
                bool alternative = false;
                std::erase_if(active_, [&](auto const& entry) {
                    auto batch = entry.lock();
                    if (!batch) return true;
                    if ((!candidate || !candidate->ready()) && batch->accepts(*route, server, peer)) {
                        alternative = bool(candidate);
                        candidate = std::move(batch);
                    }
                    return false;
                });
                // At most one alternative dial per route/peer. No extra timer,
                // duplicate query, or loss of service when quota is exhausted.
                if (candidate && (candidate->ready() || alternative || candidate->can_wait(now, deadline))) return candidate;
                auto lease = server.acquire_session();
                if (!lease) return candidate;
                auto batch = std::make_shared<Batch>(io, server, std::move(*lease), peer, route, snapshot, network, deadline);
                active_.push_back(batch);
                return batch;
            }
        };

        struct ProxyQuery {
            bool tcp;
            std::shared_ptr<Route const> route;

            auto operator()(Context& io, Endpoint peer, dns::QueryMessage const& query, std::uint16_t id,
                            Clock::time_point deadline, dns::InputBudget& budget, std::stop_token stop) const
                -> capy::task<Answer> {
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                auto const now = Clock::now();
                if (now >= deadline) co_return std::unexpected(Error::timeout);
                auto snapshot = route->snapshot ? route->snapshot->lock() : nullptr;
                if (route->snapshot && !snapshot) co_return std::unexpected(Error::transport);
                auto* server = route->server(io);
                if (!server) co_return std::unexpected(Error::transport);
                auto network = io.use_service<dns::detail::RoutedQueries>().token();
                if (!tcp) {
                    auto encoded = dns::encode_query(query);
                    if (!encoded) co_return std::unexpected(Error::invalid_query);
                    auto batch = io.use_service<Batches>().acquire(io, *server, peer, route, snapshot, network, now, deadline);
                    if (!batch) co_return std::unexpected(Error::budget_exhausted);
                    auto maximum = query.edns ? std::max<std::size_t>(512, query.edns->udp_payload_size) : 512u;
                    Request request{query.question, maximum, deadline, std::move(*encoded), {}, {}, {}};
                    auto const wire_id = batch->submit(id, request);
                    struct Registration {
                        Batch& batch;
                        std::uint16_t id;
                        ~Registration() { batch.leave(id); }
                    } registered{*batch, wire_id};
                    batch->start(io, batch);
                    auto ec = co_await capy::run(stop)(Batch::wait(request.wake, deadline));
                    if (network.stop_requested()) co_return std::unexpected(Error::canceled);
                    if (capy::is_timeout(ec) || Clock::now() >= deadline) co_return timed_out(batch->timeout_stage(request));
                    if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                    if (ec || !request.answer) co_return std::unexpected(Error::canceled);
                    if (*request.answer) {
                        auto& wire = (*request.answer)->wire;
                        if (&budget != &dns::default_upstream_receive_budget() &&
                            !budget.acquire(wire.size())) co_return std::unexpected(Error::budget_exhausted);
                        wire[0] = static_cast<std::uint8_t>(id >> 8);
                        wire[1] = static_cast<std::uint8_t>(id);
                        co_return std::move(*request.answer);
                    }
                    if (request.answer->error() == Error::timeout) co_return timed_out(batch->timeout_stage(request));
                    if (request.answer->error() != Error::truncated) co_return std::unexpected(request.answer->error());
                    co_await batch->drain_if_closed();
                }
                if (network.stop_requested() || stop.stop_requested()) co_return std::unexpected(Error::canceled);
                if (route->server(io) != server) co_return std::unexpected(Error::transport);
                auto encoded = dns::encode_query(query);
                if (!encoded) co_return std::unexpected(Error::invalid_query);
                (*encoded)[0] = static_cast<std::uint8_t>(id >> 8);
                (*encoded)[1] = static_cast<std::uint8_t>(id);
                co_return co_await query_tcp(io, *server, route->outbound, std::move(snapshot), peer, query.question,
                                             id, std::move(*encoded), deadline, budget, stop, network);
            }
        };
    }

    auto prepare_proxy_plain_dns(bool tcp, std::size_t outbound, dns::detail::TransportSnapshotRef snapshot,
        std::weak_ptr<relay::SharedOutbounds const> outbounds, bool require_outbounds)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        auto route = std::make_shared<Route>(outbound, std::move(snapshot), std::move(outbounds), require_outbounds);
        return dns::detail::ProtectedQuery{ProxyQuery{tcp, std::move(route)}};
    }
}
