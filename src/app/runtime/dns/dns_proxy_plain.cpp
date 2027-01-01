module cli.dns_transports;
import std;
import capy;
import corosio;
import containers.flat_hash_map;
import dns.corosio_query;
import dns.input_budget;
import dns.message;
import net.connect_stage;
import logging.cli;
import cli.dns_detour_state;
import cli.routed_packet_socket;
import relay;
import relay.session_quota;

namespace cli {
    namespace {
        using namespace plain_dns_detail;
        using namespace plain_dns_state;

        class Batch;
        struct Request {
            dns::Question const& question;
            std::size_t maximum;
            Clock::time_point deadline;
            std::stop_token const& stop;
            std::shared_ptr<Batch> batch;
            dns::Bytes outgoing;
            capy::async_event wake;
            std::optional<Answer> answer;
            std::optional<dns::InputBudget::Lease> memory;
            std::uint16_t wire_id = 0;
            bool submitted = false, sent = false;
        };

        // Only run() keeps an idle tunnel alive. The service never pins a server.
        struct IdleSlot {
            std::weak_ptr<Batch> recent;
            std::chrono::milliseconds limit{};
            bool tun = false;
        };

        // The executor serializes registration, the writer and the reader.
        class Batch {
            std::shared_ptr<Route const> route_;
            relay::Server& server_;
            Endpoint peer_;
            std::stop_token network_;
            std::weak_ptr<Batch> alternative_;
            IdleSlot* idle_;
            DetourLifetime lifetime_;
            relay::Session session_;
            Clock::time_point first_deadline_;
            std::unique_ptr<relay::PacketTunnel> tunnel_;
            RoutedPacketSocket socket_;
            // A short batch leaves retired IDs as null entries. Once reused,
            // a bitmap tracks issued IDs and the map holds only live waiters.
            containers::FlatHashMap<std::uint16_t, Request*> requests_;
            std::vector<std::uint16_t> writes_;
            std::unique_ptr<DetourIds> used_;
            std::uint32_t issued_ = 0, active_ = 0;
            capy::async_event changed_;
            Request* awaiting_drain_ = nullptr;
            bool started_ = false, connected_ = false, draining_ = false, closed_ = false;
            bool writing_ = false, trial_ = false, external_stop_ = false;
            bool connect_timeout_counted_ = false;
            struct Cancel {
                Batch& batch;
                auto operator()() const noexcept -> void {
                    if (!batch.closed_) batch.external_stop_ = true;
                    if (batch.awaiting_drain_ && batch.network_.stop_requested()) batch.finish_drain();
                    else batch.close(Error::canceled);
                }
            };
            std::stop_callback<Cancel> stopped_, changed_network_;

            auto finish_drain() noexcept -> void {
                if (auto* request = std::exchange(awaiting_drain_, nullptr)) request->wake.set();
            }

            auto park(Request const& request) noexcept -> bool {
                if (!idle_ || closed_ || draining_ || writing_ || !has_free_id() || request.stop.stop_requested() ||
                    network_.stop_requested() || !*request.answer) return false;
                if (!lifetime_.park(server_, session_, idle_->limit, request.deadline)) return false;
                auto previous = idle_->recent.lock();
                idle_->recent = request.batch;
                if (previous && previous.get() != this && previous->lifetime_.idle()) previous->close(Error::canceled);
                return true;
            }

            auto unlink_request(decltype(requests_)::iterator slot) noexcept -> void {
                if (used_) requests_.erase(slot);
                else slot->second = nullptr;
                --active_;
            }

            auto deliver(decltype(requests_)::iterator slot, Answer answer) noexcept -> void {
                auto* request = slot->second;
                unlink_request(slot);
                request->answer.emplace(std::move(answer));
                trial_ = false;
                // Wait for quota release before the final TC fallback. leave() handles cancellation.
                if (!active_ && !*request->answer && request->answer->error() == Error::truncated) {
                    awaiting_drain_ = request;
                    close(Error::canceled);
                    return;
                }
                if (!active_ && !park(*request)) close(Error::canceled);
                request->wake.set();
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
                    if (!held) { deliver(slot, std::unexpected(Error::budget_exhausted)); continue; }
                    auto parsed = dns::parse_owned_response(std::move(bytes), id, request.question);
                    if (parsed) {
                        session_.touched = Clock::now();
                        request.memory = std::move(held);
                        deliver(slot, std::move(*parsed));
                    } else if (parsed.error() == dns::MessageError::truncated) {
                        deliver(slot, std::unexpected(Error::truncated));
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
                    // Compact consumed IDs even under continuous submissions.
                    if (writes_.size() == writes_.capacity() && next >= writes_.size() - next) {
                        writes_.erase(writes_.begin(), writes_.begin() + static_cast<std::ptrdiff_t>(next));
                        next = 0;
                    }
                    auto id = writes_[next++];
                    auto slot = requests_.find(id);
                    if (slot == requests_.end() || !slot->second) continue;
                    auto* request = slot->second;
                    if (request->stop.stop_requested() || Clock::now() >= request->deadline) continue;
                    request->submitted = true;
                    // The waiter may be canceled while this frame is in flight.
                    auto bytes = std::move(request->outgoing);
                    writing_ = true;
                    auto [ec, sent] = co_await socket_.send_to({bytes.data(), bytes.size()}, peer_);
                    writing_ = false;
                    if (closed_) break;
                    if (ec || sent != bytes.size()) { close(Error::transport); break; }
                    session_.touched = Clock::now();
                    if (auto live = requests_.find(id); live != requests_.end() && live->second) live->second->sent = true;
                }
                co_return capy::results<>{};
            }

            auto has_free_id() const noexcept -> bool {
                return issued_ <= std::numeric_limits<std::uint16_t>::max();
            }

            // Both writers are still idle on this executor. Keep this batch's queue first.
            auto take_pending() noexcept -> void {
                if (draining_) return;
                auto other = alternative_.lock();
                if (!other || other->closed_ || other->connected_ || network_.stop_requested() ||
                    other->session_.connect_stage != net::ConnectStage::tcp) return;
                auto self = other->alternative_.lock();
                if (self.get() != this) return;
                for (auto id : other->writes_) {
                    if (!has_free_id()) break;
                    auto slot = other->requests_.find(id);
                    if (slot == other->requests_.end() || !slot->second) continue;
                    auto* request = slot->second;
                    if (request->submitted || request->stop.stop_requested() ||
                        Clock::now() >= request->deadline) continue;
                    // If allocation fails, the original queue and wire ID are
                    // still valid. Leave the remaining queries on their dial.
                    try { submit(id, *request); }
                    catch (...) { break; }
                    request->batch = self;
                    other->unlink_request(slot);
                }
                if (!other->active_) other->close(Error::canceled);
            }

            auto run() -> capy::task<> {
                if (closed_) co_return;
                tunnel_ = server_.open_packet_tunnel(session_, route_->outbound);
                if (!tunnel_) { close(Error::transport); co_return; }
                // Each waiter owns its deadline. Do not make a later waiter's
                // dial fail merely because the first waiter timed out.
                auto until = tunnel_->connection_deadline(Clock::time_point::max());
                auto connected = co_await tunnel_->connect_until(net::packet_peer_address(peer_), until);
                if (!closed_) {
                    if (connected == relay::PacketConnectResult::connected) session_.connect_stage = net::ConnectStage::prepare;
                    if (connected != relay::PacketConnectResult::connected ||
                        !socket_.attach(*tunnel_, tunnel_->transport(), peer_) || !co_await socket_.prepare(until))
                        close(connected == relay::PacketConnectResult::timeout || Clock::now() >= until
                            ? Error::timeout : Error::transport);
                }
                if (!closed_) {
                    connected_ = true;
                    take_pending();
                    if (!closed_) (void)co_await capy::when_all(read(), write());
                }
                // Expiry and network resets can complete a pending operation
                // synchronously inside a stop callback. Keep run()'s owner
                // until that callback and its caller (Session::close) unwind.
                if (external_stop_) co_await capy::yield_to_executor();
            }

        public:
            Batch(Context& io, relay::Server& server, relay::SessionQuota::Lease lease, Endpoint peer,
                  std::shared_ptr<Route const> route, Snapshot snapshot, std::stop_token network, Clock::time_point deadline,
                  IdleSlot* idle)
                : route_(std::move(route)), server_(server), peer_(peer), network_(std::move(network)), idle_(idle),
                  session_(io), first_deadline_(deadline), socket_(io),
                  stopped_(session_.stop.get_token(), Cancel{*this}), changed_network_(network_, Cancel{*this}) {
                server.attach_session(session_, std::move(lease));
                session_.dns_transport_override = std::move(snapshot);
                session_.relaying = true;
                if (idle_ && idle_->tun) lifetime_.attach_tun(session_);
            }

            auto timeout(Context& io, Request const& request) noexcept -> std::unexpected<Error> {
                // A stream with a stalled write or a lost response must not
                // pull future queries into the same timeout. Let peers finish.
                draining_ = true;
                if (!active_) close(Error::canceled);
                if (!connected_) {
                    // A single stalled tunnel may affect many requests, each
                    // with a different deadline. Sample its first timeout once.
                    if (!std::exchange(connect_timeout_counted_, true)) record_connect_timeout(session_);
                    return timed_out(io, request.question, DetourTimeout::connect, session_.connect_stage);
                }
                return timed_out(io, request.question, request.sent ? DetourTimeout::receive : DetourTimeout::send,
                                 session_.connect_stage);
            }
            auto accepts(Route const& route, relay::Server const& server, Endpoint peer, Snapshot const& snapshot,
                         std::stop_token const& network) const noexcept -> bool {
                return !closed_ && !draining_ && !trial_ && &route == route_.get() && &server == &server_ && peer == peer_ &&
                    session_.dns_transport_override == snapshot && network_ == network && has_free_id();
            }
            auto reap(Clock::time_point now) noexcept -> void {
                if (!closed_ && !draining_ && lifetime_.expired(server_, session_, now)) retire();
            }
            auto retire() noexcept -> void {
                // A route or network retirement also severs the pairing.
                // A single short waiter timing out leaves its peers eligible
                // to move away from a dial that is still in progress.
                alternative_.reset();
                draining_ = true;
                if (!active_) close(Error::canceled);
            }
            auto outbound() const noexcept -> std::size_t { return route_->outbound; }
            // Only pair batches selected by accepts() in this context. Route,
            // server, peer, transport snapshot and network token are immutable.
            static auto pair(std::shared_ptr<Batch> const& a, std::shared_ptr<Batch> const& b) noexcept -> void {
                a->alternative_ = b;
                b->alternative_ = a;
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
                // A synchronous wake may release a waiter. leave() preserves these iterators while closing.
                for (auto& entry : requests_) {
                    if (auto* request = std::exchange(entry.second, nullptr)) {
                        request->answer.emplace(std::unexpected(error));
                        request->wake.set();
                    }
                }
                active_ = 0;
                // Waking an idle writer can release the last run() owner.
                changed_.set();
            }
            auto leave(Request& request) noexcept -> void {
                if (awaiting_drain_ == &request) awaiting_drain_ = nullptr;
                auto slot = requests_.find(request.wire_id);
                if (slot == requests_.end() || !slot->second) return;
                if (closed_) { slot->second = nullptr; return; }
                unlink_request(slot);
                if (Clock::now() >= request.deadline) draining_ = true;
                if (!active_) close(Error::canceled);
            }
            auto submit(std::uint16_t id, Request& request) -> void {
                if (lifetime_.idle() && !used_) {
                    used_.reset(new (std::nothrow) DetourIds);
                    if (used_) {
                        for (auto const& entry : requests_) used_->mark(entry.first);
                        requests_.clear();
                    }
                }
                if (used_) id = used_->available(id);
                else while (requests_.contains(id)) ++id;
                writes_.push_back(id);
                try { requests_.emplace(id, &request); }
                catch (...) { writes_.pop_back(); throw; }
                if (used_) used_->mark(id);
                ++issued_; ++active_;
                // A stale idle stream can silently swallow a write. Only its
                // first real query is exposed until a matching answer arrives.
                if (lifetime_.idle()) {
                    lifetime_.resume(session_);
                    trial_ = true;
                    if (!used_) draining_ = true;
                }
                request.wire_id = id;
                request.outgoing[0] = static_cast<std::uint8_t>(id >> 8);
                request.outgoing[1] = static_cast<std::uint8_t>(id);
                changed_.set();
            }
            auto start(Context& io, std::shared_ptr<Batch> const& self) -> void {
                if (std::exchange(started_, true)) return;
                auto done = [self]() noexcept {
                    self->close(Error::transport);
                    self->finish_drain();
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
        };

        class Batches final : public capy::execution_context::service {
            std::vector<std::weak_ptr<Batch>> active_;
            IdleSlot idle_;
            auto shutdown() noexcept -> void override {
                idle_.limit = {};
                for (auto const& ref : active_) if (auto batch = ref.lock()) batch->close(Error::canceled);
                active_.clear();
            }

        public:
            logging::Runtime const* logs = nullptr;
            explicit Batches(capy::execution_context&) {}
            auto configure(std::chrono::milliseconds limit, logging::Runtime const* runtime, bool tun) noexcept -> void {
                logs = runtime;
                idle_.limit = limit;
                idle_.tun = tun && limit.count() > 0;
            }
            auto reap(Clock::time_point now) noexcept -> void {
                if (auto batch = idle_.recent.lock()) batch->reap(now);
                else idle_.recent.reset();
                std::erase_if(active_, [](auto const& ref) { return ref.expired(); });
            }
            auto retire(bool stop, std::span<std::size_t const> outbounds) noexcept -> void {
                if (stop) idle_.limit = {};
                for (auto const& ref : active_) {
                    auto batch = ref.lock();
                    if (batch && (outbounds.empty() || std::ranges::contains(outbounds, batch->outbound()))) batch->retire();
                }
            }
            auto acquire(Context& io, relay::Server& server, Endpoint peer, std::shared_ptr<Route const> const& route,
                         Snapshot const& snapshot, std::stop_token network, Clock::time_point now,
                         Clock::time_point deadline) -> std::shared_ptr<Batch> {
                std::shared_ptr<Batch> candidate;
                bool alternative = false;
                std::erase_if(active_, [&](auto const& entry) {
                    auto batch = entry.lock();
                    if (!batch) return true;
                    batch->reap(now);
                    if ((!candidate || !candidate->ready()) && batch->accepts(*route, server, peer, snapshot, network)) {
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
                auto* idle = idle_.limit.count() > 0 ? &idle_ : nullptr;
                // TUN has no periodic weak-reference sweep. Free the inline
                // packet buffers immediately, even if DNS goes quiet forever.
                auto batch = idle_.tun
                    ? std::shared_ptr<Batch>(new Batch(io, server, std::move(*lease), peer, route, snapshot, network, deadline, idle))
                    : std::make_shared<Batch>(io, server, std::move(*lease), peer, route, snapshot, network, deadline, idle);
                active_.push_back(batch);
                if (candidate) Batch::pair(candidate, batch);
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
                    Request request{query.question, maximum, deadline, stop, std::move(batch), std::move(*encoded), {}, {}, {}};
                    request.batch->submit(id, request);
                    struct Registration {
                        Request& request;
                        ~Registration() { request.batch->leave(request); }
                    } registered{request};
                    request.batch->start(io, request.batch);
                    auto ec = co_await capy::run(stop)(Batch::wait(request.wake, deadline));
                    if (network.stop_requested()) co_return std::unexpected(Error::canceled);
                    if (capy::is_timeout(ec) || Clock::now() >= deadline) {
                        if (request.answer && !*request.answer && request.answer->error() == Error::truncated)
                            co_return std::unexpected(Error::timeout);
                        co_return request.batch->timeout(io, request);
                    }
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
                    if (request.answer->error() == Error::timeout) co_return request.batch->timeout(io, request);
                    if (request.answer->error() != Error::truncated) co_return std::unexpected(request.answer->error());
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

    auto plain_dns_detail::detour_logs(corosio::io_context& io) noexcept -> logging::Runtime const* {
        auto* pool = io.find_service<Batches>();
        return pool ? pool->logs : nullptr;
    }
    auto configure_dns_detours(corosio::io_context& io, std::chrono::milliseconds limit,
                               logging::Runtime const* logs, bool tun) -> void {
        io.use_service<Batches>().configure(limit, logs, tun);
    }
    auto reap_idle_dns_detours(corosio::io_context& io, std::chrono::steady_clock::time_point now) noexcept -> void {
        if (auto* pool = io.find_service<Batches>()) pool->reap(now);
    }
    auto retire_dns_detours(corosio::io_context& io, bool stop, std::span<std::size_t const> outbounds) noexcept -> void {
        if (auto* pool = io.find_service<Batches>()) pool->retire(stop, outbounds);
    }

    auto prepare_proxy_plain_dns(bool tcp, std::size_t outbound, dns::detail::TransportSnapshotRef snapshot,
        std::weak_ptr<relay::SharedOutbounds const> outbounds, bool require_outbounds)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        auto route = std::make_shared<Route>(outbound, std::move(snapshot), std::move(outbounds), require_outbounds);
        return dns::detail::ProtectedQuery{ProxyQuery{tcp, std::move(route)}};
    }
}
