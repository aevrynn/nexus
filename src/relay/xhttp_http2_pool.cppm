module relay:xhttp_http2_pool;
import std;
import dns.corosio_query;
import platform.socket_options;
import xhttp.config;
import xhttp.xmux;
import capy;
import corosio;
import :types;
import :route_interface;
import :session_interface;
import :xhttp_http1_dial;

namespace relay::vless_xhttp {
    template<class Carrier>
    class HttpPool {
        struct Key {
            TcpSocketOptions options;
            std::shared_ptr<RouteSnapshot const> route;
            std::shared_ptr<dns::detail::TransportSnapshot const> dns_transports;
            std::optional<std::string> inbound, user, source_interface;
        };
        struct Slot {
            Key key;
            std::shared_ptr<Carrier> carrier;
            xhttp::Mux::Ticket ticket;
            Clock::time_point idle_since{};
        };
        corosio::io_context& context_;
        xhttp::Mux mux_;
        std::vector<std::optional<Slot>> slots_;
        std::vector<std::weak_ptr<Carrier>> retiring_;
        std::shared_ptr<std::atomic<std::size_t>> active_tasks_ = std::make_shared<std::atomic<std::size_t>>(0);
        capy::async_event changed_;
        capy::async_event& maintenance_;
        std::size_t live_ = 0;
        bool stopped_ = false;

        auto sweep(Clock::time_point now, bool maintenance = false) noexcept -> void {
            std::erase_if(retiring_, [](auto const& w) noexcept { return w.expired(); });
            for (auto& slot : slots_) {
                if (!slot) continue;
                auto ticket = slot->ticket;
                if (slot->carrier->failed() ||
                    (mux_.idle(ticket) && now - slot->idle_since >= std::chrono::seconds(2)))
                    mux_.retire(ticket);
                if (!mux_.reclaimable(ticket, now)) {
                    if (maintenance) slot->carrier->reap_streams();
                    continue;
                }
                mux_.remove(ticket);
                if (stopped_) {
                    slot->carrier->cancel();
                } else {
                    try { retiring_.push_back(slot->carrier); } catch (...) {}
                    slot->carrier->retire();
                }
                slot.reset();
                --live_;
                changed_.set();
            }
        }
        auto release(xhttp::Mux::Ticket ticket) noexcept -> void {
            if (!mux_.release(ticket)) return;
            auto now = Clock::now();
            if (mux_.idle(ticket)) slots_[ticket.slot]->idle_since = now;
            sweep(now);
            changed_.set();
        }
    public:
        class Lease {
            friend class HttpPool;
            HttpPool* pool_ = nullptr;
            xhttp::Mux::Ticket ticket_{};
            std::shared_ptr<Carrier> carrier_;
            Lease(HttpPool& pool, Slot const& slot)
                : pool_(&pool), ticket_(slot.ticket), carrier_(slot.carrier) {}
        public:
            Lease() = default;
            Lease(Lease const&) = delete;
            auto operator=(Lease const&) -> Lease& = delete;
            Lease(Lease&& other) noexcept
                : pool_(std::exchange(other.pool_, nullptr)), ticket_(other.ticket_), carrier_(std::move(other.carrier_)) {}
            auto operator=(Lease&& other) noexcept -> Lease& {
                reset();
                pool_ = std::exchange(other.pool_, nullptr);
                ticket_ = other.ticket_;
                carrier_ = std::move(other.carrier_);
                return *this;
            }
            ~Lease() { reset(); }
            auto reset() noexcept -> void {
                if (auto* pool = std::exchange(pool_, nullptr)) pool->release(ticket_);
                carrier_.reset();
            }
            explicit operator bool() const noexcept { return carrier_ != nullptr; }
            auto operator->() const noexcept -> Carrier* { return carrier_.get(); }
            auto request() noexcept -> bool {
                return !carrier_->failed() && pool_->mux_.request(ticket_, Clock::now());
            }
        };

        HttpPool(corosio::io_context& context, xhttp::MuxLimits limits, capy::async_event& maintenance)
            : context_(context), mux_(limits), maintenance_(maintenance) {}
        auto idle() const noexcept -> bool { return !live_ && retiring_.empty(); }
        auto tick() noexcept -> void { sweep(Clock::now(), true); }
        auto reap(bool force = false) noexcept -> void {
            for (auto& slot : slots_) {
                if (!slot) continue;
                if (force && !mux_.idle(slot->ticket)) {
                    if constexpr (requires { slot->carrier->can_active_migrate(); slot->carrier->migrate(); }) {
                        if (slot->carrier->can_active_migrate() && slot->carrier->migrate()) continue;
                    }
                    slot->carrier->cancel();
                }
                mux_.retire(slot->ticket);
            }
            sweep(Clock::now());
        }
        auto stop() noexcept -> void {
            stopped_ = true;
            for (auto& slot : slots_) if (slot) slot->carrier->cancel();
            for (auto& w : retiring_) if (auto c = w.lock()) c->cancel();
            retiring_.clear();
            changed_.set();
        }
        [[nodiscard]] auto drained() const noexcept -> bool {
            return active_tasks_->load(std::memory_order_acquire) == 0;
        }
        auto acquire(Session& session, Peer const& peer, std::optional<std::size_t> bootstrap,
            TcpSocketOptions const& options, Clock::time_point until) -> capy::task<Lease> {
            auto matches = [&](std::size_t index) noexcept {
                auto const& key = slots_[index]->key;
                return options == key.options && (!bootstrap || (session.route_snapshot == key.route &&
                    session.dns_transport_override == key.dns_transports && session.inbound == key.inbound && session.auth_user == key.user &&
                    session.source_interface == key.source_interface));
            };
            while (!stopped_ && !session.closed && Clock::now() < until) {
                auto now = Clock::now();
                sweep(now);
                auto selection = mux_.acquire(now, matches);
                if (!selection) {
                    for (auto& slot : slots_) {
                        if (slot && mux_.idle(slot->ticket) && !matches(slot->ticket.slot))
                            mux_.retire(slot->ticket);
                    }
                    sweep(now);
                    selection = mux_.acquire(now, matches);
                }
                if (!selection) {
                    changed_.clear();
                    auto [error] = co_await corosio::timeout(changed_.wait(), until);
                    if (error) break;
                    continue;
                }
                auto ticket = selection->ticket;
                if (selection->create) {
                    try {
                        auto copy = [](std::optional<std::string_view> value) -> std::optional<std::string> {
                            if (value) return std::string(*value);
                            return {};
                        };
                        Key key{options};
                        if (bootstrap) key = {options, session.route_snapshot, session.dns_transport_override, copy(session.inbound), copy(session.auth_user),
                            copy(session.source_interface)};
                        auto carrier = std::make_shared<Carrier>(session, context_, peer, bootstrap, options);
                        if constexpr (requires { carrier->set_task_counter(active_tasks_); })
                            carrier->set_task_counter(active_tasks_);
                        if (ticket.slot >= slots_.size()) slots_.resize(ticket.slot + 1);
                        slots_[ticket.slot].emplace(std::move(key), std::move(carrier), ticket);
                        if (++live_ == 1) maintenance_.set();
                    } catch (...) {
                        mux_.release(ticket);
                        mux_.remove(ticket);
                        changed_.set();
                        throw;
                    }
                }
                Lease lease(*this, *slots_[ticket.slot]);
                if (selection->create) {
                    auto carrier = slots_[ticket.slot]->carrier;
                    if (!co_await carrier->connect(carrier, context_, until)) co_return Lease{};
                } else if (!co_await lease->wait_ready(until)) co_return Lease{};
                if (session.closed || stopped_) co_return Lease{};
                lease->record_peer(session);
                co_return std::move(lease);
            }
            co_return Lease{};
        }
    };

    template<class Carrier>
    class HttpWorker {
        capy::async_event maintenance_;
        bool stopped_ = false, active_ = false;
        static auto for_version(xhttp::MuxLimits limits, xhttp::HttpVersion version) noexcept -> xhttp::MuxLimits {
            if (version == xhttp::HttpVersion::http1) limits.concurrency = 1;
            return limits;
        }
        auto run() -> capy::task<> {
            struct Done { HttpWorker& self; ~Done() { self.active_ = false; } } done{*this};
            while (!stopped_) {
                maintenance_.clear();
                if (up.idle() && down.idle()) {
                    auto [error] = co_await maintenance_.wait();
                    if (error) break;
                    continue;
                }
                auto [error] = co_await corosio::timeout(maintenance_.wait(), Clock::now() + std::chrono::seconds(1));
                if (!error) continue;
                if (stopped_ || error != capy::cond::timeout) break;
                up.tick();
                down.tick();
            }
        }
    public:
        corosio::io_context& context;
        HttpPool<Carrier> up, down;
        HttpWorker(corosio::io_context& io, xhttp::MuxLimits limits, xhttp::HttpVersion upload, xhttp::HttpVersion download)
            : context(io), up(io, for_version(limits, upload), maintenance_), down(io, for_version(limits, download), maintenance_) {}
        static auto start(std::shared_ptr<HttpWorker> worker) -> void {
            worker->active_ = true;
            capy::run_async(worker->context.get_executor(), [worker] {}, [worker](std::exception_ptr) { worker->active_ = false; worker->stop(); })(worker->run());
        }
        [[nodiscard]] auto drained() const noexcept -> bool { return !active_ && up.drained() && down.drained(); }
        auto reap(bool force = false) noexcept -> void { up.reap(force); down.reap(force); }
        auto stop() noexcept -> void {
            stopped_ = true;
            maintenance_.set();
            up.stop();
            down.stop();
        }
    };
}
