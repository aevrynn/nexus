export module snell.client_pool;
import std;
import capy;
import corosio;

export namespace snell {
    // One pool per executor, credential profile, dial options and detour.
    // Active nodes belong to leases; idle nodes belong to the pool.  Callers
    // cancel and drain lease I/O before release, and drain all leases and the
    // monitor before destroying this pool.  Node::reusable() may be true only
    // after both authenticated EOFs and all in-flight operations have drained.
    // Node::cancel() must mark stopping() before invoking any callback, which
    // permits stop() to tolerate synchronous lease release and list mutation.
    template<class Node> class ClientPool {
    public:
        class Lease;
    private:
        using Clock=std::chrono::steady_clock;
        struct Idle {std::shared_ptr<Node> node;Clock::time_point since;};
        corosio::io_context& context_;std::vector<Idle> idle_;
        Lease* active_ = nullptr;
        std::size_t outstanding_ = 0;
        std::uint64_t generation_ = 1;
        capy::async_event wake_;
        bool stopped_=false,monitor_running_=false,waiting_=false;
        std::size_t const max_idle;
        Clock::duration const max_age;
        struct Monitor {
            ClientPool* owner;
            explicit Monitor(ClientPool& value):owner(&value){}
            Monitor(Monitor const&)=delete;
            Monitor(Monitor&& other) noexcept:owner(std::exchange(other.owner,nullptr)){}
            ~Monitor(){if(owner){owner->stop();owner->monitor_running_=false;}}
        };
        static auto monitor(Monitor lifetime)->capy::task<> {
            auto& owner=*lifetime.owner;
            while (!owner.stopped_) {
                owner.wake_.clear();
                if (owner.idle_.empty()) {
                    owner.waiting_ = true;
                    auto [ec] = co_await owner.wake_.wait();
                    owner.waiting_ = false;
                    if (ec) break;
                    continue;
                }
                auto deadline = owner.idle_.front().since + owner.max_age;
                auto [ec] = co_await corosio::timeout(owner.wake_.wait(), deadline);
                if (owner.stopped_ || (ec && ec != capy::cond::timeout)) break;
                if (ec == capy::cond::timeout) owner.reap(Clock::now());
            }
        }
        auto release(std::shared_ptr<Node> node, std::uint64_t generation) noexcept ->void {
            --outstanding_;
            if(!stopped_ && generation == generation_ && node->reusable()&&idle_.size()<max_idle){
                // Capacity is reserved at construction; no allocation can
                // fail while a lease destructor returns an idle connection.
                idle_.push_back(Idle{std::move(node),Clock::now()});
                if (waiting_) wake_.set();
                return;
            }
            if (!node->stopping()) node->cancel();
        }
    public:
        class Lease {
            friend class ClientPool;
            ClientPool* owner_=nullptr;std::shared_ptr<Node> node_;
            // Link the lease itself. Moving a lease repairs its two neighbours.
            std::uint64_t generation_;
            Lease** link_;
            Lease* next_;
            auto attach() noexcept -> void {
                *link_ = this;
                if (next_) next_->link_ = &next_;
            }
            auto unlink() noexcept -> void {
                if (!link_) return;
                *link_ = next_;
                if (next_) next_->link_ = link_;
                link_ = nullptr;
                next_ = nullptr;
            }
            Lease(ClientPool& owner, std::shared_ptr<Node> node) noexcept
                : owner_(&owner), node_(std::move(node)), generation_(owner.generation_), link_(&owner.active_), next_(owner.active_) {
                attach();
                ++owner.outstanding_;
            }
        public:
            Lease(Lease const&)=delete;auto operator=(Lease const&)->Lease& =delete;
            Lease(Lease&& other) noexcept
                : owner_(std::exchange(other.owner_, nullptr)), node_(std::move(other.node_)),
                  generation_(other.generation_), link_(std::exchange(other.link_, nullptr)), next_(std::exchange(other.next_, nullptr)) {
                if (link_) attach();
            }
            auto operator=(Lease&&)->Lease& =delete;
            ~Lease() {
                if (!owner_) return;
                unlink();
                owner_->release(std::move(node_), generation_);
            }
            auto node() const noexcept ->Node& {return *node_;}
            auto hold() const noexcept ->std::shared_ptr<Node> {return node_;}
        };
        ClientPool(corosio::io_context& context, std::size_t limit, std::chrono::milliseconds age)
            : context_(context), max_idle(limit), max_age(age) {
            if (!limit || age.count() <= 0) throw std::invalid_argument("invalid Snell idle policy");
            idle_.reserve(limit);
        }
        ClientPool(ClientPool const&)=delete;auto operator=(ClientPool const&)->ClientPool& =delete;
        ~ClientPool(){stop();if(!drained())std::terminate();}
        auto start()->void {
            if(stopped_||monitor_running_)throw std::logic_error("Snell pool cannot start");monitor_running_=true;
            try{capy::run_async(context_.get_executor(),[] {},
                [this](std::exception_ptr) noexcept {stop();})(monitor(Monitor(*this)));}
            catch(...){monitor_running_=false;stop();throw;}
        }
        auto stop() noexcept ->void {
            if(stopped_)return;stopped_=true;wake_.set();
            while (!idle_.empty()) {
                auto retired = std::move(idle_.back().node);
                idle_.pop_back();
                if (!retired->stopping()) retired->cancel();
            }
            // cancel may synchronously destroy this lease or any neighbour.
            // Detached leases still count until their final I/O has drained.
            while (active_) {
                auto node = active_->hold();
                active_->unlink();
                if (!node->stopping()) node->cancel();
            }
        }
        [[nodiscard]] auto drained() const noexcept ->bool {return !monitor_running_ && !outstanding_;}
        // Existing streams may drain but cannot re-enter a new network.
        auto reset_network() noexcept -> void {
            ++generation_;
            reap(Clock::time_point::max());
        }
        auto reap(Clock::time_point now) noexcept ->void {
            // Unlink before cancel: a lower transport can synchronously
            // release another lease or stop this pool.
            for (std::size_t i = 0; i < idle_.size();) {
                auto const& entry = idle_[i];
                if (entry.node->reusable() && (now < entry.since || now - entry.since < max_age)) {
                    ++i;
                    continue;
                }
                auto retired = std::move(idle_[i].node);
                idle_.erase(idle_.begin() + static_cast<std::ptrdiff_t>(i));
                if (!retired->stopping()) retired->cancel();
            }
        }
        // Registration happens before any asynchronous connection startup, so
        // stop() also cancels nodes which are still resolving or connecting.
        template<class Create> auto take(Create&& create)->std::optional<Lease> {
            if (stopped_) return {};
            // Returns are ordered. Check only the newest candidate on the
            // hot path. If it expired, every older idle entry expired too.
            std::shared_ptr<Node> node;
            if (!idle_.empty()) {
                auto now = Clock::now();
                if (now - idle_.back().since >= max_age || !idle_.back().node->reusable())
                    reap(now);
                if (stopped_) return {};
            }
            if(!idle_.empty()){node=std::move(idle_.back().node);idle_.pop_back();}
            else node=std::forward<Create>(create)();
            if(!node)return {};
            if (stopped_) { node->cancel(); return {}; }
            return Lease(*this,std::move(node));
        }
    };
}
