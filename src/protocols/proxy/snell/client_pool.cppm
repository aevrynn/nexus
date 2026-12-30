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
        std::stop_source stop_;bool stopped_=false,monitor_running_=false;
        static constexpr std::size_t max_idle=10;
        static constexpr auto max_age=std::chrono::seconds(180),interval=std::chrono::seconds(20);
        struct Monitor {
            ClientPool* owner;
            explicit Monitor(ClientPool& value):owner(&value){}
            Monitor(Monitor const&)=delete;
            Monitor(Monitor&& other) noexcept:owner(std::exchange(other.owner,nullptr)){}
            ~Monitor(){if(owner){owner->stop();owner->monitor_running_=false;}}
        };
        static auto monitor(Monitor lifetime)->capy::task<> {
            auto& owner=*lifetime.owner;
            while(!owner.stopped_){owner.reap(Clock::now());auto [error]=co_await corosio::delay(interval);if(error)break;}
        }
        auto release(std::shared_ptr<Node> node, std::uint64_t generation) noexcept ->void {
            --outstanding_;
            if(!stopped_ && generation == generation_ && node->reusable()&&idle_.size()<max_idle){
                // Capacity is reserved at construction; no allocation can
                // fail while a lease destructor returns an idle connection.
                idle_.push_back(Idle{std::move(node),Clock::now()});return;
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
        explicit ClientPool(corosio::io_context& context):context_(context){idle_.reserve(max_idle);}
        ClientPool(ClientPool const&)=delete;auto operator=(ClientPool const&)->ClientPool& =delete;
        ~ClientPool(){stop();if(!drained())std::terminate();}
        auto start()->void {
            if(stopped_||monitor_running_)throw std::logic_error("Snell pool cannot start");monitor_running_=true;
            try{capy::run_async(context_.get_executor(),stop_.get_token(),[] {},
                [this](std::exception_ptr) noexcept {stop();})(monitor(Monitor(*this)));}
            catch(...){monitor_running_=false;stop();throw;}
        }
        auto stop() noexcept ->void {
            if(stopped_)return;stopped_=true;stop_.request_stop();
            for(auto& item:idle_)item.node->cancel();idle_.clear();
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
            std::erase_if(idle_,[now](Idle& entry){
                if(!entry.node->reusable()||(now>=entry.since&&now-entry.since>=max_age)){entry.node->cancel();return true;}return false;
            });
        }
        // Registration happens before any asynchronous connection startup, so
        // stop() also cancels nodes which are still resolving or connecting.
        template<class Create> auto take(Create&& create)->std::optional<Lease> {
            if(stopped_)return {};reap(Clock::now());std::shared_ptr<Node> node;
            if(!idle_.empty()){node=std::move(idle_.back().node);idle_.pop_back();}
            else node=std::forward<Create>(create)();
            if(!node)return {};
            if (stopped_) { node->cancel(); return {}; }
            return Lease(*this,std::move(node));
        }
    };
}
