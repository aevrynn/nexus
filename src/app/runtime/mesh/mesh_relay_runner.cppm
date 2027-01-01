export module cli.mesh_relay_runner;
import std;
import capy;
import corosio;
import cli.mesh_bootstrap;
import cli.mesh_channels;
import cli.mesh_device;
import cli.mesh_link;
import cli.mesh_registry;
import cli.mesh_endpoint;
import cli.mesh_prepare;
import net.socket_protection;
import net.udp_socket;
import platform.socket_options;

export namespace cli::mesh_endpoint::driver {
    class Runtime {
        Prepared& prepared_;
        EndpointServices& services_;
        std::stop_token shutdown_;
        io::io_context context_;
        bootstrap_detail::BootstrapRoutingGuard routes_;
        DeviceHost device_;
        std::deque<Channel> channels_;
        Demand* demand_;
        capy::BoundWake<io::io_context> demand_wake_;
        bool done_=false,changed_=false,idle_=false;

        auto cancel() noexcept -> void {
            device_.stop();
            for (auto& channel:channels_) channel.cancel();
            if (demand_) demand_wake_.event().set();
        }
        auto watch_demand() -> Task {
            while (!device_.stopped) {
                auto& event=demand_wake_.event();
                event.clear();
                auto deadline=demand_->deadline();
                if (demand_->sleeping()) {
                    idle_=true;
                    cancel();
                    break;
                }
                if (deadline==Clock::time_point::max()) {
                    auto [error]=co_await event.wait();
                    if (error) break;
                } else {
                    auto [error]=co_await io::timeout(event.wait(),deadline);
                    if (error && !capy::is_timeout(error)) break;
                }
            }
            co_return capy::results<>{};
        }
        auto pump() -> Task {
            (void)co_await device_.packets(context_);
            cancel();
            co_return capy::results<>{};
        }
        auto drive() -> capy::task<> {
            auto const& path=prepared_.config->tcp_options.binding.protect_path;
            if (!path.empty()) {
                struct PhysicalSocket {
                    io::io_context& ctx;
                    net::UdpSocket& socket;
                    auto context() const noexcept -> io::io_context& { return ctx; }
                    auto native_handle() const noexcept -> int { return socket.native_handle(); }
                    auto is_open() const noexcept -> bool { return native_handle()>=0; }
                } handle{context_,prepared_.socket};
                auto ec=co_await net::protect_async(handle,path,Clock::now()+std::chrono::milliseconds(250));
                if (ec || device_.stopped) {
                    device_.failed=!device_.stopped;
                    cancel();
                    co_return;
                }
            }
            if (device_.stopped) co_return;
            device_.enable_udp();
            services_.mark_startup_ready();
            std::vector<Task> tasks;
            tasks.reserve(channels_.size()+1+(demand_ ? 1 : 0));
            tasks.push_back(pump());
            for (auto& channel:channels_) tasks.push_back(channel.run());
            if (demand_) tasks.push_back(watch_demand());
            (void)co_await capy::when_all(std::move(tasks));
        }
    public:
        Runtime(Prepared& prepared,std::stop_token stop,Link link,EndpointServices& services,
                std::uint64_t generation,Demand* demand)
            : prepared_(prepared),services_(services),shutdown_(stop),device_(prepared,services,link,generation),
              demand_(demand) {
            if (demand_) {
                demand_wake_.attach(context_);
                demand_->set_wake(&demand_wake_);
            }
        }
        ~Runtime() {
            if (demand_) {
                demand_->set_wake(nullptr);
                demand_wake_.close();
            }
        }
        Runtime(Runtime const&)=delete;
        auto operator=(Runtime const&) -> Runtime& = delete;
        auto start() -> bool {
            auto& cfg=*prepared_.config;
            if (shutdown_.stop_requested() || !routes_.init(cfg,context_,shutdown_) || !device_.start(context_)) return false;
            auto* detour=cfg.uses_detour() ? routes_.detour_server() : nullptr;
            if (cfg.uses_detour() && !detour) return false;
            for (std::size_t i=0;i<device_.wakes.size();++i)
                channels_.emplace_back(device_,context_,prepared_,detour,i);
            return true;
        }
        auto request_change() -> void {
            capy::post_work(context_.get_executor(),[this]() noexcept {
                changed_=true;
                cancel();
            });
        }
        auto changed() const noexcept -> bool { return changed_; }
        auto idle() const noexcept -> bool { return idle_; }
        auto run() -> bool {
            std::stop_callback stop(shutdown_,[this]() noexcept {
                device_.waiter.cancel();
                capy::post_work(context_.get_executor(),[this]() noexcept { cancel(); });
            });
            auto finish=[this]() noexcept { done_=true; context_.stop(); };
            capy::run_async(context_.get_executor(),finish,[this,finish](std::exception_ptr) noexcept {
                device_.failed=true;
                cancel();
                finish();
            })(drive());
            while (!done_) {
                context_.restart();
                if (shutdown_.stop_requested()) cancel();
                context_.run();
            }
            return !device_.failed;
        }
    };
}
