module cli.tailscale_endpoint;
import std;
import cli.tailscale_bootstrap;
import cli.tailscale_prepare;
import cli.tailscale_mesh_link;
import cli.tailscale_registry;
import cli.tailscale_relay_runner;
import cli.tailscale_tun;
import net.udp_socket;
import functional;
import platform.socket_options;
import relay;
import proxy.v4;

namespace cli::tailscale_endpoint {
    namespace {
        using prepare_detail::PreparedEndpoint;
        using prepare_detail::prepare_endpoint;
        using driver::Runtime;

        auto drive(PreparedEndpoint& prepared,EndpointServices& services,NetlinkWorker& tun,
                   NetworkGeneration& changes,std::stop_token stop,UserspaceLink* link=nullptr) -> bool {
            auto& cfg=*prepared.config;
            // Recreate only the executor and its physical transports. File
            // locks and the shared management configuration retain identity.
            auto bootstrap=cfg.bootstrap_relay_server;
            auto detour=cfg.detour_relay_server;
            auto slot=cfg.detour_relay_slot;
            auto lookup=cfg.bootstrap_dns;
            while (!stop.stop_requested()) {
                auto generation=changes.generation();
                {
                    Runtime runtime{prepared,stop,link,services,tun,generation};
                    if (!runtime.start()) return false;
                    NetworkGeneration::Lease lease(changes,generation,runtime);
                    if (!runtime.run()) return false;
                    if (!runtime.changed() || stop.stop_requested()) return true;
                }
                if (!link && !tun.drain_generation()) return false;
                cfg.bootstrap_relay_server=bootstrap;
                cfg.detour_relay_server=detour;
                cfg.detour_relay_slot=slot;
                cfg.bootstrap_dns=lookup;
                if (!prepared.bind_socket()) return false;
            }
            return true;
        }

        auto run_userspace(Config&& config, std::stop_token stop, UserspaceLink& userspace,
                           std::shared_ptr<EndpointServices> const& services) -> int {
            auto reject = [](std::string_view reason) { std::cerr << "Tailscale endpoint: " << reason << '\n'; return 1; };
            auto prepared = prepare_endpoint(std::move(config));
            if (!prepared) {
                services->mark_startup_failed(prepared.error());
                return reject(prepared.error());
            }
            NetlinkWorker tun("");
            if (!drive(*prepared,*services,tun,userspace.changes,stop,&userspace)) {
                services->mark_startup_failed("cannot initialize mesh endpoint");
                return stop.stop_requested() ? 0 : reject("control or data plane failed");
            }
            if (stop.stop_requested()) services->mark_startup_failed("startup cancelled");
            return 0;
        }
        class LiveSystemService final {
            std::optional<PreparedEndpoint> prepared_;
            std::shared_ptr<EndpointServices> services_;
            EndpointRegistry::Registration reg_;
            std::atomic_bool ok_{true};
            bool drained_ = true, stopped_ = false;
            mutable std::mutex err_mu_; std::string err_;
            NetlinkWorker tun_;
            NetworkGeneration changes_;
            std::jthread thread_;
        public:
            LiveSystemService(PreparedEndpoint p, std::shared_ptr<EndpointServices> s, EndpointRegistry::Registration r)
                : prepared_(std::move(p)), services_(std::move(s)), reg_(std::move(r)),tun_(prepared_->config->interface),
                  thread_([this](std::stop_token stop) {
                      auto fail_svc = [&](char const* msg) {
                          services_->mark_startup_failed(msg);
                          std::lock_guard lk(err_mu_);
                          err_ = msg;
                          ok_.store(false, std::memory_order_release);
                      };
                      try {
                          if (!drive(*prepared_,*services_,tun_,changes_,stop) && !stop.stop_requested()) fail_svc("Tailscale system TUN control or data plane failed");
                      } catch (...) { fail_svc("Tailscale system TUN worker threw exception"); }
                  }) {}
            ~LiveSystemService() { stop(); }
            auto request_network_change(std::uint64_t previous,std::uint64_t current) noexcept -> void {
                changes_.request(previous,current);
            }
            auto healthy() const noexcept -> bool { return !stopped_ && ok_.load(std::memory_order_acquire) && !tun_.failed(); }
            auto drained() const noexcept -> bool { return drained_ && (stopped_ || tun_.drained()); }
            auto device_name() const -> std::string { return !stopped_ ? tun_.device_name() : std::string{}; }
            auto failure() const -> std::optional<std::string> { if (stopped_) return std::nullopt; std::lock_guard lk(err_mu_); return err_.empty() ? std::nullopt : std::optional(err_); }
            auto stop() noexcept -> void {
                if (stopped_) return;
                stopped_ = true; thread_.request_stop(); if (thread_.joinable()) thread_.join();
                tun_.shutdown_and_join();
                drained_ = drained_ && tun_.drained();
                reg_.reset(); services_.reset(); prepared_.reset();
            }
        };
    }
    [[gnu::cold, clang::minsize]] auto make_userspace(Config config, ExitLinks* exits) -> std::expected<relay::MeshLink, std::string> {
        if (config.system) return std::unexpected("system TUN mode is not supported by userspace Tailscale host");
        if (!exits && !config.exit_nodes.empty()) return std::unexpected("Tailscale exit references require a shared outbound table");
        auto tag = config.tag.empty() ? config.name : config.tag;
        std::ranges::sort(config.exit_nodes);
        if (!config.exit_nodes.empty() && (config.exit_nodes.front().empty() ||
            std::ranges::adjacent_find(config.exit_nodes)!=config.exit_nodes.end()))
            return std::unexpected("empty or duplicate Tailscale exit reference");
        auto views = config.exit_nodes;
        auto bind = [&](std::shared_ptr<OutboundLink> owner, EndpointRegistry::Registration registration) {
            std::size_t index=0;
            for (auto& name : views) {
                auto view = pro::make_proxy_shared<relay::MeshLinkFacade, AliasedOutboundLink>(
                    owner, EndpointRegistry::Registration{}, ++index);
                exits->emplace(std::pair{tag, std::move(name)}, std::move(view));
            }
            return pro::make_proxy_shared<relay::MeshLinkFacade, AliasedOutboundLink>(std::move(owner), std::move(registration));
        };
        auto fp = config.config_generation != 0 ? bootstrap_detail::userspace_config_fingerprint(config) : std::string{};
        if (config.config_generation != 0 && !fp.empty()) {
            if (auto [reused, reused_svc] = LiveUserspaceTable::instance().find_reusable(tag, fp, config.tcp_options); reused && reused_svc) {
                auto alias_reg = EndpointRegistry::instance().alias_generation(tag, config.config_generation);
                if (alias_reg.generation() != 0 && alias_reg.services() == reused_svc)
                    return bind(std::move(reused), std::move(alias_reg));
            }
        }
        auto services = std::make_shared<EndpointServices>(tag, config.state_dir); services->expect_startup();
        auto reg = std::make_shared<EndpointRegistry::Registration>(EndpointRegistry::instance().register_endpoint(tag, services, config.config_generation));
        auto slot = config.detour_relay_slot;
        auto options = config.tcp_options;
        auto owned = std::make_shared<OutboundLink>([config = std::move(config), services, reg = std::move(reg)](std::stop_token stop, UserspaceLink& link) mutable {
            try { return run_userspace(std::move(config), std::move(stop), link, services); }
            catch (...) { services->mark_startup_failed("Tailscale endpoint worker threw during startup"); throw; }
        });
        if (slot) slot->retire.emplace_back([link=std::weak_ptr(owned)]() noexcept {
            if (auto endpoint=link.lock()) endpoint->stop();
        });
        if (!fp.empty()) LiveUserspaceTable::instance().record(tag, std::move(fp), std::move(options), owned, services);
        return bind(std::move(owned), {});
    }
    auto make_system_service(Config config) -> std::expected<SystemService, std::string> {
        if (!config.system) return std::unexpected("Tailscale system service requires system = true");
        auto tag = config.tag.empty() ? config.name : config.tag;
        auto prepared = prepare_endpoint(std::move(config));
        if (!prepared) return std::unexpected(prepared.error());
        auto services = std::make_shared<EndpointServices>(tag, prepared->config->state_dir);
        services->set_system_mode(true);
        services->expect_startup();
        auto reg = EndpointRegistry::instance().register_endpoint(tag, services, prepared->config->config_generation);
        auto live=std::make_unique<LiveSystemService>(std::move(*prepared),services,std::move(reg));
        if (auto started=services->wait_startup_ready(); !started) return std::unexpected(started.error());
        return SystemService(std::move(live));
    }
}
