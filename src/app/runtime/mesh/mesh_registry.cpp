module;
#include "../../../../include/nexus/protocol_mesh.h"
module cli.mesh_registry;
import std;
import packet.tun_network_plan;
import platform.ip_address;

namespace cli::mesh_endpoint {
    auto EndpointServices::expect_startup() noexcept -> void {
        std::lock_guard lock(start_mu_);
        startup_state_ = StartupState::pending;
        startup_error_.clear();
    }

    auto EndpointServices::mark_startup_ready() noexcept -> void {
        std::lock_guard lock(start_mu_);
        if (startup_state_ == StartupState::pending || startup_state_ == StartupState::none)
            startup_state_ = StartupState::ready;
        start_cv_.notify_all();
    }

    auto EndpointServices::mark_startup_failed(std::string reason) noexcept -> void {
        std::lock_guard lock(start_mu_);
        if (startup_state_ != StartupState::ready) {
            startup_state_ = StartupState::failed;
            startup_error_ = reason.empty() ? "Mesh endpoint failed during startup" : std::move(reason);
        }
        start_cv_.notify_all();
    }

    auto EndpointServices::wait_startup_ready() -> std::expected<void, std::string> {
        std::unique_lock lock(start_mu_);
        if (startup_state_ == StartupState::none || startup_state_ == StartupState::ready) return {};
        // Only local preparation is pending here. No control connection or
        // interactive authorization must complete before publishing the worker.
        start_cv_.wait(lock, [&] { return startup_state_ != StartupState::pending; });
        if (startup_state_ == StartupState::ready) return {};
        return std::unexpected(startup_error_.empty() ? "Mesh endpoint failed during startup" : startup_error_);
    }

    auto EndpointServices::bind(std::shared_ptr<Binding> binding) -> void {
        std::lock_guard lock(start_mu_);
        binding_=std::move(binding);
    }
    auto EndpointServices::binding() -> std::shared_ptr<Binding> {
        std::lock_guard lock(start_mu_);
        return binding_;
    }
    auto EndpointServices::set_activity(void* context,void (*fn)(void*,bool) noexcept) noexcept -> void {
        std::lock_guard lock(start_mu_);
        if (activity_ && activity_pinned_) activity_(activity_context_,false);
        activity_context_=context;
        activity_=fn;
        if (activity_ && activity_pinned_) activity_(activity_context_,true);
    }
    auto EndpointServices::pin_activity(bool pinned) noexcept -> void {
        std::lock_guard lock(start_mu_);
        if (std::exchange(activity_pinned_,pinned)!=pinned && activity_)
            activity_(activity_context_,pinned);
    }
    auto EndpointServices::set_packet_wake(void* context,void (*wake)(void*) noexcept) noexcept -> void {
        std::lock_guard lock(start_mu_);
        packet_context_=context;
        packet_wake_=wake;
    }
    auto EndpointServices::wake_packets() noexcept -> void {
        std::lock_guard lock(start_mu_);
        if (packet_wake_) packet_wake_(packet_context_);
    }
    auto EndpointServices::has_known_node_key(std::array<std::uint8_t,32> const& key) noexcept -> bool {
        auto cfg=binding();
        return cfg && cfg->mesh->known_key(cfg->configuration,{key.data(),key.size()})==1;
    }

    auto AppliedTun::path(packet::TunCidr const& target) const noexcept -> Path {
        int best = -1;
        for (auto const& route : plan.routes)
            if (route.prefix > best && packet::tun_cidr_covers(route, target)) best = route.prefix;
        if (best < 0) return Path::underlay;
        auto bypass = [&](packet::TunCidr const& route) {
            return route.prefix >= best && packet::tun_cidr_covers(route, target);
        };
        if (std::ranges::any_of(active_excludes ? *active_excludes : plan.excludes, bypass))
            return Path::underlay;
        // A tentative exclusion is safe for neither a physical peer nor a
        // tunnel DNS request until the backend confirms which path it took.
        if (!active_excludes && std::ranges::any_of(plan.optional_excludes, bypass)) return Path::uncertain;
        return Path::tunnel;
    }

    auto AppliedTun::routes_ip(platform::IpAddress const& ip) const noexcept -> bool {
        if (ip.size != 4 && ip.size != 16) return false;
        return path({static_cast<std::uint8_t>(ip.size == 4 ? 4 : 6), ip.bytes,
                     static_cast<std::uint8_t>(ip.size == 4 ? 32 : 128)}) == Path::tunnel;
    }

    auto EndpointRegistry::WeakSlot::resolve() const -> std::shared_ptr<EndpointServices> {
        if (auto p = primary.lock()) return p;
        for (auto it = aliases.rbegin(); it != aliases.rend(); ++it) {
            if (auto a = it->second.lock()) return a;
        }
        return nullptr;
    }

    auto EndpointRegistry::current_staging_tx() noexcept -> std::uint64_t& {
        thread_local std::uint64_t tx = 0;
        return tx;
    }

    auto EndpointRegistry::current_bypass_depth() noexcept -> std::uint32_t& {
        thread_local std::uint32_t depth = 0;
        return depth;
    }

    auto EndpointRegistry::begin_staging() -> std::uint64_t {
        std::lock_guard lock(mutex_);
        auto tx = next_staging_tx_++;
        staged_.try_emplace(tx);
        return tx;
    }

    auto EndpointRegistry::prepare_staging_commit(std::uint64_t tx) -> std::expected<void, std::string> {
        try {
            std::vector<std::shared_ptr<EndpointServices>> to_check;
            {
                std::lock_guard lock(mutex_);
                auto it = staged_.find(tx);
                if (it == staged_.end()) return {};
                for (auto const& item : it->second.slots) {
                    auto svc=item.services.lock();
                    if (!svc) return std::unexpected("Mesh endpoint '" + item.tag + "' stopped during setup");
                    to_check.push_back(std::move(svc));
                }
            }
            for (auto const& svc : to_check) {
                if (auto r = svc->wait_startup_ready(); !r)
                    return std::unexpected("Mesh endpoint '" + std::string(svc->tag()) + "': " + r.error());
            }
            std::lock_guard lock(mutex_);
            auto it = staged_.find(tx);
            if (it == staged_.end()) return {};
            EntryMap next_nodes;
            for (auto const& item : it->second.slots) {
                if (auto svc = item.services.lock())
                    next_nodes.insert_or_assign(item.tag, Slot{item.generation, std::move(svc)});
            }
            it->second.prepared_nodes = std::move(next_nodes);
            it->second.prepared = true;
            return {};
        } catch (std::bad_alloc const&) {
            return std::unexpected("out of memory preparing Mesh registry commit");
        }
    }

    auto EndpointRegistry::commit_prepared_staging(std::uint64_t tx) noexcept -> void {
        bool committed = false;
        {
            std::lock_guard lock(mutex_);
            auto it = staged_.find(tx);
            if (it == staged_.end()) return;
            auto& nodes = it->second.prepared_nodes;
            while (!nodes.empty()) {
                auto node = nodes.extract(nodes.begin());
                if (activity_pins_.contains(node.key())) node.mapped().services->pin_activity(true);
                if (auto existing = entries_.find(node.key()); existing != entries_.end()) {
                    if (existing->second.services!=node.mapped().services)
                        existing->second.services->pin_activity(false);
                    existing->second = std::move(node.mapped());
                } else entries_.insert(std::move(node));
            }
            staged_.erase(it);
            registry_epoch_detail::bump_metadata_epoch_only();
            committed = true;
        }
        if (committed) registry_epoch_detail::notify_metadata_change();
    }

    auto EndpointRegistry::abort_staging(std::uint64_t tx) noexcept -> void {
        std::lock_guard lock(mutex_);
        staged_.erase(tx);
    }

    auto EndpointRegistry::unregister_alias(std::string const& tag, std::uint64_t token, std::uint64_t config_generation) noexcept -> void {
        if (config_generation == 0 || token == 0) return;
        std::lock_guard lock(mutex_);
        auto cit = by_config_gen_.find(ConfigGenKey{tag, config_generation});
        if (cit == by_config_gen_.end()) return;
        std::erase_if(cit->second.aliases, [token](auto const& item) { return item.first == token; });
        if (cit->second.empty()) by_config_gen_.erase(cit);
    }

    auto EndpointRegistry::unregister(std::string const& tag, std::uint64_t generation, std::uint64_t config_generation) noexcept -> void {
        bool changed = false;
        {
            std::lock_guard lock(mutex_);
            auto it = entries_.find(tag);
            if (it != entries_.end() && it->second.generation == generation) {
                it->second.services->pin_activity(false);
                entries_.erase(it);
                changed = true;
            }
            if (config_generation != 0) {
                auto cit = by_config_gen_.find(ConfigGenKey{tag, config_generation});
                if (cit != by_config_gen_.end() && cit->second.primary_gen == generation) {
                    cit->second.primary_gen = 0;
                    cit->second.primary.reset();
                    if (cit->second.empty()) by_config_gen_.erase(cit);
                    changed = true;
                }
            }
            if (changed) registry_epoch_detail::bump_metadata_epoch_only();
        }
        if (changed) registry_epoch_detail::notify_metadata_change();
    }

    EndpointRegistry::ScopedStaging::ScopedStaging(EndpointRegistry& reg)
        : registry_(&reg), tx_(reg.begin_staging()), prev_tx_(current_staging_tx()) {
        current_staging_tx() = tx_;
    }

    EndpointRegistry::ScopedStaging::~ScopedStaging() {
        if (!registry_) return;
        if (current_staging_tx() == tx_) current_staging_tx() = prev_tx_;
        if (!committed_) registry_->abort_staging(tx_);
    }

    auto EndpointRegistry::ScopedStaging::prepare_commit() -> std::expected<void, std::string> {
        if (!registry_ || committed_) return {};
        auto r = registry_->prepare_staging_commit(tx_);
        if (r) prepared_ = true;
        return r;
    }

    auto EndpointRegistry::ScopedStaging::commit_prepared() noexcept -> void {
        if (!registry_ || committed_) return;
        if (current_staging_tx() == tx_) current_staging_tx() = prev_tx_;
        registry_->commit_prepared_staging(tx_);
        committed_ = true;
    }

    auto EndpointRegistry::ScopedStaging::commit() -> void {
        if (!registry_ || committed_) return;
        if (!prepared_) {
            auto r = prepare_commit();
            if (!r) throw std::bad_alloc();
        }
        commit_prepared();
    }

    auto EndpointRegistry::Registration::operator=(Registration&& o) noexcept -> Registration& {
        if (this != &o) {
            reset(); registry_ = std::exchange(o.registry_, nullptr); tag_ = std::move(o.tag_);
            generation_ = std::exchange(o.generation_, 0); config_generation_ = std::exchange(o.config_generation_, 0);
            alias_only_ = std::exchange(o.alias_only_, false); services_ = std::move(o.services_);
        }
        return *this;
    }

    auto EndpointRegistry::Registration::reset() noexcept -> void {
        if (registry_ && generation_ != 0) {
            if (alias_only_) registry_->unregister_alias(tag_, generation_, config_generation_);
            else registry_->unregister(tag_, generation_, config_generation_);
        }
        registry_ = nullptr; generation_ = 0; config_generation_ = 0; alias_only_ = false; services_.reset();
    }

    auto EndpointRegistry::instance() -> EndpointRegistry& {
        static EndpointRegistry registry;
        return registry;
    }

    auto EndpointRegistry::live_identity(std::string_view directory) const -> bool {
        if (directory.empty() || !current_staging_tx() || current_bypass_depth()) return false;
        std::lock_guard lock(mutex_);
        return std::ranges::any_of(entries_, [&](auto const& entry) {
            return entry.second.services && entry.second.services->owns_identity(directory);
        });
    }

    auto EndpointRegistry::register_endpoint(std::string tag, std::shared_ptr<EndpointServices> services,
                                             std::uint64_t config_generation) -> Registration {
        if (!services || tag.empty() || current_bypass_depth() > 0) return {};
        std::uint64_t gen = 0;
        auto const active_tx = current_staging_tx();
        bool notify = false;
        {
            std::lock_guard lock(mutex_);
            gen = next_generation_++;
            if (config_generation != 0) {
                auto& slot = by_config_gen_[ConfigGenKey{tag, config_generation}];
                slot.primary_gen = gen;
                slot.primary = services;
            }
            if (active_tx != 0) {
                if (auto it = staged_.find(active_tx); it != staged_.end()) {
                    it->second.slots.push_back(StagedSlot{tag, gen, services});
                    return Registration{this, std::move(tag), gen, std::move(services), config_generation};
                }
            }
            auto [entry, inserted]=entries_.try_emplace(tag,Slot{gen,services});
            if (!inserted) {
                if (entry->second.services!=services) entry->second.services->pin_activity(false);
                entry->second=Slot{gen,services};
            }
            if (activity_pins_.contains(tag)) services->pin_activity(true);
            registry_epoch_detail::bump_metadata_epoch_only();
            notify = true;
        }
        if (notify) registry_epoch_detail::notify_metadata_change();
        return Registration{this, std::move(tag), gen, std::move(services), config_generation};
    }

    auto EndpointRegistry::alias_generation(std::string tag, std::uint64_t next_config_generation) -> Registration {
        if (tag.empty() || next_config_generation == 0 || current_bypass_depth() > 0) return {};
        std::lock_guard lock(mutex_);
        auto it = entries_.find(tag);
        if (it == entries_.end() || !it->second.services) return {};
        auto const alias_token = next_generation_++;
        by_config_gen_[ConfigGenKey{tag, next_config_generation}].aliases.emplace_back(alias_token, it->second.services);
        return Registration{this, std::move(tag), alias_token, it->second.services, next_config_generation, true};
    }

    auto EndpointRegistry::find(std::string_view tag, std::uint64_t config_generation) const -> std::shared_ptr<EndpointServices> {
        std::lock_guard lock(mutex_);
        if (config_generation != 0) {
            if (auto it = by_config_gen_.find(ConfigGenKey{std::string(tag), config_generation}); it != by_config_gen_.end()) {
                if (auto svc = it->second.resolve()) return svc;
            }
            if (auto it = entries_.find(tag); it != entries_.end() && it->second.services && it->second.services->is_system_mode())
                return it->second.services;
            return nullptr;
        }
        auto it = entries_.find(tag);
        return it == entries_.end() ? nullptr : it->second.services;
    }

    auto EndpointRegistry::find_generation(std::string_view tag) const -> std::uint64_t {
        std::lock_guard lock(mutex_);
        auto it = entries_.find(tag);
        return it == entries_.end() ? 0 : it->second.generation;
    }

    auto EndpointRegistry::pin_activity(std::string tag) -> ActivityPin {
        std::lock_guard lock(mutex_);
        auto [entry,inserted]=activity_pins_.try_emplace(tag,0);
        ++entry->second;
        if (inserted)
            if (auto current=entries_.find(tag); current!=entries_.end())
                current->second.services->pin_activity(true);
        return {std::move(tag),[](std::string_view tag) noexcept { instance().release_activity(tag); }};
    }
    auto EndpointRegistry::release_activity(std::string_view tag) noexcept -> void {
        std::lock_guard lock(mutex_);
        auto entry=activity_pins_.find(tag);
        if (entry==activity_pins_.end() || --entry->second) return;
        activity_pins_.erase(entry);
        if (auto current=entries_.find(tag); current!=entries_.end())
            current->second.services->pin_activity(false);
    }
}
