module plugin.tailscale.derp_selector;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;
import plugin.tailscale.control_messages;

namespace tailscale::derp_selector {
    namespace {
        namespace cm = control_messages;
        auto micros(auto duration) -> std::int64_t {
            return std::chrono::duration_cast<std::chrono::microseconds>(duration).count();
        }

        auto same_node_endpoint(DerpNodeSpec const& a, DerpNodeSpec const& b) noexcept -> bool {
            return a.host_name == b.host_name && a.derp_port == b.derp_port &&
                   a.ipv4 == b.ipv4 && a.ipv6 == b.ipv6 && a.cert_name == b.cert_name;
        }
    }

    auto DerpMapSelector::node_key(DerpNodeSpec const& node) noexcept -> KeyView {
        return {node.region_id, node.name.empty() ? node.host_name : node.name};
    }

    auto DerpMapSelector::Candidate::target() const -> DerpTarget {
        DerpTarget out;
        out.region_id = region->region_id;
        out.region_code = region->region_code;
        out.node_name = node->name;
        out.host_name = node->host_name;
        out.port = node->derp_port;
        out.authority=http_authority(node->host_name,node->derp_port,default_derp_port);
        out.tls_server_name = std::string(node->effective_tls_server_name());
        if (auto sha = node->pinned_cert_sha256()) out.tls_cert_sha256 = std::string(*sha);
        if (!node->ipv4.empty()) {
            if (valid_ip_literal(node->ipv4, 4)) out.ipv4 = node->ipv4;
            else out.ipv4_disabled = true;
        }
        if (!node->ipv6.empty()) {
            if (valid_ip_literal(node->ipv6, 16)) out.ipv6 = node->ipv6;
            else out.ipv6_disabled = true;
        }
        out.insecure_for_tests = node->insecure_for_tests;
        out.measured_rtt = rtt;
        out.effective_score_us = weighted_rtt();
        return out;
    }

    auto DerpMapSelector::choose_locked(Clock::time_point now, DerpRegionSpec const* only) const
        -> std::optional<Candidate> {

        relay_options_.clear();
        auto collect=[&](DerpRegionSpec const& region) {
            auto score=map_.score_for(region.region_id);
            for (std::size_t slot=0;slot<region.nodes.size();++slot) {
                auto const& node=region.nodes[slot];
                if (!node.can_serve_derp(options_.allow_insecure_for_tests)) continue;
                auto it=health_.find(node_key(node));
                auto h=it==health_.end() ? nullptr : &it->second;
                relay_options_.push_back({h && h->rtt ? h->rtt->count() : -1,
                    h ? micros(now-h->rtt_updated) : 0,h ? micros(h->failed_until-now) : 0,
                    score,slot,region.region_id,region.avoid || region.no_measure_no_home});
            }
        };
        if (only) collect(*only);
        else for (auto const& entry:map_.regions) collect(entry.second);
        RelayPolicy policy{micros(options_.probe_ttl),options_.home_hysteresis_min_delta.count(),
            micros(options_.home_min_dwell),current_home_since_==Clock::time_point{} ?
                std::numeric_limits<std::int64_t>::max() : micros(now-current_home_since_),
            options_.home_hysteresis_ratio,current_home_ ? current_home_ : options_.preferred_home_region};
        std::int64_t rtt=-1;
        auto index=::tailscale::wire::choose_relay(relay_options_.data(),relay_options_.size(),&policy,&rtt);
        if (index>=relay_options_.size()) return std::nullopt;
        auto const& selected=relay_options_[index];
        auto const& region=map_.regions.at(selected.region);
        Candidate winner{&region,&region.nodes[selected.slot],{},selected.score};
        if (rtt>=0) winner.rtt=std::chrono::microseconds(rtt);
        return winner;
    }

    auto DerpMapSelector::reconcile_health_locked(DerpMap const& previous) -> void {
        for (auto it = health_.begin(); it != health_.end();) {
            auto const& [rid, name] = it->first;
            auto find_node = [&](DerpMap const& map) -> DerpNodeSpec const* {
                auto region = map.regions.find(rid);
                if (region == map.regions.end()) return nullptr;
                for (auto const& node : region->second.nodes)
                    if (node_key(node) == KeyView{rid, name}) return &node;
                return nullptr;
            };
            auto prior = find_node(previous);
            auto next = find_node(map_);
            if (!prior || !next || !same_node_endpoint(*prior, *next)) {
                it = health_.erase(it);
                continue;
            }
            // A changed STUN service invalidates latency but not a DERP connection failure.
            if (prior->stun_port != next->stun_port || prior->stun_test_ip != next->stun_test_ip)
                it->second.rtt.reset();
            ++it;
        }
        if (current_home_ != 0) {
            auto it = map_.regions.find(current_home_);
            if (it == map_.regions.end() || !it->second.can_serve_home(options_.allow_insecure_for_tests)) {
                current_home_ = 0;
                current_home_since_ = Clock::time_point{};
            } else if (auto old = previous.regions.find(current_home_);
                       old == previous.regions.end() || old->second.nodes != it->second.nodes) {
                current_home_since_ = Clock::time_point{};
            }
        }
    }

    auto DerpMapSelector::set_options(SelectorOptions options) -> void {
        std::lock_guard lock(mutex_);
        options_ = options;
        if (options_.preferred_home_region != 0 && current_home_ == 0)
            current_home_ = options_.preferred_home_region;
    }

    auto DerpMapSelector::options() const -> SelectorOptions {
        std::lock_guard lock(mutex_);
        return options_;
    }

    auto DerpMapSelector::apply_map_json(cm::JsonField derp_map_field, std::uint16_t self_home_derp) noexcept
        -> std::expected<bool, cm::Failure> {
        std::lock_guard lock(mutex_);
        DerpMap prev;
        if (derp_map_field.presence == cm::Presence::value) {
            try { prev = map_; }
            catch (...) { return std::unexpected(cm::Failure{cm::Error::limit}); }
        }
        auto updated = apply_derp_map_delta(map_, derp_map_field);
        if (!updated) return std::unexpected(updated.error());
        bool hint_changed = false;
        if (self_home_derp != 0 && options_.preferred_home_region != self_home_derp) {
            options_.preferred_home_region = self_home_derp;
            if (current_home_ == 0) current_home_ = self_home_derp;
            hint_changed = true;
        }
        if (*updated) { reconcile_health_locked(prev); ++generation_; }
        return *updated || hint_changed;
    }

    auto DerpMapSelector::apply_map(DerpMap const& map, std::uint16_t self_home_derp) -> bool {
        std::lock_guard lock(mutex_);
        bool map_changed = map_ != map;
        bool hint_changed = self_home_derp != 0 && options_.preferred_home_region != self_home_derp;
        if (!map_changed && !hint_changed) return false;
        if (map_changed) {
            DerpMap next = map;
            std::swap(map_, next);
            reconcile_health_locked(next);
        }
        if (hint_changed) {
            options_.preferred_home_region = self_home_derp;
            if (current_home_ == 0 && map_.regions.contains(self_home_derp) &&
                map_.regions.at(self_home_derp).can_serve_home(options_.allow_insecure_for_tests)) current_home_ = self_home_derp;
        }
        ++generation_;
        return true;
    }

    auto DerpMapSelector::clear() noexcept -> void {
        std::lock_guard lock(mutex_);
        map_ = {};
        health_.clear();
        current_home_ = options_.preferred_home_region;
        current_home_since_ = Clock::time_point{};
        ++generation_;
    }

    auto DerpMapSelector::health_locked(std::uint16_t region_id, std::string_view name) -> NodeHealth& {
        auto it = health_.lower_bound(KeyView{region_id, name});
        if (it != health_.end() && it->first.first == region_id && it->first.second == name) return it->second;
        return health_.try_emplace(it, std::make_pair(region_id, std::string(name)))->second;
    }

    auto DerpMapSelector::record_probe_rtt(std::uint16_t region_id, std::string_view node_name,
                                           std::chrono::microseconds rtt, Clock::time_point now,
                                           std::optional<std::uint64_t> generation) -> void {
        if (region_id == 0 || rtt.count() < 0) return;
        std::lock_guard lock(mutex_);
        if (generation && *generation != generation_) return;
        auto& h = health_locked(region_id, node_name);

        h.rtt=std::chrono::microseconds(::tailscale::wire::sample_rtt(h.rtt ? h.rtt->count() : -1,
            micros(now-h.rtt_updated),micros(options_.probe_ttl),rtt.count(),options_.rtt_ewma_alpha));
        h.rtt_updated = now;
        h.failed_until = Clock::time_point{};
    }

    auto DerpMapSelector::record_failure(std::uint16_t region_id, std::string_view node_name,
                                         Clock::time_point now) -> void {
        if (region_id == 0) return;
        std::lock_guard lock(mutex_);
        auto& h = health_locked(region_id, node_name);
        h.failed_until = now + options_.failure_cooldown;
    }

    template<class Visit>
    auto DerpMapSelector::visit_probes_locked(Visit visit) const -> void {
        for (auto const& [rid, region] : map_.regions) {
            if (region.avoid || region.no_measure_no_home) continue;
            std::size_t added = 0;
            for (auto const& node : region.nodes) {
                if (added >= 2) break;
                if (!node.stun_enabled() || !is_valid_derp_tls_host(node.host_name)) continue;
                if (node.insecure_for_tests && !options_.allow_insecure_for_tests) continue;
                bool v4_off = !node.ipv4.empty() && !valid_ip_literal(node.ipv4, 4);
                bool v6_off = !node.ipv6.empty() && !valid_ip_literal(node.ipv6, 16);
                if (v4_off && v6_off) continue;
                if (!node.stun_test_ip.empty() &&
                    (v4_off || !valid_ip_literal(node.stun_test_ip, 4)) &&
                    (v6_off || !valid_ip_literal(node.stun_test_ip, 16))) continue;
                visit(rid, node, v4_off, v6_off);
                ++added;
            }
        }
    }

    auto DerpMapSelector::probe_target_count() const -> std::size_t {
        std::lock_guard lock(mutex_);
        std::size_t count = 0;
        visit_probes_locked([&](auto&&...) { ++count; });
        return count;
    }

    auto DerpMapSelector::probe_targets(std::size_t round) const -> std::vector<StunProbeTarget> {
        std::lock_guard lock(mutex_);
        std::vector<StunProbeTarget> out;
        out.reserve(map_.regions.size());
        visit_probes_locked([&](std::uint16_t rid, DerpNodeSpec const& node, bool v4_off, bool v6_off) {
            StunProbeTarget target{rid, node.name.empty() ? node.host_name : node.name, node.host_name, std::nullopt, std::nullopt,
                                   static_cast<std::uint16_t>(node.stun_port), generation_, v4_off, v6_off};
            if (!node.stun_test_ip.empty()) {
                if (valid_ip_literal(node.stun_test_ip, 4)) target.ipv4 = node.stun_test_ip;
                else if (valid_ip_literal(node.stun_test_ip, 16)) target.ipv6 = node.stun_test_ip;
            } else {
                if (!v4_off && !node.ipv4.empty()) target.ipv4 = node.ipv4;
                if (!v6_off && !node.ipv6.empty()) target.ipv6 = node.ipv6;
            }
            out.push_back(std::move(target));
        });
        auto first = out.begin();
        auto home = std::ranges::find(out, current_home_, &StunProbeTarget::region_id);
        if (home != out.end()) {
            auto last = std::find_if(home, out.end(), [&](auto const& target) {
                return target.region_id != current_home_;
            });
            first = std::rotate(first, home, last);
        }
        auto remaining = static_cast<std::size_t>(out.end() - first);
        if (remaining > 1 && round != 0)
            std::rotate(first, first + static_cast<std::ptrdiff_t>(round % remaining), out.end());
        return out;
    }

    auto DerpMapSelector::select_home(Clock::time_point now) -> std::optional<DerpTarget> {
        std::lock_guard lock(mutex_);
        auto best = choose_locked(now);
        if (!best) return std::nullopt;
        auto target = best->target();
        if (current_home_ != target.region_id || current_home_since_ == Clock::time_point{}) {
            current_home_ = target.region_id;
            current_home_since_ = now;
        }
        return target;
    }

    auto DerpMapSelector::select_for_region(std::uint16_t region_id, Clock::time_point now) const
        -> std::optional<DerpTarget> {
        std::lock_guard lock(mutex_);
        auto it = map_.regions.find(region_id);
        if (it == map_.regions.end()) return std::nullopt;
        auto candidate = choose_locked(now,&it->second);
        if (!candidate) return std::nullopt;
        return candidate->target();
    }

    auto DerpMapSelector::generation() const noexcept -> std::uint64_t {
        std::lock_guard lock(mutex_);
        return generation_;
    }

    auto DerpMapSelector::empty() const noexcept -> bool {
        std::lock_guard lock(mutex_);
        return map_.regions.empty();
    }

    auto DerpMapSelector::snapshot() const -> DerpMap {
        std::lock_guard lock(mutex_);
        return map_;
    }
}
