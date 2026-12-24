module tailscale.derp_selector;
import std;
import platform.ip_address;
import tailscale.control_messages;

namespace tailscale::derp_selector {
    namespace {
        namespace cm = control_messages;

        auto valid_ip_literal(std::string_view text, std::uint8_t expected_size) noexcept -> bool {
            if (text.empty() || text == "none") return false;
            auto parsed = platform::parse_ip_address(text);
            return parsed && parsed->size == expected_size;
        }

        auto is_valid_derp_tls_host(std::string_view host) noexcept -> bool {
            if (host.empty() || host.size() > 253) return false;
            if (platform::parse_ip_address(host).has_value()) return true;
            bool only_numeric = true;
            std::size_t start = 0;
            for (std::size_t i = 0; i <= host.size(); ++i) {
                if (i == host.size() || host[i] == '.') {
                    auto label = host.substr(start, i - start);
                    if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return false;
                    start = i + 1;
                    continue;
                }
                unsigned char c = static_cast<unsigned char>(host[i]);
                if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
                if (!(c >= '0' && c <= '9')) only_numeric = false;
            }
            return !only_numeric;
        }

        auto same_node_endpoint(DerpNodeSpec const& a, DerpNodeSpec const& b) noexcept -> bool {
            return a.host_name == b.host_name && a.derp_port == b.derp_port &&
                   a.ipv4 == b.ipv4 && a.ipv6 == b.ipv6 && a.cert_name == b.cert_name;
        }
    }

    auto DerpMapSelector::node_key(DerpNodeSpec const& node) noexcept -> KeyView {
        return {node.region_id, node.name.empty() ? node.host_name : node.name};
    }

    auto DerpMapSelector::node_usable(DerpNodeSpec const& node) const noexcept -> bool {
        if (node.stun_only || !is_valid_derp_tls_host(node.host_name)) return false;
        if (node.insecure_for_tests && !options_.allow_insecure_for_tests) return false;
        if (node.cert_name.starts_with("sha256-raw:") && !node.pinned_cert_sha256().has_value()) return false;
        return is_valid_derp_tls_host(node.effective_tls_server_name());
    }

    auto DerpMapSelector::Candidate::target() const -> DerpTarget {
        DerpTarget out;
        out.region_id = region->region_id;
        out.region_code = region->region_code;
        out.node_name = node->name;
        out.host_name = node->host_name;
        out.port = node->derp_port;
        bool const ipv6_host = node->host_name.contains(':');
        out.authority = (node->derp_port == default_derp_port)
            ? (ipv6_host ? std::format("[{}]", node->host_name) : node->host_name)
            : (ipv6_host ? std::format("[{}]:{}", node->host_name, node->derp_port)
                         : std::format("{}:{}", node->host_name, node->derp_port));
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

    auto DerpMapSelector::best_node_in_region(DerpRegionSpec const& region, Clock::time_point now) const
        -> std::optional<Candidate> {
        std::optional<Candidate> best;
        auto const score = map_.score_for(region.region_id);
        auto earliest_retry = Clock::time_point::max();
        for (auto const& node : region.nodes) {
            if (!node_usable(node)) continue;
            auto it = health_.find(node_key(node));
            auto const* health = it == health_.end() ? nullptr : &it->second;
            bool healthy = !health || health->failed_until <= now;
            if (!healthy && best && (best->healthy || health->failed_until >= earliest_retry)) continue;
            std::optional<std::chrono::microseconds> rtt;
            if (health && (options_.probe_ttl.count() <= 0 || now <= health->rtt_updated + options_.probe_ttl))
                rtt = health->rtt;
            if (healthy && best && best->healthy && (!rtt || (best->rtt && *rtt >= *best->rtt))) continue;
            if (!healthy) earliest_retry = health->failed_until;
            best = Candidate{&region, &node, rtt, healthy, score};
        }
        return best;
    }

    auto DerpMapSelector::best_home_locked(Clock::time_point now) const -> std::optional<Candidate> {
        auto const anchor = current_home_ ? current_home_ : options_.preferred_home_region;
        auto avoided = [](DerpRegionSpec const& region) { return region.avoid || region.no_measure_no_home; };
        auto rank = [&](Candidate const& c) {
            auto id = c.region->region_id;
            int tier = !c.healthy ? 3 : c.rtt ? 0 : id == anchor ? 1 : 2;
            double cost = tier == 0 ? c.weighted_rtt() : tier == 2 ? c.score : 0.0;
            return std::tuple{avoided(*c.region), tier, cost, id};
        };
        std::optional<Candidate> best, home;
        for (auto const& [rid, region] : map_.regions) {
            if (best && !avoided(*best->region) && avoided(region)) continue;
            auto candidate = best_node_in_region(region, now);
            if (!candidate) continue;
            if (rid == anchor) home = candidate;
            if (!best || rank(*candidate) < rank(*best)) best = candidate;
        }
        if (!best || !home || best->region == home->region || !anchor ||
            avoided(*best->region) != avoided(*home->region) ||
            !best->healthy || !best->rtt || !home->healthy || !home->rtt) return best;
        auto ratio = std::clamp(options_.home_hysteresis_ratio, 0.1, 1.0);
        auto min_delta = static_cast<double>(std::max<std::int64_t>(0, options_.home_hysteresis_min_delta.count()));
        bool in_dwell = options_.home_min_dwell.count() > 0 && current_home_ == anchor &&
            current_home_since_ != Clock::time_point{} && now < current_home_since_ + options_.home_min_dwell;
        if (in_dwell || best->weighted_rtt() >= home->weighted_rtt() * ratio ||
            home->weighted_rtt() - best->weighted_rtt() < min_delta) return home;
        return best;
    }

    auto DerpMapSelector::reconcile_health_locked(DerpMap const& previous) -> void {
        std::erase_if(health_, [&](auto const& entry) {
            auto const& [rid, name] = entry.first;
            auto prior = previous.regions.find(rid);
            auto next = map_.regions.find(rid);
            if (prior == previous.regions.end() || next == map_.regions.end()) return true;
            auto const key = KeyView{rid, name};
            return std::ranges::none_of(next->second.nodes, [&](DerpNodeSpec const& node) {
                return node_key(node) == key && std::ranges::any_of(prior->second.nodes, [&](DerpNodeSpec const& old) {
                    return node_key(old) == key && same_node_endpoint(old, node);
                });
            });
        });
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
        double alpha = options_.rtt_ewma_alpha;
        bool fresh_prev = h.rtt.has_value() &&
            (options_.probe_ttl.count() <= 0 || now <= h.rtt_updated + options_.probe_ttl);
        if (fresh_prev && alpha > 0.0 && alpha < 1.0) {
            double blended = alpha * static_cast<double>(rtt.count()) +
                (1.0 - alpha) * static_cast<double>(h.rtt->count());
            h.rtt = std::chrono::microseconds(std::max<std::int64_t>(0, static_cast<std::int64_t>(blended + 0.5)));
        } else {
            h.rtt = rtt;
        }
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
                visit(rid, node);
                ++added;
            }
        }
    }

    auto DerpMapSelector::probe_target_count() const -> std::size_t {
        std::lock_guard lock(mutex_);
        std::size_t count = 0;
        visit_probes_locked([&](auto, auto const&) { ++count; });
        return count;
    }

    auto DerpMapSelector::probe_targets(std::size_t round) const -> std::vector<StunProbeTarget> {
        std::lock_guard lock(mutex_);
        std::vector<StunProbeTarget> out;
        out.reserve(map_.regions.size());
        visit_probes_locked([&](std::uint16_t rid, DerpNodeSpec const& node) {
            StunProbeTarget target{rid, node.name.empty() ? node.host_name : node.name, node.host_name, std::nullopt, std::nullopt,
                                   static_cast<std::uint16_t>(node.stun_port), generation_};
            if (!node.stun_test_ip.empty()) {
                if (valid_ip_literal(node.stun_test_ip, 4)) target.ipv4 = node.stun_test_ip;
                else if (valid_ip_literal(node.stun_test_ip, 16)) target.ipv6 = node.stun_test_ip;
            } else {
                if (valid_ip_literal(node.ipv4, 4)) target.ipv4 = node.ipv4;
                if (valid_ip_literal(node.ipv6, 16)) target.ipv6 = node.ipv6;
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
        auto best = best_home_locked(now);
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
        auto candidate = best_node_in_region(it->second, now);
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
