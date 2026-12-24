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

    auto DerpMapSelector::node_key(DerpNodeSpec const& node) const -> std::pair<std::uint16_t, std::string> {
        return {node.region_id, node.name.empty() ? node.host_name : node.name};
    }

    auto DerpMapSelector::node_usable(DerpNodeSpec const& node) const noexcept -> bool {
        if (node.stun_only || !is_valid_derp_tls_host(node.host_name)) return false;
        if (node.insecure_for_tests && !options_.allow_insecure_for_tests) return false;
        if (node.cert_name.starts_with("sha256-raw:") && !node.pinned_cert_sha256().has_value()) return false;
        return is_valid_derp_tls_host(node.effective_tls_server_name());
    }

    auto DerpMapSelector::build_target(DerpRegionSpec const& region, DerpNodeSpec const& node,
                                       Clock::time_point now) const -> std::optional<DerpTarget> {
        if (!node_usable(node)) return std::nullopt;
        DerpTarget out;
        out.region_id = region.region_id;
        out.region_code = region.region_code;
        out.node_name = node.name;
        out.host_name = node.host_name;
        out.port = node.derp_port;
        bool const ipv6_host = node.host_name.contains(':');
        out.authority = (node.derp_port == default_derp_port)
            ? (ipv6_host ? std::format("[{}]", node.host_name) : node.host_name)
            : (ipv6_host ? std::format("[{}]:{}", node.host_name, node.derp_port)
                         : std::format("{}:{}", node.host_name, node.derp_port));
        out.tls_server_name = std::string(node.effective_tls_server_name());
        if (auto sha = node.pinned_cert_sha256()) out.tls_cert_sha256 = std::string(*sha);
        if (!node.ipv4.empty()) {
            if (valid_ip_literal(node.ipv4, 4)) out.ipv4 = node.ipv4;
            else out.ipv4_disabled = true;
        }
        if (!node.ipv6.empty()) {
            if (valid_ip_literal(node.ipv6, 16)) out.ipv6 = node.ipv6;
            else out.ipv6_disabled = true;
        }
        out.insecure_for_tests = node.insecure_for_tests;
        if (auto it = health_.find(node_key(node)); it != health_.end() && it->second.rtt) {
            if (options_.probe_ttl.count() <= 0 || now <= it->second.rtt_updated + options_.probe_ttl) {
                out.measured_rtt = it->second.rtt;
                out.effective_score_us =
                    static_cast<double>(it->second.rtt->count()) * map_.score_for(region.region_id);
            }
        }
        return out;
    }

    auto DerpMapSelector::best_node_in_region(DerpRegionSpec const& region, Clock::time_point now,
                                              bool& healthy_out) const -> std::optional<DerpTarget> {
        std::optional<DerpTarget> best_healthy;
        bool best_healthy_has_rtt = false;
        std::optional<DerpTarget> best_fallback;
        Clock::time_point earliest_retry = Clock::time_point::max();

        for (auto const& node : region.nodes) {
            auto target = build_target(region, node, now);
            if (!target) continue;
            auto it = health_.find(node_key(node));
            bool failed = (it != health_.end() && it->second.failed_until > now);
            if (!failed) {
                if (!best_healthy) {
                    best_healthy_has_rtt = target->measured_rtt.has_value();
                    best_healthy = std::move(*target);
                } else if (target->measured_rtt &&
                           (!best_healthy_has_rtt || target->measured_rtt < best_healthy->measured_rtt)) {
                    best_healthy_has_rtt = true;
                    best_healthy = std::move(*target);
                }
            } else if (!best_fallback || it->second.failed_until < earliest_retry) {
                earliest_retry = it->second.failed_until;
                best_fallback = std::move(*target);
            }
        }
        if (best_healthy) { healthy_out = true; return best_healthy; }
        healthy_out = false;
        return best_fallback;
    }

    auto DerpMapSelector::rank_locked(Clock::time_point now) const -> std::vector<DerpTarget> {
        struct RankedRegion {
            DerpTarget target;
            bool avoid_only = false;
            bool healthy = false;
            bool has_rtt = false;
            double score = 1.0;
            bool is_preferred = false;
        };

        auto anchor = current_home_ ? current_home_ : options_.preferred_home_region;
        std::vector<RankedRegion> items;
        items.reserve(map_.regions.size());
        bool any_non_avoid = false;
        for (auto const& [rid, region] : map_.regions) {
            bool healthy = false;
            auto target = best_node_in_region(region, now, healthy);
            if (!target) continue;
            bool avoid_only = region.avoid || region.no_measure_no_home;
            if (!avoid_only) any_non_avoid = true;
            bool has_rtt = target->measured_rtt.has_value();
            items.push_back(RankedRegion{std::move(*target), avoid_only, healthy, has_rtt,
                                         map_.score_for(rid), rid == anchor});
        }
        if (any_non_avoid) {
            std::erase_if(items, [](RankedRegion const& r) { return r.avoid_only; });
        }

        auto tier = [](RankedRegion const& r) -> int {
            if (r.healthy && r.has_rtt) return 0;
            if (r.healthy && r.is_preferred) return 1;
            if (r.healthy) return 2;
            return 3;
        };
        std::ranges::sort(items, [&](RankedRegion const& a, RankedRegion const& b) {
            int ta = tier(a), tb = tier(b);
            if (ta != tb) return ta < tb;
            if (ta == 0 && a.target.effective_score_us != b.target.effective_score_us)
                return a.target.effective_score_us < b.target.effective_score_us;
            if (ta == 2 && a.score != b.score) return a.score < b.score;
            return a.target.region_id < b.target.region_id;
        });

        if (items.size() > 1 && anchor != 0 && tier(items[0]) == 0 && items[0].target.region_id != anchor) {
            auto pos = std::ranges::find_if(items, [&](RankedRegion const& r) {
                return r.target.region_id == anchor && r.healthy && r.has_rtt;
            });
            if (pos != items.end()) {
                double ratio = std::clamp(options_.home_hysteresis_ratio, 0.1, 1.0);
                double min_delta_us = static_cast<double>(std::max<std::int64_t>(0, options_.home_hysteresis_min_delta.count()));
                bool in_dwell = options_.home_min_dwell.count() > 0 && current_home_ == anchor &&
                    current_home_since_ != Clock::time_point{} && now < current_home_since_ + options_.home_min_dwell;
                double delta_us = pos->target.effective_score_us - items[0].target.effective_score_us;
                if (in_dwell || items[0].target.effective_score_us >= pos->target.effective_score_us * ratio ||
                    delta_us < min_delta_us) {
                    std::rotate(items.begin(), pos, pos + 1);
                }
            }
        }

        std::vector<DerpTarget> result;
        result.reserve(items.size());
        for (auto& item : items) result.push_back(std::move(item.target));
        return result;
    }

    auto DerpMapSelector::reconcile_health_locked(DerpMap const& previous) -> void {
        std::map<std::pair<std::uint16_t, std::string>, NodeHealth> kept;
        for (auto const& [rid, region] : map_.regions) {
            auto prev_reg = previous.regions.find(rid);
            for (auto const& node : region.nodes) {
                auto key = node_key(node);
                auto h_it = health_.find(key);
                if (h_it == health_.end() || prev_reg == previous.regions.end()) continue;
                bool unchanged = std::ranges::any_of(prev_reg->second.nodes, [&](DerpNodeSpec const& pn) {
                    return node_key(pn) == key && same_node_endpoint(pn, node);
                });
                if (unchanged) kept.emplace(std::move(key), h_it->second);
            }
        }
        health_ = std::move(kept);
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
        DerpMap prev = map_;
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

    auto DerpMapSelector::apply_map(DerpMap map, std::uint16_t self_home_derp) -> bool {
        std::lock_guard lock(mutex_);
        bool changed = (map_ != map);
        if (self_home_derp != 0 && options_.preferred_home_region != self_home_derp) {
            options_.preferred_home_region = self_home_derp;
            if (current_home_ == 0) current_home_ = self_home_derp;
            changed = true;
        }
        if (changed) {
            DerpMap prev = std::move(map_);
            map_ = std::move(map);
            reconcile_health_locked(prev);
            ++generation_;
        }
        return changed;
    }

    auto DerpMapSelector::clear() noexcept -> void {
        std::lock_guard lock(mutex_);
        map_ = {};
        health_.clear();
        current_home_ = options_.preferred_home_region;
        current_home_since_ = Clock::time_point{};
        ++generation_;
    }

    auto DerpMapSelector::record_probe_rtt(std::uint16_t region_id, std::string_view node_name,
                                           std::chrono::microseconds rtt, Clock::time_point now) -> void {
        if (region_id == 0 || rtt.count() < 0) return;
        std::lock_guard lock(mutex_);
        auto& h = health_[{region_id, std::string(node_name)}];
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
        auto& h = health_[{region_id, std::string(node_name)}];
        h.failed_until = now + options_.failure_cooldown;
    }

    auto DerpMapSelector::probe_targets(std::size_t round) const -> std::vector<StunProbeTarget> {
        std::lock_guard lock(mutex_);
        std::vector<StunProbeTarget> out;
        out.reserve(map_.regions.size());
        for (auto const& [rid, region] : map_.regions) {
            if (region.avoid || region.no_measure_no_home) continue;
            std::size_t added = 0;
            for (auto const& node : region.nodes) {
                if (added >= 2) break;
                if (!node.stun_enabled() || !is_valid_derp_tls_host(node.host_name)) continue;
                if (node.insecure_for_tests && !options_.allow_insecure_for_tests) continue;
                StunProbeTarget target{rid, node.name, node.host_name, std::nullopt, std::nullopt,
                                       static_cast<std::uint16_t>(node.stun_port)};
                if (!node.stun_test_ip.empty()) {
                    if (valid_ip_literal(node.stun_test_ip, 4)) target.ipv4 = node.stun_test_ip;
                    else if (valid_ip_literal(node.stun_test_ip, 16)) target.ipv6 = node.stun_test_ip;
                } else {
                    if (valid_ip_literal(node.ipv4, 4)) target.ipv4 = node.ipv4;
                    if (valid_ip_literal(node.ipv6, 16)) target.ipv6 = node.ipv6;
                }
                out.push_back(std::move(target));
                ++added;
            }
        }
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
        auto ranked = rank_locked(now);
        if (ranked.empty()) return std::nullopt;
        if (current_home_ != ranked.front().region_id || current_home_since_ == Clock::time_point{}) {
            current_home_ = ranked.front().region_id;
            current_home_since_ = now;
        }
        return std::move(ranked.front());
    }

    auto DerpMapSelector::select_for_region(std::uint16_t region_id, Clock::time_point now) const
        -> std::optional<DerpTarget> {
        std::lock_guard lock(mutex_);
        auto it = map_.regions.find(region_id);
        if (it == map_.regions.end()) return std::nullopt;
        bool healthy = false;
        return best_node_in_region(it->second, now, healthy);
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
