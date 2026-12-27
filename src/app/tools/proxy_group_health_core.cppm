// Private CLI runtime outbound group health probe, failover & route publication helpers.
export module cli.proxy_group_health:health;
import std;
export import cli.proxy_selector_state;
import config;
import functional;
import relay;
import rules;
import socks5;

export namespace cli::run_detail {
    class OutboundGroupHealth {
        using Clock = std::chrono::steady_clock;
        struct Member {
            std::optional<std::size_t> outbound;
            std::uint32_t measurement = 0;
            std::uint16_t status_code = 0;
            Clock::time_point sampled{};
            std::optional<std::uint64_t> network_generation;
            std::uint32_t ewma_ms = 0;
            bool has_ewma = false;
            std::uint8_t consecutive_failures = 0;
            Clock::time_point breaker_until{};
        };
        struct InFlight {
            std::size_t member;
            std::shared_ptr<relay::OutboundProbe> probe;
            std::size_t outbound;
            InFlight(std::size_t index, std::shared_ptr<relay::OutboundProbe> task, std::size_t leaf) noexcept
                : member(index), probe(std::move(task)), outbound(leaf) {}
            InFlight(InFlight&&) noexcept = default;
            auto operator=(InFlight&&) noexcept -> InFlight& = default;
            ~InFlight() {
                // Listener replacement releases the old jobs only after commit.
                if (probe && !probe->result.load(std::memory_order_relaxed)) probe->stop.request_stop();
            }
        };
        struct Job {
            std::size_t group;
            std::string group_name;
            socks5::Request target;
            std::string request;
            bool use_tls = false;
            std::string tls_server_name;
            std::vector<Member> members;
            std::optional<std::string> manual_override;
            std::vector<bool> last_healthy;
            Clock::time_point next = Clock::time_point::min();
            Clock::time_point last_activity = Clock::now();
            bool idle_paused = false;
            std::shared_ptr<bool> requested{}, measuring{};
        };
        std::vector<Job> jobs_;
        std::uint64_t version_ = 0;
        std::size_t cursor_ = 0, next_member_ = 0;
        std::vector<InFlight> inflight_;
        std::optional<Clock::time_point> admission_deadline_;
        std::optional<std::uint64_t> network_generation_;
        bool network_observed_ = false;

        auto sync_network(std::optional<std::uint64_t> generation, Clock::time_point now) noexcept -> void {
            if (network_observed_ && network_generation_ != generation) invalidate_network(now);
            network_generation_ = generation;
            network_observed_ = true;
        }

        auto find_job(this auto& self, std::size_t group) noexcept {
            auto it = std::ranges::lower_bound(self.jobs_, group, {}, [](Job const& job) { return job.group; });
            return it == self.jobs_.end() || it->group != group ? nullptr : &*it;
        }
        auto find_job_by_name(this auto& self, std::string_view name) noexcept {
            auto it = std::ranges::find(self.jobs_, name, [](Job const& job) noexcept -> auto const& { return job.group_name; });
            return it == self.jobs_.end() ? nullptr : &*it;
        }
        auto reset_cursor(std::size_t next_cursor) noexcept -> void {
            admission_deadline_.reset();
            inflight_.clear(); next_member_ = 0;
            cursor_ = jobs_.empty() ? 0 : (next_cursor % jobs_.size());
        }
        static auto diff_demoted(std::vector<bool> const& prev, std::vector<bool> const& next) -> std::vector<std::size_t> {
            std::vector<std::size_t> out;
            for (std::size_t k = 0; k < next.size(); ++k)
                if ((k >= prev.size() || prev[k]) && !next[k]) out.push_back(k);
            return out;
        }
        static auto apply_sample(Job& job, std::size_t m, std::optional<std::size_t> outbound,
            std::uint32_t measurement, std::uint16_t status, std::optional<std::uint64_t> net_gen,
            config::OutboundSelector const& group, Clock::time_point now) noexcept -> void {
            auto& prev = job.members[m];
            bool same_leaf = (prev.outbound == outbound && prev.network_generation == net_gen);
            Member next{outbound, measurement, status, now, net_gen};
            if (measurement > 1) {
                auto raw_ms = measurement - 2;
                next.ewma_ms = (same_leaf && prev.has_ewma) ? ((3u * raw_ms + 7u * prev.ewma_ms + 5u) / 10u) : raw_ms;
                next.has_ewma = true;
            } else {
                auto fails = static_cast<std::uint8_t>(std::min<unsigned>(255u, (same_leaf ? prev.consecutive_failures : 0u) + 1u));
                next.consecutive_failures = fails;
                next.ewma_ms = same_leaf ? prev.ewma_ms : 0u;
                next.has_ewma = same_leaf && prev.has_ewma;
                if (fails >= 3) {
                    auto cooldown = std::max<std::uint64_t>(static_cast<std::uint64_t>(group.probe.interval_ms) * 3u, 5000u);
                    next.breaker_until = now + std::chrono::milliseconds(cooldown);
                }
            }
            prev = next;
        }
    public:
        [[nodiscard]] auto version() const noexcept -> std::uint64_t { return version_; }
        struct Selection {
            std::size_t group;
            std::string_view member;
            bool balance_changed = false;
            std::vector<std::size_t> demoted_members{};
            std::string_view udp_member{};
        };
        struct Observation {
            std::optional<std::size_t> outbound;
            std::string_view state;
            std::optional<std::uint32_t> latency_ms, ewma_ms;
            std::optional<std::uint16_t> last_status;
            std::optional<std::chrono::milliseconds> age;
            std::uint8_t consecutive_failures = 0;
            bool breaker_open = false, probing = false;
        };

        [[nodiscard]] auto override_member(std::size_t group) const noexcept -> std::optional<std::string_view> {
            auto const* job = find_job(group);
            return (job && job->manual_override) ? std::optional<std::string_view>(*job->manual_override) : std::nullopt;
        }
        auto set_override(std::size_t group, std::string_view member) -> bool {
            auto* job = find_job(group);
            if (!job) return false;
            ++version_;
            job->manual_override = std::string(member);
            return true;
        }
        auto clear_override(std::size_t group) -> bool {
            auto* job = find_job(group);
            if (!job) return false;
            ++version_;
            job->manual_override.reset();
            job->next = Clock::now();
            return true;
        }
        [[nodiscard]] auto is_idle_paused(std::size_t group) const noexcept -> bool {
            auto const* job = find_job(group);
            return job && job->idle_paused;
        }
    private:
        auto note_activity(Job& job, Clock::time_point now) noexcept -> void {
            if (now <= job.last_activity) return;
            job.last_activity = now;
            if (job.idle_paused) { ++version_; job.idle_paused = false; job.next = std::min(job.next, now); }
        }
    public:
        auto note_group_activity(std::size_t group, Clock::time_point now = Clock::now()) noexcept -> void {
            if (auto* job = find_job(group)) note_activity(*job, now);
        }
        auto note_group_activity(std::string_view group_name, Clock::time_point now = Clock::now()) noexcept -> void {
            if (auto* job = find_job_by_name(group_name)) note_activity(*job, now);
        }
        auto sync_activity(relay::GroupRuntimeHooks const& hooks) noexcept -> void {
            for (auto& job : jobs_)
                if (auto ms = hooks.last_active_ms(job.group); ms > 0)
                    note_activity(job, Clock::time_point(std::chrono::milliseconds(ms)));
        }
        auto invalidate_network(Clock::time_point now = Clock::now()) noexcept -> void {
            ++version_;
            reset_cursor(cursor_);
            network_generation_.reset();
            network_observed_ = false;
            for (auto& job : jobs_) {
                job.requested.reset();
                job.measuring.reset();
                job.next = now; job.last_activity = now; job.idle_paused = false; job.last_healthy.clear();
                // Manual resume can keep the same OS network generation.
                std::ranges::fill(job.members, Member{});
            }
        }
        auto trigger_probe(std::size_t group, Clock::time_point now = Clock::now()) -> std::shared_ptr<bool> {
            auto* job = find_job(group);
            if (!job) return {};
            if (!job->requested) {
                job->requested = std::make_shared<bool>(false);
                ++version_;
            }
            job->next = now; job->last_activity = now; job->idle_paused = false;
            for (auto& m : job->members) { m.consecutive_failures = 0; m.breaker_until = {}; }
            return job->requested;
        }
        [[nodiscard]] auto best_up_member(config::Config const& config, std::size_t index,
            std::optional<std::uint64_t> network_generation, Clock::time_point now = Clock::now(), bool udp_only = false) const noexcept
            -> std::optional<std::string_view> {
            auto const* job = find_job(index);
            if (!job || index >= config.selectors.size()) return {};
            auto const& group = config.selectors[index];
            std::optional<std::size_t> best;
            for (std::size_t k = 0; k < job->members.size() && k < group.members.size(); ++k) {
                auto const& s = job->members[k];
                if (s.measurement <= 1 || s.network_generation != network_generation ||
                    s.outbound != config::configured_outbound_index(config, group.members[k]) ||
                    now < s.breaker_until || (udp_only && !config::outbound_supports_udp(config, group.members[k]))) continue;
                if (!best || s.ewma_ms < job->members[*best].ewma_ms) best = k;
                if (group.mode == config::OutboundGroupMode::fallback) break;
            }
            return best ? std::optional<std::string_view>(group.members[*best]) : std::nullopt;
        }

    private:
        auto demote(config::Config const& config, Job& job, std::size_t failed_leaf, std::string_view member,
            std::optional<std::uint64_t> network_generation, Clock::time_point now) -> std::optional<Selection>;
    public:
        [[nodiscard]] auto record_dial_failure(config::Config const& config, std::string_view group_tag,
            std::string_view outbound_tag, std::optional<std::uint64_t> network_generation = {},
            Clock::time_point now = Clock::now()) -> std::optional<Selection> {
            auto* job = find_job_by_name(group_tag);
            if (!job || job->group >= config.selectors.size()) return {};
            auto leaf = config::configured_outbound_index(config, outbound_tag);
            if (!leaf) return {};
            if (!std::ranges::contains(config.selectors[job->group].members, outbound_tag)) outbound_tag = {};
            return demote(config, *job, *leaf, outbound_tag, network_generation, now);
        }

        [[nodiscard]] auto record_dial_failure_by_index(config::Config const& config, std::string_view group_tag,
            std::size_t outbound_index, std::optional<std::uint64_t> network_generation = {},
            Clock::time_point now = Clock::now()) -> std::optional<Selection> {
            if (!group_tag.empty()) {
                auto found = config.selector_index.find(group_tag);
                auto* job = found == config.selector_index.end() ? find_job_by_name(group_tag) : find_job(found->second);
                return job ? demote(config, *job, outbound_index, {}, network_generation, now) : std::nullopt;
            }
            for (auto& job : jobs_)
                if (auto sel = demote(config, job, outbound_index, {}, network_generation, now)) return sel;
            return {};
        }

        [[nodiscard]] auto observe(config::Config const& config, std::size_t index, std::size_t member,
            std::optional<std::uint64_t> network_generation) const noexcept -> Observation {
            if (index >= config.selectors.size() || member >= config.selectors[index].members.size())
                return {.state = "not-probed"};
            auto const& name = config.selectors[index].members[member];
            auto outbound = config::configured_outbound_index(config, name);
            auto const* job = find_job(index);
            Observation result{.outbound = outbound, .state = "not-probed"};
            if (!job || member >= job->members.size()) return result;
            result.probing = cursor_ < jobs_.size() && job == &jobs_[cursor_] &&
                std::ranges::any_of(inflight_, [&](InFlight const& f) {
                    return f.member == member && f.outbound == outbound && network_generation_ == network_generation;
                });
            auto const& s = job->members[member];
            if (s.measurement == 0) result.state = "unknown";
            else if (s.outbound != outbound || s.network_generation != network_generation) result.state = "stale";
            else {
                auto now = Clock::now();
                result.state = s.measurement > 1 ? "up" : "down";
                if (s.measurement > 1) result.latency_ms = s.measurement - 2;
                if (s.has_ewma) result.ewma_ms = s.ewma_ms;
                if (s.status_code) result.last_status = s.status_code;
                result.consecutive_failures = s.consecutive_failures;
                result.breaker_open = now < s.breaker_until;
                result.age = std::chrono::duration_cast<std::chrono::milliseconds>(now - s.sampled);
            }
            return result;
        }
        [[nodiscard]] static auto create(config::Config const& config, Clock::time_point now = Clock::now())
            -> std::expected<OutboundGroupHealth, std::string> {
            OutboundGroupHealth health;
            for (std::size_t i = 0; i < config.selectors.size(); ++i) {
                auto const& group = config.selectors[i];
                if (group.mode != config::OutboundGroupMode::fallback && group.mode != config::OutboundGroupMode::url_test &&
                    (group.mode != config::OutboundGroupMode::load_balance || group.probe.url.empty())) continue;
                auto parsed = parse_probe_target(group.probe.url);
                if (!parsed) return std::unexpected(group.name + ": " + parsed.error());
                auto sni = group.probe.server_name.empty() ? std::move(parsed->host) : group.probe.server_name;
                health.jobs_.push_back({i, group.name, parsed->target, std::move(parsed->request),
                    parsed->use_tls, std::move(sni), std::vector<Member>(group.members.size()), {}, {},
                    Clock::time_point::min(), now, false});
            }
            return health;
        }

        [[nodiscard]] auto reconciled(config::Config const& next_config, config::Config const& previous) const
            -> std::expected<OutboundGroupHealth, std::string>;
        [[nodiscard]] auto filter_distribution(config::Config const& config,
            std::shared_ptr<rules::OutboundDistribution const> distribution) const
            -> std::shared_ptr<rules::OutboundDistribution const>;

        // Concurrent per-group probing with idle-timeout pausing & EWMA/circuit-breaker scoring.
        [[nodiscard]] auto poll(functional::function_ref<bool(std::shared_ptr<relay::OutboundProbe>)> enqueue,
            config::Config const& config, std::optional<std::uint64_t> network_generation,
            Clock::time_point now = Clock::now()) -> std::optional<Selection> {
            if (jobs_.empty()) return {};
            sync_network(network_generation, now);
            if (cursor_ >= jobs_.size()) reset_cursor(0);
            auto& job = jobs_[cursor_];
            if (job.group >= config.selectors.size() || job.members.size() != config.selectors[job.group].members.size()) {
                reset_cursor(cursor_ + 1);
                return {};
            }
            auto const& group = config.selectors[job.group];
            std::erase_if(inflight_, [&](InFlight const& task) {
                auto measurement = task.probe->result.load(std::memory_order_acquire);
                if (!measurement && now < task.probe->deadline) return false;
                if (!measurement) task.probe->stop.request_stop();
                auto status = measurement ? task.probe->status_code.load(std::memory_order_relaxed) : std::uint16_t{};
                apply_sample(job, task.member, task.outbound, measurement ? measurement : 1u,
                    status, network_generation, group, now);
                return true;
            });
            if (next_member_ == 0 && inflight_.empty() && !admission_deadline_) {
                if (!job.requested && !job.measuring && group.probe.idle_timeout_ms > 0 &&
                    now >= job.last_activity + std::chrono::milliseconds(group.probe.idle_timeout_ms)) {
                    if (!job.idle_paused) ++version_;
                    job.idle_paused = true; cursor_ = (cursor_ + 1) % jobs_.size(); return {};
                }
                if (now < job.next) { cursor_ = (cursor_ + 1) % jobs_.size(); return {}; }
                job.idle_paused = false;
                if (!job.measuring) job.measuring = std::move(job.requested);
            }
            auto const max_conc = std::max<std::size_t>(group.probe.probe_concurrency, 1u);
            if (inflight_.size() >= max_conc || (!inflight_.empty() && next_member_ == group.members.size())) return {};
            auto const outbound_count = config.tunnel_count() + 2;
            while (inflight_.size() < max_conc && next_member_ < group.members.size()) {
                auto outbound = config::configured_outbound_index(config, group.members[next_member_]);
                // The selector publish already allowed a new leaf past its predecessor's
                // mask. A failure on this new leaf must be able to publish again.
                if (!job.last_healthy.empty() && job.members[next_member_].outbound != outbound)
                    job.last_healthy[next_member_] = true;
                if (!outbound || *outbound == 1) { job.members[next_member_++] = {outbound, 1, 0, now, network_generation}; continue; }
                auto matcher = rules::RouteProgram::compile_policy({}, *outbound, outbound_count);
                if (!matcher) { job.members[next_member_++] = {outbound, 1, 0, now, network_generation}; continue; }
                auto probe = std::make_shared<relay::OutboundProbe>();
                probe->route = std::move(*matcher); probe->target = job.target; probe->request = job.request;
                probe->mode = group.probe.mode == config::OutboundProbeMode::h2_ping ?
                    relay::OutboundProbeMode::h2_ping : relay::OutboundProbeMode::http;
                probe->expected_status.reserve(group.probe.expected_status.size());
                for (auto const& r : group.probe.expected_status) probe->expected_status.push_back({r.low, r.high});
                probe->use_tls = job.use_tls; probe->tls_server_name = job.tls_server_name;
                probe->tls_ca_file = group.probe.ca_file;
                probe->deadline = now + std::chrono::milliseconds(group.probe.timeout_ms);
                if (!enqueue(probe)) {
                    if (!admission_deadline_) admission_deadline_ = probe->deadline;
                    if (now < *admission_deadline_) break;
                    // Queue saturation is not a health sample. Move on to the next group.
                    job.measuring.reset();
                    job.next = job.requested ? now : now + std::chrono::milliseconds(group.probe.interval_ms);
                    reset_cursor(cursor_ + 1);
                    ++version_;
                    return {};
                }
                admission_deadline_.reset();
                inflight_.emplace_back(next_member_, std::move(probe), *outbound);
                ++next_member_;
            }
            if (!inflight_.empty() || next_member_ < group.members.size()) return {};

            auto const balance = group.mode == config::OutboundGroupMode::load_balance;
            auto const cur_udp_name = group.selected_udp.empty() ? std::string_view(group.selected) : std::string_view(group.selected_udp);
            std::size_t current = group.members.size(), current_udp = group.members.size();
            auto score = [&](std::size_t k) { return job.members[k].ewma_ms; };
            std::optional<std::size_t> best, best_udp;
            std::vector<bool> mask;
            if (balance) mask.reserve(job.members.size());
            bool stale = false, any_up = false;
            for (std::size_t k = 0; k < job.members.size(); ++k) {
                auto& sample = job.members[k];
                auto const& name = group.members[k];
                if (sample.network_generation != network_generation || sample.outbound != config::configured_outbound_index(config, name)) {
                    // A nested selector switched while this round was running.
                    // Neither its old latency nor a timeout applies to the new leaf.
                    sample = {};
                    stale = true;
                    continue;
                }
                bool up = sample.measurement > 1 && now >= sample.breaker_until;
                if (balance) { mask.push_back(up); any_up |= up; continue; }
                if (!up) continue;
                if (name == group.selected) current = k;
                if (!best || (group.mode != config::OutboundGroupMode::fallback && score(k) < score(*best))) best = k;
                if (!config::outbound_supports_udp(config, name)) continue;
                if (name == cur_udp_name) current_udp = k;
                if (!best_udp || (group.mode != config::OutboundGroupMode::fallback && score(k) < score(*best_udp))) best_udp = k;
            }
            next_member_ = 0;
            cursor_ = (cursor_ + 1) % jobs_.size();
            ++version_;
            if (stale) {
                job.next = now;
                return {};
            }
            // A request received mid-round must wait for a fresh round.
            if (job.measuring) *job.measuring = true;
            job.measuring.reset();
            job.next = job.requested ? now : now + std::chrono::milliseconds(group.probe.interval_ms);
            if (balance) {
                if (!any_up) std::fill(mask.begin(), mask.end(), true);
                if (mask == job.last_healthy) return {};
                auto demoted = diff_demoted(job.last_healthy, mask);
                job.last_healthy = std::move(mask);
                return Selection{job.group, group.selected, true, std::move(demoted)};
            }
            if (job.manual_override || !best) return {};
            bool const tcp_keep = *best == current || (group.mode == config::OutboundGroupMode::url_test &&
                current < job.members.size() && score(*best) + group.probe.tolerance_ms >= score(current));
            std::string_view next_tcp = tcp_keep ? std::string_view(group.selected) : std::string_view(group.members[*best]);
            std::string_view next_udp = cur_udp_name;
            if (best_udp) {
                bool const udp_keep = *best_udp == current_udp || (group.mode == config::OutboundGroupMode::url_test &&
                    current_udp < job.members.size() &&
                    score(*best_udp) + group.probe.tolerance_ms >= score(current_udp));
                if (!udp_keep) next_udp = group.members[*best_udp];
            } else if (!config::outbound_supports_udp(config, cur_udp_name)) {
                next_udp = next_tcp;
            }
            if (next_tcp == group.selected && next_udp == cur_udp_name) return {};
            return Selection{job.group, next_tcp, false, {}, next_udp};
        }
    };
}
