// Runtime route mode controller (rule / global / direct) for Nexus core.
export module cli.proxy_mode;
import std;
import cli.control;
import cli.proxy_run_state;
import config;
import rules;

export namespace cli::run_detail {
    struct RuntimeRouteModeController {
        std::shared_ptr<rules::RuntimeRouteMode> shared = std::make_shared<rules::RuntimeRouteMode>();
        std::string global_outbound_name;
        std::string explicit_global_outbound_;
        cli::SelectorState* persistence = nullptr;

        auto restore(cli::SelectorState& state, config::Config const& cfg) -> void {
            persistence = &state;
            explicit_global_outbound_.clear();
            if (auto const& saved = state.route_mode(); saved.has_value()) {
                if (auto parsed = rules::parse_route_mode(saved->mode)) {
                    shared->mode.store(*parsed, std::memory_order_release);
                    if (!saved->global_outbound.empty() &&
                        (*parsed == rules::RouteMode::global || saved->global_outbound != resolve_global(cfg, {}).second))
                        explicit_global_outbound_ = saved->global_outbound;
                }
            }
            sync(cfg);
        }

        static auto configured_global_target(config::Config const& cfg) -> std::optional<std::string_view> {
            if (!cfg.global_outbound_name.empty()) {
                if (auto idx = config::distributed_outbound_index(cfg, cfg.global_outbound_name); idx && *idx != 1)
                    return std::string_view(cfg.global_outbound_name);
            }
            if (cfg.ordered_tcp) {
                for (auto const& rule : cfg.ordered_tcp->rules) {
                    if (rule.action != config::OrderedTcpAction::route || !rule.outbound_name || rule.set_index) continue;
                    if (rule.predicates.rules.size() == 1 &&
                        rule.predicates.rules[0].children.empty() &&
                        rule.predicates.rules[0].type == "route-mode" &&
                        rule.predicates.rules[0].value == "global") {
                        if (auto idx = config::distributed_outbound_index(cfg, *rule.outbound_name); idx && *idx != 1)
                            return std::string_view(*rule.outbound_name);
                    }
                }
            }
            return std::nullopt;
        }

        static auto resolve_global(config::Config const& cfg, std::string_view preferred)
            -> std::pair<std::size_t, std::string> {
            if (!preferred.empty()) {
                if (auto idx = config::distributed_outbound_index(cfg, preferred); idx && *idx != 1)
                    return {*idx, std::string(preferred)};
            }
            if (auto configured = configured_global_target(cfg)) {
                if (auto idx = config::distributed_outbound_index(cfg, *configured); idx && *idx != 1)
                    return {*idx, std::string(*configured)};
            }
            if (auto idx = config::distributed_outbound_index(cfg, cfg.default_outbound_name); idx && *idx != 1) {
                if (*idx != 0) return {*idx, cfg.default_outbound_name};
                if (auto pidx = config::distributed_outbound_index(cfg, "proxy"); pidx && *pidx != 1)
                    return {*pidx, std::string("proxy")};
                return {0, cfg.default_outbound_name};
            }
            if (auto pidx = config::distributed_outbound_index(cfg, "proxy"); pidx && *pidx != 1)
                return {*pidx, std::string("proxy")};
            return {0, cfg.direct_outbound_name};
        }

        struct PreparedSync {
            std::shared_ptr<rules::RuntimeRouteMode> next_shared;
            std::size_t global_outbound = 0;
            std::string global_outbound_name;
            bool clear_explicit = false;
        };

        [[nodiscard]] auto prepare(config::Config const& cfg, bool new_generation = true) const -> PreparedSync {
            auto [idx, name] = resolve_global(cfg, explicit_global_outbound_);
            bool const clear_exp = !explicit_global_outbound_.empty() && name != explicit_global_outbound_;
            std::shared_ptr<rules::RuntimeRouteMode> next_shared;
            if (new_generation) {
                next_shared = std::make_shared<rules::RuntimeRouteMode>();
                next_shared->mode.store(shared->mode.load(std::memory_order_acquire), std::memory_order_relaxed);
                next_shared->global_outbound.store(idx, std::memory_order_relaxed);
            }
            return {std::move(next_shared), idx, std::move(name), clear_exp};
        }

        auto commit(PreparedSync&& staged) noexcept -> void {
            if (staged.clear_explicit) explicit_global_outbound_.clear();
            global_outbound_name = std::move(staged.global_outbound_name);
            if (staged.next_shared) {
                staged.next_shared->mode.store(shared->mode.load(std::memory_order_acquire), std::memory_order_release);
                shared = std::move(staged.next_shared);
            } else {
                shared->global_outbound.store(staged.global_outbound, std::memory_order_release);
            }
        }

        auto sync(config::Config const& cfg) -> void { commit(prepare(cfg, false)); }
        auto sync(std::optional<config::Config> const& running) -> void { if (running) sync(*running); }

        auto attach(auto const& listeners) const -> void {
            for (auto const& listener : listeners)
                listener.server->set_runtime_mode(shared);
        }

        [[nodiscard]] auto mode_name() const noexcept -> std::string_view {
            return rules::route_mode_name(shared->mode.load(std::memory_order_acquire));
        }

        template<class ControlOps, class SaveFn>
        auto handle_command_with(std::optional<config::Config> const& running,
                                 cli::ControlRole role,
                                 std::span<std::string_view const> args,
                                 ControlOps& operations,
                                 SaveFn&& save_fn) -> std::expected<std::string, std::string> {
            if (args.size() == 1) {
                return std::format("mode={} outbound={}\n", mode_name(), control_name(global_outbound_name));
            }
            if (role != cli::ControlRole::administrator) return std::unexpected("permission-denied");
            if (args.size() > 3) return std::unexpected("invalid-command-or-arguments");
            auto parsed = rules::parse_route_mode(args[1]);
            if (!parsed) return std::unexpected("invalid-mode");
            auto next_global = shared->global_outbound.load(std::memory_order_acquire);
            auto next_name = global_outbound_name;
            auto next_explicit = explicit_global_outbound_;
            if (args.size() == 3) {
                if (!running) return std::unexpected("unknown-outbound");
                auto idx = config::distributed_outbound_index(*running, args[2]);
                if (!idx || *idx == 1) return std::unexpected("unknown-outbound");
                next_global = *idx;
                next_name = std::string(args[2]);
                next_explicit = next_name;
            } else if (running) {
                std::tie(next_global, next_name) = resolve_global(*running, explicit_global_outbound_);
            }
            // Persist snapshot BEFORE publishing to data-plane workers so a failed
            // save never opens a window where concurrent connections dial the new mode.
            auto saved = save_fn(rules::route_mode_name(*parsed), next_name);
            if (!saved) return std::unexpected(std::move(saved.error()));
            explicit_global_outbound_ = std::move(next_explicit);
            global_outbound_name = std::move(next_name);
            shared->global_outbound.store(next_global, std::memory_order_release);
            shared->mode.store(*parsed, std::memory_order_release);
            operations.published();
            operations.record(ControlOps::EventKind::mode_changed);
            if (!*saved) return std::unexpected("mode-active-persistence-uncertain");
            return std::format("mode={} outbound={}\n", mode_name(), control_name(global_outbound_name));
        }

        template<class ControlOps>
        auto handle_command(std::optional<config::Config> const& running,
                            cli::ControlRole role,
                            std::span<std::string_view const> args,
                            ControlOps& operations) -> std::expected<std::string, std::string> {
            return handle_command_with(running, role, args, operations,
                [this](std::string_view mode, std::string_view outbound) -> std::expected<bool, std::string> {
                    return persistence ? persistence->save_route_mode(mode, outbound)
                                       : std::expected<bool, std::string>(true);
                });
        }
    };
}
