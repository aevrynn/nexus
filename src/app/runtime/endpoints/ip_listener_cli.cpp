// Enabled CLI runtime for EndpointKind::ip_listener backed by relay::endpoints::IpListener.
module cli.ip_listener;
import std;
import platform.wall_clock;
import capy;
import config;
import cli.ip_listener_tun;
import corosio;
import functional;
import logging;
import logging.cli;
import platform.ip_address;
import relay;
import relay.endpoints.ip_listener;

namespace cli {
    struct IpListenerLifetimeAnchor { IpListenerRuntime* owner = nullptr; };

    namespace {
        using namespace ip_listener_detail;

        auto same_bind_tuple(config::IpListenerEndpoint const& a, config::IpListenerEndpoint const& b) noexcept -> bool {
            return a.listen_port != 0 && a.listen_port == b.listen_port && a.stream == b.stream &&
                   a.listen_ipv6 == b.listen_ipv6 && a.listen_address == b.listen_address;
        }
    }

    struct IpListenerEntry {
        std::string name;
        config::IpListenerEndpoint cfg;
        logging::Runtime const* logs = nullptr;
        std::shared_ptr<IpListenerPacketHooks> hooks;
        std::shared_ptr<platform::WallClock> clock;
        std::vector<std::array<std::uint8_t, 4>> server_v4;
        std::unique_ptr<corosio::io_context> io;
        relay::endpoints::IpListener host;
        std::shared_ptr<IpListenerTunBridge> tun_bridge;
        std::thread worker;
        std::atomic<std::uint16_t> bound_port{0};
        std::atomic<bool> stopping{false}, drain_posted{false}, exited{true}, failed{false}, tun_drain_failed{false};

        ~IpListenerEntry() { stop(); }

        auto begin_drain() noexcept -> void {
            stopping.store(true, std::memory_order_release);
            if (!host || !io) { exited.store(true, std::memory_order_release); return; }
            if (drain_posted.exchange(true, std::memory_order_acq_rel)) return;
            if (!worker.joinable()) { host.stop(); return; }
            try {
                capy::post_work(io->get_executor(), [h = host]() noexcept { if (h) h.stop(); });
            } catch (...) { io->stop(); }
        }

        [[nodiscard]] auto is_quiesced() const noexcept -> bool {
            return exited.load(std::memory_order_acquire) && (!host || host.quiesced()) &&
                !failed.load(std::memory_order_acquire) && !tun_drain_failed.load(std::memory_order_acquire) &&
                (!tun_bridge || tun_bridge->healthy());
        }
        [[nodiscard]] auto is_drained() const noexcept -> bool { return is_quiesced() && (!tun_bridge || tun_bridge->drained()); }

        // Keep the previous binding across a conflicting reload. Rollback
        // must still work if the new credentials replaced files on disk.
        auto stop(bool suspend = false) noexcept -> void {
            if (tun_bridge) tun_bridge->stop_reader();
            begin_drain();
            if (worker.joinable()) worker.join();
            if (host) {
                host.stop();
                if (io && !host.quiesced()) { try { io->restart(); (void)io->run(); } catch (...) {} }
                if (!suspend) host = {};
            }
            if (tun_bridge) {
                tun_bridge->close();
                if (!tun_bridge->healthy() || !tun_bridge->drained()) { tun_drain_failed.store(true, std::memory_order_release); failed.store(true, std::memory_order_release); }
                tun_bridge.reset();
            }
            if (!suspend) io.reset();
            bound_port.store(0, std::memory_order_release);
            exited.store(true, std::memory_order_release);
            drain_posted.store(false, std::memory_order_release);
        }
    };

    namespace {
        auto make_entry(std::string_view name, config::IpListenerEndpoint const& ep,
                        logging::Runtime const* logs, std::shared_ptr<IpListenerPacketHooks> hooks,
                        std::shared_ptr<platform::WallClock> const& clock)
            -> std::shared_ptr<IpListenerEntry> {
            auto entry = std::make_shared<IpListenerEntry>();
            entry->name.assign(name);
            entry->cfg = ep;
            entry->logs = logs;
            entry->hooks = std::move(hooks);
            entry->clock = clock;
            return entry;
        }

        auto prepare_entry(IpListenerEntry& entry, bool start_paused) -> std::expected<void, std::string> {
            auto io_res = relay::make_shared_io_context();
            if (!io_res) return std::unexpected("IP listener io_context: " + io_res.error().message());
            entry.io = std::move(*io_res);
            relay::endpoints::IpListenerCallbacks cbs{};
            cbs.start_paused = start_paused;
            cbs.on_client_connected = [hooks = entry.hooks, logs = entry.logs, name = entry.name](
                std::uint32_t pid, std::string_view, std::optional<std::string_view>) {
                if (hooks) hooks->clients_connected.fetch_add(1, std::memory_order_relaxed);
                if (logs) logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                    "IP listener '{}' peer {} connected", name, pid);
            };
            cbs.on_client_disconnected = [hooks = entry.hooks, logs = entry.logs, name = entry.name](
                std::uint32_t pid) {
                if (hooks) hooks->clients_disconnected.fetch_add(1, std::memory_order_relaxed);
                if (logs) logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                    "IP listener '{}' peer {} disconnected", name, pid);
            };
            using relay::endpoints::ListenerPacket;
            using relay::endpoints::ListenerReply;
            if (entry.hooks) cbs.on_invalid = [hooks = entry.hooks] {
                hooks->packets_dropped_invalid.fetch_add(1, std::memory_order_relaxed);
            };
            if (entry.hooks) cbs.consume = [hooks = entry.hooks](std::uint32_t pid, ListenerPacket pkt, ListenerReply reply) {
                hooks->packets_in.fetch_add(1, std::memory_order_relaxed);
                auto counted = [&](ListenerPacket response) {
                    if (!reply(response)) return false;
                    hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    return true;
                };
                std::lock_guard lk(hooks->mu);
                return hooks->on_packet && hooks->on_packet(pid, pkt, counted);
            };
            if (entry.hooks) cbs.on_peer_routed = [hooks = entry.hooks] {
                hooks->packets_peer_routed.fetch_add(1, std::memory_order_relaxed);
                hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
            };
            // The worker is joined before the entry releases its bridge.
            cbs.fallback = [&entry](ListenerPacket pkt, ListenerReply reply) {
                if (entry.tun_bridge) {
                    if (entry.tun_bridge->write_from_peer(pkt) && entry.hooks)
                        entry.hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                if (auto icmp = try_icmpv4_echo_reply(pkt, entry.server_v4); icmp && reply(*icmp) && entry.hooks) {
                    entry.hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    entry.hooks->packets_icmp_replied.fetch_add(1, std::memory_order_relaxed);
                }
            };
            auto created = relay::endpoints::make_ip_listener(entry.cfg, *entry.io, std::move(cbs), entry.clock);
            if (!created) { entry.stop(); return std::unexpected("IP listener '" + entry.name + "': " + created.error()); }
            entry.host = std::move(*created);
            entry.server_v4.clear();
            for (auto const& gateway : entry.host.state->addresses()) {
                if (gateway.address.family == 4)
                    std::copy_n(gateway.address.bytes, 4, entry.server_v4.emplace_back().begin());
            }
            return {};
        }

        auto start_entry(IpListenerEntry& entry, bool start_paused = false) -> std::expected<std::uint16_t, std::string> {
            if (!entry.host) {
                if (auto ok = prepare_entry(entry, start_paused); !ok) return std::unexpected(std::move(ok.error()));
            } else {
                entry.io->restart();
                entry.host.set_admitting(!start_paused);
            }
            entry.stopping.store(false, std::memory_order_release);
            entry.drain_posted.store(false, std::memory_order_release);
            entry.failed.store(false, std::memory_order_release);
            auto port = entry.host.start();
            if (!port) { entry.stop(); return std::unexpected("IP listener '" + entry.name + "': " + port.error()); }
            entry.bound_port.store(*port, std::memory_order_release);
            if (entry.cfg.l3.system) {
                auto tun_bridge = std::make_shared<IpListenerTunBridge>();
                if (auto ok = tun_bridge->start(entry.cfg, entry.host); !ok) {
                    if (!tun_bridge->drained()) entry.tun_drain_failed.store(true, std::memory_order_release);
                    entry.stop();
                    return std::unexpected("IP listener '" + entry.name + "' system TUN: " + ok.error());
                }
                entry.tun_bridge = std::move(tun_bridge);
            }
            entry.exited.store(false, std::memory_order_release);
            try {
                entry.worker = std::thread([e = &entry]() noexcept {
                    try { (void)e->io->run(); } catch (...) { e->failed.store(true, std::memory_order_release); }
                    if (!e->stopping.load(std::memory_order_acquire) && e->host && !e->host.running())
                        e->failed.store(true, std::memory_order_release);
                    e->exited.store(true, std::memory_order_release);
                });
            } catch (std::exception const& ex) {
                entry.exited.store(true, std::memory_order_release);
                entry.stop();
                return std::unexpected("IP listener '" + entry.name + "' thread startup failed: " + ex.what());
            }
            return *port;
        }
    }

    auto IpListenerRuntime::rollback_entries(std::vector<std::shared_ptr<IpListenerEntry>>& staged,
                                                std::vector<std::size_t>& paused) noexcept -> void {
        for (auto& e : staged) if (e && std::ranges::none_of(entries_, [&](auto const& x) { return x.get() == e.get(); })) {
            e->stop();
            if (!e->is_drained()) cleanup_failed_.store(true, std::memory_order_release);
        }
        staged.clear();
        for (auto j : paused) if (j < entries_.size() && entries_[j]) {
            bool ok = false; try { ok = start_entry(*entries_[j], false).has_value(); } catch (...) {}
            if (!ok) { entries_[j]->failed.store(true, std::memory_order_release); cleanup_failed_.store(true, std::memory_order_release); }
        }
        paused.clear();
    }

    IpListenerRuntime::StagedReload::StagedReload() = default;
    IpListenerRuntime::StagedReload::~StagedReload() {
        if (!committed_ && !unchanged_) {
            if (auto a = owner_anchor_.lock(); a && a->owner) a->owner->rollback_entries(entries_, paused_indices_);
            else { for (auto& e : entries_) if (e) e->stop(); entries_.clear(); }
        }
    }
    IpListenerRuntime::StagedReload::StagedReload(StagedReload&& other) noexcept
        : owner_anchor_(std::move(other.owner_anchor_)), entries_(std::move(other.entries_)),
          paused_indices_(std::move(other.paused_indices_)), unchanged_(std::exchange(other.unchanged_, false)),
          committed_(std::exchange(other.committed_, true)) {}
    auto IpListenerRuntime::StagedReload::operator=(StagedReload&& other) noexcept -> StagedReload& {
        if (this != &other) {
            if (!committed_ && !unchanged_) {
                if (auto a = owner_anchor_.lock(); a && a->owner) a->owner->rollback_entries(entries_, paused_indices_);
                else { for (auto& e : entries_) if (e) e->stop(); entries_.clear(); }
            }
            owner_anchor_ = std::move(other.owner_anchor_); entries_ = std::move(other.entries_);
            paused_indices_ = std::move(other.paused_indices_); unchanged_ = std::exchange(other.unchanged_, false);
            committed_ = std::exchange(other.committed_, true);
        }
        return *this;
    }

    IpListenerRuntime::IpListenerRuntime() = default;
    IpListenerRuntime::~IpListenerRuntime() { stop(); if (anchor_) anchor_->owner = nullptr; }
    IpListenerRuntime::IpListenerRuntime(IpListenerRuntime&& other) noexcept
        : entries_(std::move(other.entries_)), started_(std::exchange(other.started_, false)),
          cleanup_failed_(other.cleanup_failed_.exchange(false, std::memory_order_acq_rel)), anchor_(std::move(other.anchor_)) {
        if (anchor_) anchor_->owner = this;
    }
    auto IpListenerRuntime::operator=(IpListenerRuntime&& other) noexcept -> IpListenerRuntime& {
        if (this != &other) {
            stop(); if (anchor_) anchor_->owner = nullptr;
            entries_ = std::move(other.entries_); started_ = std::exchange(other.started_, false);
            cleanup_failed_.store(other.cleanup_failed_.exchange(false, std::memory_order_acq_rel), std::memory_order_release);
            anchor_ = std::move(other.anchor_); if (anchor_) anchor_->owner = this;
        }
        return *this;
    }

    auto IpListenerRuntime::configure_endpoint(std::string_view name, config::IpListenerEndpoint const& ep,
                                                  logging::Runtime const* logs,
                                                  std::shared_ptr<IpListenerPacketHooks> hooks,
                                                  std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<std::size_t, std::string> {
        if (started_) return std::unexpected("stop IP listeners before reconfiguring");
        if (auto ok = validate_endpoint_spec(name, ep); !ok) return std::unexpected(std::move(ok.error()));
        auto idx = entries_.size();
        entries_.push_back(make_entry(name, ep, logs, std::move(hooks), clock));
        return idx;
    }

    auto IpListenerRuntime::configure_all(config::Config const& cfg, logging::Runtime const* logs)
        -> std::expected<void, std::string> {
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind() != config::EndpointKind::ip_listener) continue;
            auto const& srv = std::get<config::IpListenerEndpoint>(ep.config);
            if (auto ok = configure_endpoint(ep.name, srv, logs, {}, cfg.wall_clock); !ok) return std::unexpected(std::move(ok.error()));
        }
        return {};
    }

    auto IpListenerRuntime::start() -> std::expected<std::vector<std::uint16_t>, std::string> {
        std::vector<std::uint16_t> ports;
        if (entries_.empty()) return ports;
        if (started_) return std::unexpected("IP listeners already started");
        ports.reserve(entries_.size());
        for (auto& ptr : entries_) {
            auto port = start_entry(*ptr);
            if (!port) { stop(); return std::unexpected(std::move(port.error())); }
            ports.push_back(*port);
        }
        started_ = true;
        return ports;
    }

    auto IpListenerRuntime::validate_reload(config::Config const& cfg, bool force_restart) const
        -> std::expected<void, std::string> {
        std::vector<std::pair<std::string, config::IpListenerEndpoint>> next;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind() == config::EndpointKind::ip_listener) {
                auto const& spec = std::get<config::IpListenerEndpoint>(ep.config);
                if (auto ok = validate_endpoint_spec(ep.name, spec); !ok) return ok;
                next.emplace_back(ep.name, spec);
            }
        }
        if (!force_restart && next.size() == entries_.size()) {
            bool unchanged = true;
            for (std::size_t i = 0; i < next.size(); ++i) {
                if (next[i].first != entries_[i]->name || !same_endpoint(next[i].second, entries_[i]->cfg)) {
                    unchanged = false; break;
                }
            }
            if (unchanged) return {};
        }
        if (!next.empty()) {
            for (auto const& [name, spec] : next) {
                auto check = relay::endpoints::validate_ip_listener(spec);
                if (!check) return std::unexpected("IP listener '" + name + "': " + check.error());
            }
        }
        return {};
    }

    auto IpListenerRuntime::prepare_reload(config::Config const& cfg, logging::Runtime const* logs,
                                              bool force_restart) -> std::expected<StagedReload, std::string> {
        if (!anchor_) anchor_ = std::make_shared<IpListenerLifetimeAnchor>(this);
        StagedReload staged;
        staged.owner_anchor_ = anchor_;
        std::vector<std::pair<std::string, config::IpListenerEndpoint>> next;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind() == config::EndpointKind::ip_listener) {
                auto const& spec = std::get<config::IpListenerEndpoint>(ep.config);
                if (auto ok = validate_endpoint_spec(ep.name, spec); !ok) return std::unexpected(std::move(ok.error()));
                next.emplace_back(ep.name, spec);
            }
        }
        if (!force_restart && next.size() == entries_.size()) {
            bool unchanged = true;
            for (std::size_t i = 0; i < next.size(); ++i) {
                if (next[i].first != entries_[i]->name || !same_endpoint(next[i].second, entries_[i]->cfg)) {
                    unchanged = false; break;
                }
            }
            if (unchanged) { staged.unchanged_ = true; return staged; }
        }
        staged.entries_.reserve(next.size());
        std::vector<std::size_t> colliding_next, colliding_old;
        auto contains_ptr = [](auto const& vec, IpListenerEntry const* p) {
            return std::ranges::any_of(vec, [p](auto const& x) { return x.get() == p; });
        };
        for (std::size_t i = 0; i < next.size(); ++i) {
            std::shared_ptr<IpListenerEntry> reused_entry;
            if (!force_restart && started_) {
                for (auto const& old : entries_) {
                    if (old && !contains_ptr(staged.entries_, old.get()) && old->name == next[i].first &&
                        same_endpoint(next[i].second, old->cfg) && !old->failed.load(std::memory_order_acquire) &&
                        !old->exited.load(std::memory_order_acquire) && old->bound_port.load(std::memory_order_acquire) != 0) {
                        reused_entry = old; break;
                    }
                }
            }
            if (reused_entry) { staged.entries_.push_back(std::move(reused_entry)); continue; }
            auto entry = make_entry(next[i].first, next[i].second, logs, {}, cfg.wall_clock);
            if (auto ok = prepare_entry(*entry, true); !ok) return std::unexpected(std::move(ok.error()));
            bool collides = false;
            if (started_) {
                for (std::size_t j = 0; j < entries_.size(); ++j) {
                    if (entries_[j] && same_bind_tuple(next[i].second, entries_[j]->cfg)) {
                        collides = true;
                        if (!std::ranges::contains(colliding_old, j)) colliding_old.push_back(j);
                    }
                }
            }
            staged.entries_.push_back(std::move(entry));
            if (collides) colliding_next.push_back(i);
        }
        for (std::size_t i = 0; i < staged.entries_.size(); ++i) {
            if (contains_ptr(entries_, staged.entries_[i].get()) || std::ranges::contains(colliding_next, i)) continue;
            if (auto port = start_entry(*staged.entries_[i], true); !port) return std::unexpected(std::move(port.error()));
        }
        if (!colliding_next.empty()) {
            for (auto j : colliding_old) if (entries_[j]) {
                entries_[j]->stop(true);
                if (!entries_[j]->is_drained()) {
                    cleanup_failed_.store(true, std::memory_order_release);
                    rollback_reload(std::move(staged));
                    return std::unexpected("failed to cleanly tear down previous IP listener TUN");
                }
                staged.paused_indices_.push_back(j);
            }
            for (auto i : colliding_next) {
                if (auto port = start_entry(*staged.entries_[i], true); !port) {
                    auto err = std::move(port.error()); rollback_reload(std::move(staged)); return std::unexpected(std::move(err));
                }
            }
        }
        return staged;
    }

    auto IpListenerRuntime::commit_reload(StagedReload&& staged) noexcept -> void {
        if (staged.unchanged_ || staged.committed_) return;
        for (auto& e : staged.entries_) if (e && e->host) e->host.set_admitting(true);
        auto prev = std::move(entries_); entries_ = std::move(staged.entries_);
        started_ = !entries_.empty(); staged.committed_ = true;
        for (auto& e : prev) if (e && std::ranges::none_of(entries_, [&](auto const& x) { return x.get() == e.get(); })) {
            e->stop();
            if (!e->is_drained()) cleanup_failed_.store(true, std::memory_order_release);
        }
    }

    auto IpListenerRuntime::rollback_reload(StagedReload&& staged) noexcept -> void {
        if (staged.unchanged_ || staged.committed_) return;
        rollback_entries(staged.entries_, staged.paused_indices_);
        staged.committed_ = true;
    }

    auto IpListenerRuntime::reload(config::Config const& cfg, logging::Runtime const* logs, bool force_restart) -> std::expected<void, std::string> {
        auto staged = prepare_reload(cfg, logs, force_restart);
        if (!staged) return std::unexpected(std::move(staged.error()));
        commit_reload(std::move(*staged));
        if (cleanup_failed_.load(std::memory_order_acquire))
            return std::unexpected("failed to cleanly tear down superseded IP listener TUN");
        return {};
    }

    auto IpListenerRuntime::endpoint_count() const noexcept -> std::size_t { return entries_.size(); }
    auto IpListenerRuntime::bound_port(std::size_t index) const noexcept -> std::uint16_t { return index < entries_.size() ? entries_[index]->bound_port.load(std::memory_order_acquire) : 0; }
    auto IpListenerRuntime::endpoint_healthy(std::size_t index) const noexcept -> bool {
        if (index >= entries_.size() || !entries_[index]) return false;
        auto const& e = *entries_[index];
        return started_ && !e.failed.load(std::memory_order_acquire) && (!e.tun_bridge || e.tun_bridge->healthy()) &&
               !e.exited.load(std::memory_order_acquire) && e.bound_port.load(std::memory_order_acquire) != 0;
    }
    auto IpListenerRuntime::device_name(std::size_t index) const -> std::string {
        if (index >= entries_.size() || !entries_[index]) return {};
        auto const& e = *entries_[index];
        if (e.tun_bridge) if (auto dn = e.tun_bridge->device_name(); !dn.empty()) return std::string(dn);
        return e.cfg.l3.interface_name;
    }
    auto IpListenerRuntime::stats(std::size_t index) const -> IpListenerRuntimeStats {
        if (index >= entries_.size() || !entries_[index]->host) return {};
        auto s = entries_[index]->host.stats();
        return {s.active_clients, s.handshakes_completed, s.rekeys_completed, s.mtls_verified_clients, s.exit_notifies_received, s.data_rx_packets, s.data_tx_packets};
    }
    auto IpListenerRuntime::stop() noexcept -> void { for (auto& e : entries_) if (e) e->stop(); started_ = false; }
    auto IpListenerRuntime::begin_drain() noexcept -> void { for (auto& e : entries_) if (e) e->begin_drain(); }
    auto IpListenerRuntime::drained() const noexcept -> bool {
        return !cleanup_failed_.load(std::memory_order_acquire) &&
            std::ranges::all_of(entries_, [](auto const& e) { return !e || e->is_quiesced(); });
    }
    auto IpListenerRuntime::healthy() const noexcept -> bool {
        return !cleanup_failed_.load(std::memory_order_acquire) &&
            std::ranges::all_of(entries_, [](auto const& e) {
                return !e || (!e->failed.load(std::memory_order_acquire) && (!e->tun_bridge || e->tun_bridge->healthy()));
            });
    }
    auto IpListenerRuntime::failure() const -> std::optional<std::string> { return healthy() ? std::nullopt : std::optional<std::string>{"IP listener worker failed"}; }
}
