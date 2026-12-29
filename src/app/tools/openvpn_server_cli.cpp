// Enabled CLI runtime for EndpointKind::openvpn_server backed by relay::endpoints::OpenVpnServer.
module cli.openvpn_server;
import std;
import capy;
import config;
import cli.openvpn_server_tun;
import corosio;
import functional;
import logging;
import logging.cli;
import platform.ip_address;
import relay;
import relay.endpoints.openvpn_server;

namespace cli {
    struct OpenVpnLifetimeAnchor { OpenVpnServerRuntime* owner = nullptr; };

    namespace {
        using namespace openvpn_server_detail;

        auto same_bind_tuple(config::OpenVpnServerEndpoint const& a, config::OpenVpnServerEndpoint const& b) noexcept -> bool {
            return a.listen_port != 0 && a.listen_port == b.listen_port && a.transport == b.transport &&
                   a.listen_ipv6 == b.listen_ipv6 && a.listen_address == b.listen_address && a.listen_host == b.listen_host;
        }
    }

    struct OpenVpnEndpointEntry {
        std::string name;
        config::OpenVpnServerEndpoint cfg;
        logging::Runtime const* logs = nullptr;
        std::shared_ptr<OpenVpnServerPacketHooks> hooks;
        std::vector<std::array<std::uint8_t, 4>> server_v4;
        std::unique_ptr<corosio::io_context> io;
        std::shared_ptr<relay::endpoints::OpenVpnServer> host;
        std::shared_ptr<OpenVpnServerTunBridge> tun_bridge;
        std::thread worker;
        std::atomic<std::uint16_t> bound_port{0};
        std::atomic<bool> stopping{false}, drain_posted{false}, exited{true}, failed{false}, tun_drain_failed{false};

        ~OpenVpnEndpointEntry() { stop(); }

        auto begin_drain() noexcept -> void {
            stopping.store(true, std::memory_order_release);
            if (!host || !io) { exited.store(true, std::memory_order_release); return; }
            if (drain_posted.exchange(true, std::memory_order_acq_rel)) return;
            if (!worker.joinable()) { host->stop(); return; }
            try {
                capy::post_work(io->get_executor(), [h = host]() noexcept { if (h) h->stop(); });
            } catch (...) { io->stop(); }
        }

        [[nodiscard]] auto is_quiesced() const noexcept -> bool {
            return exited.load(std::memory_order_acquire) && (!host || host->quiesced()) &&
                !failed.load(std::memory_order_acquire) && !tun_drain_failed.load(std::memory_order_acquire) &&
                (!tun_bridge || tun_bridge->healthy());
        }
        [[nodiscard]] auto is_drained() const noexcept -> bool { return is_quiesced() && (!tun_bridge || tun_bridge->drained()); }

        auto stop() noexcept -> void {
            if (tun_bridge) tun_bridge->stop_reader();
            begin_drain();
            if (worker.joinable()) worker.join();
            if (host) {
                host->stop();
                if (io && !host->quiesced()) { try { io->restart(); (void)io->run(); } catch (...) {} }
                host.reset();
            }
            if (tun_bridge) {
                tun_bridge->close();
                if (!tun_bridge->healthy() || !tun_bridge->drained()) { tun_drain_failed.store(true, std::memory_order_release); failed.store(true, std::memory_order_release); }
                tun_bridge.reset();
            }
            io.reset(); bound_port.store(0, std::memory_order_release); exited.store(true, std::memory_order_release); drain_posted.store(false, std::memory_order_release);
        }
    };

    namespace {
        auto make_entry(std::string_view name, config::OpenVpnServerEndpoint const& ep,
                        logging::Runtime const* logs, std::shared_ptr<OpenVpnServerPacketHooks> hooks)
            -> std::shared_ptr<OpenVpnEndpointEntry> {
            auto entry = std::make_shared<OpenVpnEndpointEntry>();
            entry->name.assign(name);
            entry->cfg = ep;
            entry->logs = logs;
            entry->hooks = std::move(hooks);
            entry->server_v4 = parse_server_ipv4_addrs(ep.addresses);
            return entry;
        }

        auto start_entry(OpenVpnEndpointEntry& entry, bool start_paused = false) -> std::expected<std::uint16_t, std::string> {
            auto io_res = relay::make_shared_io_context();
            if (!io_res) return std::unexpected("OpenVPN server io_context: " + io_res.error().message());
            entry.io = std::move(*io_res);
            entry.stopping.store(false, std::memory_order_release);
            entry.drain_posted.store(false, std::memory_order_release);
            entry.failed.store(false, std::memory_order_release);

            auto weak_holder = std::make_shared<std::weak_ptr<relay::endpoints::OpenVpnServer>>();
            auto weak_tun = std::make_shared<std::weak_ptr<OpenVpnServerTunBridge>>();
            auto src_guard = std::make_shared<PeerSourceGuard>(parse_server_pools(entry.cfg.addresses));
            relay::endpoints::OpenVpnServerCallbacks cbs{};
            cbs.issue_auth_token = true;
            cbs.start_paused = start_paused;
            cbs.on_client_connected = [hooks = entry.hooks, logs = entry.logs, name = entry.name](
                std::uint32_t pid, std::string_view, std::optional<std::string_view>) {
                if (hooks) hooks->clients_connected.fetch_add(1, std::memory_order_relaxed);
                if (logs) logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                    "OpenVPN server '{}' peer {} connected", name, pid);
            };
            cbs.on_client_disconnected = [hooks = entry.hooks, logs = entry.logs, name = entry.name, src_guard](
                std::uint32_t pid) {
                src_guard->release(pid);
                if (hooks) hooks->clients_disconnected.fetch_add(1, std::memory_order_relaxed);
                if (logs) logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                    "OpenVPN server '{}' peer {} disconnected", name, pid);
            };
            cbs.on_client_ip = [weak_holder, weak_tun, hooks = entry.hooks, srv_v4 = entry.server_v4, src_guard](
                std::uint32_t pid, std::span<std::uint8_t const> pkt) {
                if (!src_guard->allow_packet(pid, pkt)) {
                    if (hooks) hooks->packets_dropped_invalid.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                if (hooks) hooks->packets_in.fetch_add(1, std::memory_order_relaxed);
                auto host = weak_holder->lock();
                if (!host) return;
                auto reply_fn = [&](std::span<std::uint8_t const> reply) -> bool {
                    bool ok = host->send_ip_to_peer(pid, reply);
                    if (ok && hooks) hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    return ok;
                };
                if (hooks) {
                    std::lock_guard lk(hooks->mu);
                    if (hooks->on_packet && hooks->on_packet(pid, pkt, reply_fn)) return;
                }
                if (host->send_ip_packet(pkt)) {
                    if (hooks) {
                        hooks->packets_peer_routed.fetch_add(1, std::memory_order_relaxed);
                        hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    }
                    return;
                }
                if (auto tun = weak_tun->lock()) {
                    if (tun->write_from_peer(pkt) && hooks) hooks->packets_out.fetch_add(1, std::memory_order_relaxed);
                    return;
                }
                if (auto icmp = try_icmpv4_echo_reply(pkt, srv_v4)) {
                    if (reply_fn(*icmp) && hooks) hooks->packets_icmp_replied.fetch_add(1, std::memory_order_relaxed);
                }
            };
            auto created = relay::endpoints::make_openvpn_server(entry.cfg, *entry.io, std::move(cbs));
            if (!created) { entry.stop(); return std::unexpected("OpenVPN server '" + entry.name + "': " + created.error()); }
            entry.host = std::move(*created); *weak_holder = entry.host;
            auto port = entry.host->start();
            if (!port) { entry.stop(); return std::unexpected("OpenVPN server '" + entry.name + "': " + port.error()); }
            entry.bound_port.store(*port, std::memory_order_release);
            if (entry.cfg.l3.system) {
                auto tun_bridge = std::make_shared<OpenVpnServerTunBridge>();
                if (auto ok = tun_bridge->start(entry.cfg, *entry.host); !ok) {
                    if (!tun_bridge->drained()) entry.tun_drain_failed.store(true, std::memory_order_release);
                    entry.stop();
                    return std::unexpected("OpenVPN server '" + entry.name + "' system TUN: " + ok.error());
                }
                entry.tun_bridge = std::move(tun_bridge); *weak_tun = entry.tun_bridge;
            }
            entry.exited.store(false, std::memory_order_release);
            try {
                entry.worker = std::thread([e = &entry]() noexcept {
                    try { (void)e->io->run(); } catch (...) { e->failed.store(true, std::memory_order_release); }
                    if (!e->stopping.load(std::memory_order_acquire) && e->host && !e->host->running())
                        e->failed.store(true, std::memory_order_release);
                    e->exited.store(true, std::memory_order_release);
                });
            } catch (std::exception const& ex) {
                entry.exited.store(true, std::memory_order_release);
                entry.stop();
                return std::unexpected("OpenVPN server '" + entry.name + "' thread startup failed: " + ex.what());
            }
            return *port;
        }
    }

    auto OpenVpnServerRuntime::rollback_entries(std::vector<std::shared_ptr<OpenVpnEndpointEntry>>& staged,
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

    OpenVpnServerRuntime::StagedReload::StagedReload() = default;
    OpenVpnServerRuntime::StagedReload::~StagedReload() {
        if (!committed_ && !unchanged_) {
            if (auto a = owner_anchor_.lock(); a && a->owner) a->owner->rollback_entries(entries_, paused_indices_);
            else { for (auto& e : entries_) if (e) e->stop(); entries_.clear(); }
        }
    }
    OpenVpnServerRuntime::StagedReload::StagedReload(StagedReload&& other) noexcept
        : owner_anchor_(std::move(other.owner_anchor_)), entries_(std::move(other.entries_)),
          paused_indices_(std::move(other.paused_indices_)), unchanged_(std::exchange(other.unchanged_, false)),
          committed_(std::exchange(other.committed_, true)) {}
    auto OpenVpnServerRuntime::StagedReload::operator=(StagedReload&& other) noexcept -> StagedReload& {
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

    OpenVpnServerRuntime::OpenVpnServerRuntime() = default;
    OpenVpnServerRuntime::~OpenVpnServerRuntime() { stop(); if (anchor_) anchor_->owner = nullptr; }
    OpenVpnServerRuntime::OpenVpnServerRuntime(OpenVpnServerRuntime&& other) noexcept
        : entries_(std::move(other.entries_)), started_(std::exchange(other.started_, false)),
          cleanup_failed_(other.cleanup_failed_.exchange(false, std::memory_order_acq_rel)), anchor_(std::move(other.anchor_)) {
        if (anchor_) anchor_->owner = this;
    }
    auto OpenVpnServerRuntime::operator=(OpenVpnServerRuntime&& other) noexcept -> OpenVpnServerRuntime& {
        if (this != &other) {
            stop(); if (anchor_) anchor_->owner = nullptr;
            entries_ = std::move(other.entries_); started_ = std::exchange(other.started_, false);
            cleanup_failed_.store(other.cleanup_failed_.exchange(false, std::memory_order_acq_rel), std::memory_order_release);
            anchor_ = std::move(other.anchor_); if (anchor_) anchor_->owner = this;
        }
        return *this;
    }

    auto OpenVpnServerRuntime::configure_endpoint(std::string_view name, config::OpenVpnServerEndpoint const& ep,
                                                  logging::Runtime const* logs,
                                                  std::shared_ptr<OpenVpnServerPacketHooks> hooks)
        -> std::expected<std::size_t, std::string> {
#ifdef NEXUS_CLIENT_ONLY
        (void)name; (void)ep; (void)logs; (void)hooks;
        return std::unexpected("OpenVPN server endpoint is unavailable in client-only build");
#else
        if (started_) return std::unexpected("stop OpenVPN server endpoints before reconfiguring");
        if (auto ok = validate_endpoint_spec(name, ep); !ok) return std::unexpected(std::move(ok.error()));
        auto idx = entries_.size();
        entries_.push_back(make_entry(name, ep, logs, std::move(hooks)));
        return idx;
#endif
    }

    auto OpenVpnServerRuntime::configure_all(config::Config const& cfg, logging::Runtime const* logs)
        -> std::expected<void, std::string> {
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind != config::EndpointKind::openvpn_server) continue;
            auto const& srv = std::get<config::OpenVpnServerEndpoint>(ep.config);
            if (auto ok = configure_endpoint(ep.name, srv, logs); !ok) return std::unexpected(std::move(ok.error()));
        }
        return {};
    }

    auto OpenVpnServerRuntime::start() -> std::expected<std::vector<std::uint16_t>, std::string> {
        std::vector<std::uint16_t> ports;
        if (entries_.empty()) return ports;
        if (started_) return std::unexpected("OpenVPN server endpoints already started");
        ports.reserve(entries_.size());
        for (auto& ptr : entries_) {
            auto port = start_entry(*ptr);
            if (!port) { stop(); return std::unexpected(std::move(port.error())); }
            ports.push_back(*port);
        }
        started_ = true;
        return ports;
    }

    auto OpenVpnServerRuntime::validate_reload(config::Config const& cfg, bool force_restart) const
        -> std::expected<void, std::string> {
        std::vector<std::pair<std::string, config::OpenVpnServerEndpoint>> next;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind == config::EndpointKind::openvpn_server) {
                auto const& spec = std::get<config::OpenVpnServerEndpoint>(ep.config);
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
            auto probe_io = relay::make_shared_io_context();
            if (!probe_io) return std::unexpected("OpenVPN server reload io_context: " + probe_io.error().message());
            for (auto const& [name, spec] : next) {
                auto check = relay::endpoints::make_openvpn_server(spec, **probe_io);
                if (!check) return std::unexpected("OpenVPN server '" + name + "': " + check.error());
            }
        }
        return {};
    }

    auto OpenVpnServerRuntime::prepare_reload(config::Config const& cfg, logging::Runtime const* logs,
                                              bool force_restart) -> std::expected<StagedReload, std::string> {
        if (!anchor_) anchor_ = std::make_shared<OpenVpnLifetimeAnchor>(this);
        StagedReload staged;
        staged.owner_anchor_ = anchor_;
        std::vector<std::pair<std::string, config::OpenVpnServerEndpoint>> next;
        for (auto const& ep : cfg.endpoints) {
            if (ep.kind == config::EndpointKind::openvpn_server) {
                auto const& spec = std::get<config::OpenVpnServerEndpoint>(ep.config);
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
        if (auto ok = validate_reload(cfg, true); !ok) return std::unexpected(std::move(ok.error()));
        staged.entries_.reserve(next.size());
        std::vector<std::size_t> colliding_next, colliding_old;
        auto contains_ptr = [](auto const& vec, OpenVpnEndpointEntry const* p) {
            return std::ranges::any_of(vec, [p](auto const& x) { return x.get() == p; });
        };
        for (std::size_t i = 0; i < next.size(); ++i) {
            std::shared_ptr<OpenVpnEndpointEntry> reused_entry;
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
            auto entry = make_entry(next[i].first, next[i].second, logs, {});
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
                entries_[j]->stop();
                if (!entries_[j]->is_drained()) {
                    cleanup_failed_.store(true, std::memory_order_release);
                    rollback_reload(std::move(staged));
                    return std::unexpected("failed to cleanly tear down previous OpenVPN server TUN");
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

    auto OpenVpnServerRuntime::commit_reload(StagedReload&& staged) noexcept -> void {
        if (staged.unchanged_ || staged.committed_) return;
        for (auto& e : staged.entries_) if (e && e->host) e->host->set_admitting(true);
        auto prev = std::move(entries_); entries_ = std::move(staged.entries_);
        started_ = !entries_.empty(); staged.committed_ = true;
        for (auto& e : prev) if (e && std::ranges::none_of(entries_, [&](auto const& x) { return x.get() == e.get(); })) {
            e->stop();
            if (!e->is_drained()) cleanup_failed_.store(true, std::memory_order_release);
        }
    }

    auto OpenVpnServerRuntime::rollback_reload(StagedReload&& staged) noexcept -> void {
        if (staged.unchanged_ || staged.committed_) return;
        rollback_entries(staged.entries_, staged.paused_indices_);
        staged.committed_ = true;
    }

    auto OpenVpnServerRuntime::reload(config::Config const& cfg, logging::Runtime const* logs, bool force_restart) -> std::expected<void, std::string> {
        auto staged = prepare_reload(cfg, logs, force_restart);
        if (!staged) return std::unexpected(std::move(staged.error()));
        commit_reload(std::move(*staged));
        if (cleanup_failed_.load(std::memory_order_acquire))
            return std::unexpected("failed to cleanly tear down superseded OpenVPN server TUN");
        return {};
    }

    auto OpenVpnServerRuntime::endpoint_count() const noexcept -> std::size_t { return entries_.size(); }
    auto OpenVpnServerRuntime::bound_port(std::size_t index) const noexcept -> std::uint16_t { return index < entries_.size() ? entries_[index]->bound_port.load(std::memory_order_acquire) : 0; }
    auto OpenVpnServerRuntime::endpoint_healthy(std::size_t index) const noexcept -> bool {
        if (index >= entries_.size() || !entries_[index]) return false;
        auto const& e = *entries_[index];
        return started_ && !e.failed.load(std::memory_order_acquire) && (!e.tun_bridge || e.tun_bridge->healthy()) &&
               !e.exited.load(std::memory_order_acquire) && e.bound_port.load(std::memory_order_acquire) != 0;
    }
    auto OpenVpnServerRuntime::device_name(std::size_t index) const -> std::string {
        if (index >= entries_.size() || !entries_[index]) return {};
        auto const& e = *entries_[index];
        if (e.tun_bridge) if (auto dn = e.tun_bridge->device_name(); !dn.empty()) return std::string(dn);
        return e.cfg.l3.interface_name;
    }
    auto OpenVpnServerRuntime::stats(std::size_t index) const -> OpenVpnServerRuntimeStats {
        if (index >= entries_.size() || !entries_[index]->host) return {};
        auto s = entries_[index]->host->stats();
        return {s.active_clients, s.handshakes_completed, s.rekeys_completed, s.mtls_verified_clients, s.exit_notifies_received, s.data_rx_packets, s.data_tx_packets};
    }
    auto OpenVpnServerRuntime::stop() noexcept -> void { for (auto& e : entries_) if (e) e->stop(); started_ = false; }
    auto OpenVpnServerRuntime::begin_drain() noexcept -> void { for (auto& e : entries_) if (e) e->begin_drain(); }
    auto OpenVpnServerRuntime::drained() const noexcept -> bool {
        return !cleanup_failed_.load(std::memory_order_acquire) &&
            std::ranges::all_of(entries_, [](auto const& e) { return !e || e->is_quiesced(); });
    }
    auto OpenVpnServerRuntime::healthy() const noexcept -> bool {
        return !cleanup_failed_.load(std::memory_order_acquire) &&
            std::ranges::all_of(entries_, [](auto const& e) {
                return !e || (!e->failed.load(std::memory_order_acquire) && (!e->tun_bridge || e->tun_bridge->healthy()));
            });
    }
    auto OpenVpnServerRuntime::failure() const -> std::optional<std::string> { return healthy() ? std::nullopt : std::optional<std::string>{"OpenVPN server endpoint worker failed"}; }
}
