// Unified cross-platform system TUN runtime bridging RawL3Session and Mesh SystemService.
module cli.endpoint_system_tun;
import std;
import config;
import platform.network_state;
import cli.endpoint_tun_config;
import packet.endpoint_tun;
import relay;
import cli.mesh_outbound;

namespace cli {
    namespace endpoint_tun_detail {
        struct RawSlot : std::enable_shared_from_this<RawSlot> {
            std::string name;
            std::string configured_iface;
            std::optional<std::size_t> detour_index;
            relay::IpPortHandle port;

            std::mutex session_mu;
            relay::endpoints::RawL3Session session;
            mutable std::mutex tun_mu;
            std::condition_variable writable;
            bool paused = false;
            packet::EndpointTunPort tun;
            std::jthread reader;
            std::mutex reader_join_mu;
            std::atomic_bool reader_alive{false};
            std::atomic_bool reader_failed{false};
            mutable std::mutex status_mu;
            std::string live_iface;
            std::string detail;
            std::vector<std::string> addresses;
            std::uint64_t revision = 0;
            std::atomic_bool stopping{false};
            std::atomic_bool ok{true};
            std::atomic_bool tun_ok{true};
            std::atomic_bool ready{false};
            std::atomic_bool all_drained{true};

            ~RawSlot() { stop(); }

            auto set_error(std::string msg) -> void {
                ok.store(false, std::memory_order_release);
                ready.store(false, std::memory_order_release);
                std::lock_guard lk(status_mu);
                detail = std::move(msg);
            }

            auto set_tun_error(std::string msg) -> void {
                // A device failure with complete cleanup can retry in this
                // slot. The supervising proxy still serves other endpoints.
                tun_ok.store(false, std::memory_order_release);
                ready.store(false, std::memory_order_release);
                std::lock_guard lk(status_mu);
                detail = std::move(msg);
            }

            auto read_packets(std::stop_token stop) -> void {
                auto active = [&] { return !stop.stop_requested() && !stopping.load(std::memory_order_acquire); };
                auto failed = [&](std::string message) {
                    std::lock_guard lock(tun_mu);
                    if (!active()) return;
                    reader_failed.store(true, std::memory_order_release);
                    set_tun_error(std::move(message));
                    std::lock_guard guard(session_mu);
                    if (session) session->reconnect();
                };
                try {
                    auto scratch = std::make_unique_for_overwrite<std::uint8_t[]>(65536);
                    while (active()) {
                        // Device replacement always wakes and joins this reader
                        // before moving the port. An idle device needs no timer.
                        auto result = tun->wait_readable(packet::tun_wait_forever);
                        if (result == packet::EndpointTunWaitResult::error) {
                            failed("system TUN wait failed");
                            break;
                        }
                        if (result != packet::EndpointTunWaitResult::readable) continue;
                        while (active()) {
                            std::unique_lock lock(tun_mu);
                            if (paused) writable.wait(lock, [&] { return !paused || !active(); });
                            if (!active()) return;
                            auto read = tun->read_packet(std::span<std::uint8_t>(scratch.get(), 65536));
                            if (!read) {
                                if (transient(read.error())) break;
                                lock.unlock();
                                failed("system TUN read failed: " + read.error().message());
                                return;
                            }
                            if (!*read) break;
                            // Never tag old bytes with a replacement lease.
                            // Reconfiguration acquires tun_mu before publish.
                            if (ready.load(std::memory_order_acquire) && **read <= 65536) {
                                std::lock_guard guard(session_mu);
                                if (session)
                                    paused = session->send_ip(std::span<std::uint8_t const>(scratch.get(), **read))
                                             == relay::endpoints::RawAdmission::accepted_full;
                            }
                        }
                    }
                } catch (...) {
                    failed("system TUN reader failed");
                }
            }

            auto retire_reader(bool close_device) noexcept -> void {
                std::lock_guard joining(reader_join_mu);
                std::jthread previous;
                {
                    std::lock_guard lock(tun_mu);
                    if (reader.joinable()) reader.request_stop();
                    paused = false;
                    writable.notify_one();
                    if (tun) tun->wake();
                    previous = std::move(reader);
                }
                if (previous.joinable()) previous.join();
                if (!close_device) return;
                packet::EndpointTunPort old;
                {
                    std::lock_guard lock(tun_mu);
                    old = std::move(tun);
                }
                if (!close_tun(std::move(old))) all_drained.store(false, std::memory_order_release);
            }

            auto on_network(std::shared_ptr<RawSlot> const& self,
                            relay::endpoints::RawIpNetworkSpec const& spec) -> bool {
                if (stopping.load(std::memory_order_acquire) || !all_drained.load(std::memory_order_acquire)) return false;
                auto tun_cfg = to_tun_config(spec, configured_iface);
                std::unique_lock lock(tun_mu);
                if (tun && (!tun->healthy() || !tun_ok.load(std::memory_order_acquire))) {
                    lock.unlock();
                    retire_reader(true);
                    lock.lock();
                }
                if (stopping.load(std::memory_order_acquire) || !all_drained.load(std::memory_order_acquire)) return false;
                bool open_drained;
                if (auto applied = apply_tun(tun, std::move(tun_cfg), open_drained); !applied) {
                    if (!open_drained) all_drained.store(false, std::memory_order_release);
                    set_tun_error(std::move(applied.error()));
                    return false;
                }
                paused = false;
                writable.notify_one();
                if (reader.joinable() && (!reader_alive.load(std::memory_order_acquire) ||
                                          reader_failed.load(std::memory_order_acquire))) {
                    lock.unlock();
                    retire_reader(false);
                    lock.lock();
                    if (stopping.load(std::memory_order_acquire)) return false;
                }
                if (!reader.joinable()) {
                    reader_failed.store(false, std::memory_order_release);
                    reader_alive.store(true, std::memory_order_release);
                    try {
                        reader = std::jthread([self](std::stop_token stop) {
                            self->read_packets(stop);
                            self->reader_alive.store(false, std::memory_order_release);
                        });
                    } catch (...) {
                        reader_alive.store(false, std::memory_order_release);
                        set_tun_error("cannot start system TUN reader");
                        return false;
                    }
                }
                {
                    std::lock_guard status(status_mu);
                    live_iface = std::string(tun->device_name());
                    addresses = spec.addresses;
                    revision = spec.revision;
                    detail.clear();
                }
                tun_ok.store(true, std::memory_order_release);
                ready.store(true, std::memory_order_release);
                ok.store(true, std::memory_order_release);
                return true;
            }

            auto revoke_routes_on_reconnect(bool withdrawn) -> void {
                std::unique_lock lock(tun_mu);
                if (!tun) return;
                if (!withdrawn && tun_ok.load(std::memory_order_acquire) && tun->healthy()) {
                    auto const& applied = tun->applied_config();
                    if (!applied.auto_route && !applied.exclude_private && applied.include_routes.empty() &&
                        applied.exclude_routes.empty() && applied.optional_exclude_routes.empty() &&
                        applied.lan_bypass_routes.empty()) return;
                    packet::EndpointTunConfig stripped{
                        .interface_name = applied.interface_name, .mtu = applied.mtu, .addresses = applied.addresses};
                    auto rec = tun->reconfigure(std::move(stripped), nullptr);
                    if (rec) return;
                    set_tun_error(std::move(rec.error()));
                }
                // An explicit lease withdrawal must release addresses as
                // well as routes. Failed rollback needs a fresh device.
                lock.unlock();
                retire_reader(true);
            }

            auto start(std::shared_ptr<RawSlot> const& self,
                       std::shared_ptr<relay::Server> const& ep_srv) -> std::expected<void, std::string> {
                if (session) return std::unexpected("system TUN is already running");
                stopping.store(false, std::memory_order_release);
                ok.store(true, std::memory_order_release);
                tun_ok.store(true, std::memory_order_release);
                ready.store(false, std::memory_order_release);
                all_drained.store(true, std::memory_order_release);
                {
                    std::lock_guard slk(status_mu);
                    detail.clear();
                    addresses.clear();
                    revision = 0;
                }
                std::weak_ptr<RawSlot> weak = self;
                relay::endpoints::RawL3Callbacks cbs{
                    .on_rx_ip = [weak](std::span<std::uint8_t const> pkt) {
                        using relay::endpoints::RawDelivery;
                        auto s = weak.lock();
                        if (!s || s->stopping.load(std::memory_order_acquire)) return RawDelivery::failed;
                        std::lock_guard lk(s->tun_mu);
                        if (!s->tun || !s->ready.load(std::memory_order_acquire)) return RawDelivery::failed;
                        auto written = s->tun->write_packet(pkt);
                        if (written) return RawDelivery::accepted;
                        if (transient(written.error())) return RawDelivery::blocked;
                        s->set_tun_error("system TUN write failed: " + written.error().message());
                        return RawDelivery::failed;
                    },
                    .on_network_update = [weak](relay::endpoints::RawIpNetworkSpec const& spec) {
                        auto s = weak.lock();
                        return s && s->on_network(s, spec);
                    },
                    .on_health = [weak](bool healthy, std::string_view msg) {
                        auto s = weak.lock();
                        if (!s || s->stopping.load(std::memory_order_acquire)) return;
                        if (healthy) {
                            std::lock_guard lk(s->tun_mu);
                            if (!s->tun_ok.load(std::memory_order_acquire) || !s->ready.load(std::memory_order_acquire) ||
                                s->reader_failed.load(std::memory_order_acquire) || !s->reader_alive.load(std::memory_order_acquire))
                                return;
                            std::lock_guard slk(s->status_mu);
                            s->detail.clear();
                            s->ok.store(true, std::memory_order_release);
                            return;
                        }
                        if (msg == "reconnecting" || msg == "withdrawn") {
                            s->ready.store(false, std::memory_order_release);
                            s->revoke_routes_on_reconnect(msg == "withdrawn");
                            if (!s->tun_ok.load(std::memory_order_acquire)) return;
                            std::lock_guard slk(s->status_mu);
                            s->detail = "reconnecting";
                            return;
                        }
                        s->set_error(msg.empty() ? "system TUN session failed" : std::string(msg));
                    },
                    .on_writable = [weak] {
                        if (auto s = weak.lock()) {
                            std::lock_guard lk(s->tun_mu);
                            s->paused = false;
                            s->writable.notify_one();
                        }
                    },
                };
                auto built = relay::endpoints::make_ip_raw(port, std::move(cbs));
                if (!built) return std::unexpected(built.error());
                {
                    std::lock_guard slk(session_mu);
                    session = std::move(*built);
                }
                if (auto st = session->start(ep_srv, detour_index); !st) {
                    stop();
                    return std::unexpected(st.error());
                }
                return {};
            }

            auto stop() noexcept -> void {
                stopping.store(true, std::memory_order_release);
                retire_reader(false);
                relay::endpoints::RawL3Session s_doomed;
                {
                    std::lock_guard slk(session_mu);
                    s_doomed = std::move(session);
                }
                if (s_doomed) {
                    s_doomed->stop();
                    if (!s_doomed->drained()) all_drained.store(false, std::memory_order_release);
                }
                retire_reader(true);
                ready.store(false, std::memory_order_release);
            }

            auto status() const -> EndpointSystemTunStatus {
                std::lock_guard lk(status_mu);
                bool const healthy = ok.load(std::memory_order_acquire) &&
                                     ready.load(std::memory_order_acquire) &&
                                     all_drained.load(std::memory_order_acquire);
                std::string msg = detail;
                if (!healthy && ok.load(std::memory_order_acquire) && msg.empty())
                    msg = "connecting";
                return {
                    .healthy = healthy,
                    .interface_name = live_iface.empty() ? configured_iface : live_iface,
                    .detail = std::move(msg),
                    .addresses = healthy ? addresses : std::vector<std::string>{},
                    .revision = healthy ? revision : 0,
                };
            }
        };

        struct MeshSlot {
            std::string name;
            std::string configured_iface;
            config::MeshEndpoint cfg;
            std::optional<config::DnsRouting> dns;
            std::uint64_t config_generation = 0;
            mesh_outbound::SystemService svc;
            bool all_drained = true;

            auto start(std::shared_ptr<relay::Server> const& endpoint_server) -> std::expected<void, std::string> {
                all_drained = true;
                auto built = mesh_outbound::make_system_service(
                    cfg, name, dns ? &*dns : nullptr, config_generation, endpoint_server);
                if (!built) return std::unexpected(built.error());
                svc = std::move(*built);
                return {};
            }
            auto stop() noexcept -> void {
                if (svc) { svc->stop(); if (!svc->drained()) all_drained = false; svc.reset(); }
            }
            auto drained() const noexcept -> bool { return all_drained && (!svc || svc->drained()); }
            auto healthy() const noexcept -> bool { return all_drained && (!svc || svc->healthy()); }
            auto status() const -> EndpointSystemTunStatus {
                EndpointSystemTunStatus out{.healthy = healthy(), .interface_name = configured_iface};
                if (svc) {
                    if (auto n = svc->device_name(); !n.empty()) out.interface_name = std::move(n);
                    if (auto err = svc->failure()) out.detail = std::move(*err);
                }
                return out;
            }
        };
    }

    using endpoint_tun_detail::RawSlot;
    using endpoint_tun_detail::MeshSlot;

    EndpointSystemTunRuntime::EndpointSystemTunRuntime() = default;
    EndpointSystemTunRuntime::~EndpointSystemTunRuntime() { stop(); }
    EndpointSystemTunRuntime::EndpointSystemTunRuntime(EndpointSystemTunRuntime&&) noexcept = default;
    auto EndpointSystemTunRuntime::operator=(EndpointSystemTunRuntime&& other) noexcept
        -> EndpointSystemTunRuntime& {
        if (this != &other) {
            stop();
            raw_slots_ = std::move(other.raw_slots_);
            mesh_slots_ = std::move(other.mesh_slots_);
            order_ = std::move(other.order_);
        }
        return *this;
    }

    auto EndpointSystemTunRuntime::configure_endpoint(config::NamedEndpoint const& ep, config::Config const& cfg,
                                                      std::uint64_t config_generation)
        -> std::expected<void, std::string> {
        if (!ep.is_system()) return std::unexpected("endpoint '" + ep.name + "' is not configured with system=#true");
        if (ep.kind() == config::EndpointKind::mesh) {
            auto slot = std::make_unique<MeshSlot>();
            slot->name = ep.name;
            slot->configured_iface = ep.l3().interface_name;
            slot->cfg = std::get<config::MeshEndpoint>(ep.config);
            slot->dns = cfg.dns;
            slot->config_generation = config_generation;
            order_.emplace_back(true, mesh_slots_.size());
            mesh_slots_.push_back(std::move(slot));
            return {};
        }
        auto slot = std::make_shared<RawSlot>();
        slot->name = ep.name;
        slot->configured_iface = ep.l3().interface_name;
        slot->detour_index = ep.detour_index();
        if (auto plugin = std::get_if<config::PluginEndpoint>(&ep.config);
            plugin && plugin->spec.host && plugin->spec.host->index) slot->detour_index = plugin->spec.host->index;
        auto prepared = relay::prepare_ip_port(ep, true, nullptr, cfg.wall_clock);
        if (!prepared) return std::unexpected(ep.name + ": " + prepared.error());
        if (!*prepared) return std::unexpected("system TUN unavailable for endpoint '" + ep.name + "'");
        slot->port = std::move(*prepared);
        order_.emplace_back(false, raw_slots_.size());
        raw_slots_.push_back(std::move(slot));
        return {};
    }

    auto EndpointSystemTunRuntime::start(std::shared_ptr<relay::Server> endpoint_server)
        -> std::expected<void, std::string> {
        for (auto& mesh : mesh_slots_) {
            if (auto r = mesh->start(endpoint_server); !r) { stop(); return r; }
        }
        for (auto& raw : raw_slots_) {
            if (auto r = raw->start(raw, endpoint_server); !r) { stop(); return r; }
        }
        return {};
    }

    auto EndpointSystemTunRuntime::request_network_change(platform::network::Change const& change) noexcept -> void {
        if (!change.current) return;
        for (auto const& slot : mesh_slots_)
            if (slot->svc) slot->svc->request_network_change(change.id);
        for (auto const& slot : raw_slots_) {
            std::lock_guard guard(slot->session_mu);
            if (slot->session) slot->session->network_change(change);
        }
    }

    auto EndpointSystemTunRuntime::endpoint_healthy(std::size_t index) const noexcept -> bool {
        if (index >= order_.size()) return false;
        auto [is_mesh, slot_idx] = order_[index];
        return is_mesh ? mesh_slots_[slot_idx]->healthy()
                     : (raw_slots_[slot_idx]->ok.load(std::memory_order_acquire) &&
                        raw_slots_[slot_idx]->tun_ok.load(std::memory_order_acquire) &&
                        raw_slots_[slot_idx]->all_drained.load(std::memory_order_acquire));
    }
    auto EndpointSystemTunRuntime::endpoint_status(std::string_view name) const
        -> std::optional<EndpointSystemTunStatus> {
        for (auto const& mesh : mesh_slots_)
            if (mesh->name == name) return mesh->status();
        for (auto const& raw : raw_slots_)
            if (raw->name == name) return raw->status();
        return std::nullopt;
    }
    auto EndpointSystemTunRuntime::healthy() const noexcept -> bool {
        for (auto const& mesh : mesh_slots_) if (!mesh->healthy()) return false;
        for (auto const& raw : raw_slots_)
            if (!raw->ok.load(std::memory_order_acquire) || !raw->all_drained.load(std::memory_order_acquire)) return false;
        return true;
    }
    auto EndpointSystemTunRuntime::failure() const -> std::optional<std::string> {
        for (auto const& mesh : mesh_slots_) {
            if (!mesh->healthy()) {
                auto st = mesh->status();
                if (!st.detail.empty()) return st.detail;
                return (!mesh->all_drained || (mesh->svc && !mesh->svc->healthy() && !mesh->svc->drained()))
                    ? "Mesh system TUN failed to drain routes/interface"
                    : "Mesh system TUN failed";
            }
        }
        for (auto const& raw : raw_slots_) {
            bool const ok = raw->ok.load(std::memory_order_acquire);
            bool const d = raw->all_drained.load(std::memory_order_acquire);
            if (!ok || !d) {
                auto st = raw->status();
                if (!st.detail.empty()) return st.detail;
                return !d ? "system TUN endpoint failed to drain routes/interface"
                          : "system TUN endpoint failed";
            }
        }
        return std::nullopt;
    }
    auto EndpointSystemTunRuntime::drained() const noexcept -> bool {
        for (auto const& mesh : mesh_slots_) {
            if (mesh && !mesh->drained()) return false;
        }
        for (auto const& raw : raw_slots_) {
            if (!raw) continue;
            if (!raw->all_drained.load(std::memory_order_acquire)) return false;
            std::lock_guard lk(raw->tun_mu);
            if (raw->tun && !raw->tun->drained()) return false;
        }
        return true;
    }
    auto EndpointSystemTunRuntime::stop() noexcept -> void {
        for (auto& raw : raw_slots_ | std::views::reverse) if (raw) raw->stop();
        for (auto& mesh : mesh_slots_ | std::views::reverse) if (mesh) mesh->stop();
    }
}
