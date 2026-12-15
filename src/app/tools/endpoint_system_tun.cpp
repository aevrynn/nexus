// Unified cross-platform system TUN runtime bridging RawL3Session and Tailscale SystemService.
module cli.endpoint_system_tun;
import std;
import config;
import packet.endpoint_tun;
import relay;
import cli.tailscale_outbound;

namespace cli {
    namespace endpoint_tun_detail {
        auto to_tun_config(relay::endpoints::RawIpNetworkSpec const& spec) -> packet::EndpointTunConfig {
            return {
                .interface_name = spec.interface_name,
                .mtu = spec.mtu,
                .addresses = spec.addresses,
                .include_routes = spec.include_routes,
                .exclude_routes = spec.exclude_routes,
                .auto_route = spec.auto_route,
            };
        }

        struct RawSlot : std::enable_shared_from_this<RawSlot> {
            std::string name;
            std::string configured_iface;
            std::optional<std::size_t> detour_index;
            std::variant<std::monostate, config::WireGuardEndpoint, config::OpenVpnClientEndpoint,
                         config::OpenConnectEndpoint> cfg;
            std::uint64_t config_generation = 0;

            std::mutex session_mu;
            relay::endpoints::RawL3Session session;
            mutable std::mutex tun_mu;
            packet::EndpointTunPort tun;
            std::optional<packet::EndpointTunConfig> last_tun_cfg;
            std::jthread reader;
            std::mutex reader_join_mu;
            std::atomic_bool reader_alive{false};
            std::atomic_bool reader_failed{false};
            mutable std::mutex status_mu;
            std::string live_iface;
            std::string detail;
            std::string tun_error;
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
                tun_ok.store(false, std::memory_order_release);
                ok.store(false, std::memory_order_release);
                ready.store(false, std::memory_order_release);
                std::lock_guard lk(status_mu);
                tun_error = msg;
                detail = std::move(msg);
            }

            auto launch_reader_locked(std::shared_ptr<RawSlot> self) -> void {
                if (reader.joinable() || stopping.load(std::memory_order_acquire)) return;
                reader_failed.store(false, std::memory_order_release);
                reader_alive.store(true, std::memory_order_release);
                try {
                    reader = std::jthread([self = std::move(self)](std::stop_token st) noexcept {
                        struct AliveGuard {
                            RawSlot& slot;
                            ~AliveGuard() {
                                std::lock_guard lk(slot.tun_mu);
                                slot.reader_alive.store(false, std::memory_order_release);
                            }
                        } alive_guard{*self};
                        auto fail_reader = [&](std::string msg) {
                            std::lock_guard lk(self->tun_mu);
                            if (!st.stop_requested() && !self->stopping.load(std::memory_order_acquire)) {
                                self->reader_failed.store(true, std::memory_order_release);
                                self->set_error(std::move(msg));
                            }
                        };
                        try {
                            std::vector<std::uint8_t> scratch(65536);
                        while (!st.stop_requested() && !self->stopping.load(std::memory_order_acquire)) {
                            packet::EndpointTunPort* port = nullptr;
                            {
                                std::lock_guard lk(self->tun_mu);
                                port = self->tun ? &self->tun : nullptr;
                            }
                            if (!port) break;
                            auto wr = (*port)->wait_readable(std::chrono::milliseconds(50));
                            if (wr == packet::EndpointTunWaitResult::timeout) continue;
                            if (wr == packet::EndpointTunWaitResult::woken) {
                                if (st.stop_requested() || self->stopping.load(std::memory_order_acquire)) break;
                                continue;
                            }
                            if (wr == packet::EndpointTunWaitResult::error) {
                                fail_reader("system TUN wait error");
                                break;
                            }
                            while (!st.stop_requested() && !self->stopping.load(std::memory_order_acquire)) {
                                std::expected<std::optional<std::size_t>, std::error_code> rd;
                                {
                                    std::lock_guard lk(self->tun_mu);
                                    if (!self->tun || self->stopping.load(std::memory_order_acquire)) return;
                                    rd = self->tun->read_packet(scratch);
                                }
                                if (!rd) {
                                    auto ec = rd.error();
                                    if (ec == std::errc::operation_would_block || ec == std::errc::resource_unavailable_try_again ||
                                        ec == std::errc::interrupted || ec == std::errc::no_buffer_space ||
                                        ec == std::errc::not_enough_memory)
                                        break;
                                    fail_reader("system TUN read failed: " + ec.message());
                                    return;
                                }
                                if (!*rd) break;
                                auto pkt = std::span<std::uint8_t const>(scratch.data(), **rd);
                                std::lock_guard slk(self->session_mu);
                                if (self->session) (void)self->session->send_ip(pkt);
                            }
                        }
                        } catch (std::exception const& ex) {
                            fail_reader(std::string("system TUN reader error: ") + ex.what());
                        } catch (...) {
                            fail_reader("system TUN reader unknown failure");
                        }
                    });
                } catch (...) {
                    reader_alive.store(false, std::memory_order_release);
                    throw;
                }
            }

            auto on_network(std::shared_ptr<RawSlot> const& self,
                            relay::endpoints::RawIpNetworkSpec const& spec) -> void {
                if (stopping.load(std::memory_order_acquire)) return;
                auto tun_cfg = to_tun_config(spec);
                std::unique_lock lk(tun_mu);
                if (stopping.load(std::memory_order_acquire)) return;
                if (!tun) {
                    bool open_drained = true;
                    auto opened = packet::EndpointSystemTunDevice::open(tun_cfg, &open_drained);
                    if (!opened) {
                        if (!open_drained) all_drained.store(false, std::memory_order_release);
                        set_tun_error(opened.error());
                        return;
                    }
                    tun = std::move(*opened);
                    last_tun_cfg = tun_cfg;
                    {
                        std::lock_guard slk(status_mu);
                        live_iface = std::string(tun->device_name());
                        tun_error.clear();
                        detail.clear();
                    }
                    tun_ok.store(true, std::memory_order_release);
                    ready.store(true, std::memory_order_release);
                    ok.store(true, std::memory_order_release);
                    launch_reader_locked(self);
                    return;
                }
                if (auto rec = tun->reconfigure(tun_cfg); !rec) {
                    set_tun_error(rec.error());
                    return;
                }
                if (!tun->healthy()) {
                    set_tun_error("system TUN backend unhealthy");
                    return;
                }
                last_tun_cfg = tun_cfg;
                if (!reader_alive.load(std::memory_order_acquire) ||
                    reader_failed.load(std::memory_order_acquire) || !reader.joinable()) {
                    lk.unlock();
                    {
                        std::lock_guard jlk(reader_join_mu);
                        std::jthread dead;
                        { std::lock_guard tlk(tun_mu); if (reader.joinable()) { reader.request_stop(); if (tun) tun->wake(); dead = std::move(reader); } }
                        if (dead.joinable()) dead.join();
                    }
                    lk.lock();
                    if (stopping.load(std::memory_order_acquire) || !tun || !tun->healthy()) return;
                    launch_reader_locked(self);
                }
                {
                    std::lock_guard slk(status_mu);
                    live_iface = std::string(tun->device_name());
                    tun_error.clear();
                    detail.clear();
                }
                tun_ok.store(true, std::memory_order_release);
                ready.store(true, std::memory_order_release);
                ok.store(true, std::memory_order_release);
            }

            auto revoke_routes_on_reconnect() -> void {
                std::lock_guard lk(tun_mu);
                if (!tun || !last_tun_cfg) return;
                if (!last_tun_cfg->auto_route && last_tun_cfg->include_routes.empty()) return;
                auto stripped = *last_tun_cfg;
                stripped.auto_route = false;
                stripped.include_routes.clear();
                stripped.exclude_routes.clear();
                if (auto rec = tun->reconfigure(stripped); !rec) {
                    set_tun_error(rec.error());
                    return;
                }
                last_tun_cfg = std::move(stripped);
            }

            auto start(std::shared_ptr<RawSlot> const& self,
                       std::shared_ptr<relay::Server> const& ep_srv) -> std::expected<void, std::string> {
                stopping.store(false, std::memory_order_release);
                ok.store(true, std::memory_order_release);
                tun_ok.store(true, std::memory_order_release);
                ready.store(false, std::memory_order_release);
                all_drained.store(true, std::memory_order_release);
                {
                    std::lock_guard slk(status_mu);
                    detail.clear();
                    tun_error.clear();
                }
                std::weak_ptr<RawSlot> weak = self;
                relay::endpoints::RawL3Callbacks cbs{
                    .on_rx_ip = [weak](std::span<std::uint8_t const> pkt) {
                        auto s = weak.lock();
                        if (!s || s->stopping.load(std::memory_order_acquire)) return;
                        std::lock_guard lk(s->tun_mu);
                        if (s->tun) (void)s->tun->write_packet(pkt);
                    },
                    .on_network_update = [weak](relay::endpoints::RawIpNetworkSpec const& spec) {
                        if (auto s = weak.lock()) s->on_network(s, spec);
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
                            if (s->detail == "reconnecting" || !s->detail.empty()) s->detail.clear();
                            s->ok.store(true, std::memory_order_release);
                            return;
                        }
                        if (msg == "reconnecting") {
                            s->ready.store(false, std::memory_order_release);
                            s->revoke_routes_on_reconnect();
                            if (!s->tun_ok.load(std::memory_order_acquire)) return;
                            std::lock_guard slk(s->status_mu);
                            s->detail = "reconnecting";
                            return;
                        }
                        s->set_error(msg.empty() ? "system TUN session failed" : std::string(msg));
                    },
                };
                std::expected<relay::endpoints::RawL3Session, std::string> built =
                    std::unexpected("unsupported raw L3 endpoint");
                if (auto const* wg = std::get_if<config::WireGuardEndpoint>(&cfg))
                    built = relay::endpoints::make_wireguard_raw_l3(*wg, std::move(cbs));
                else if (auto const* ov = std::get_if<config::OpenVpnClientEndpoint>(&cfg))
                    built = relay::endpoints::make_openvpn_raw_l3(*ov, std::numeric_limits<std::uint64_t>::max(), std::move(cbs));
                else if (auto const* oc = std::get_if<config::OpenConnectEndpoint>(&cfg))
                    built = relay::endpoints::make_openconnect_raw_l3(*oc, std::numeric_limits<std::uint64_t>::max(), std::move(cbs));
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
                {
                    std::lock_guard jlk(reader_join_mu);
                    std::jthread reader_doomed;
                    {
                        std::lock_guard lk(tun_mu);
                        if (reader.joinable()) reader.request_stop();
                        if (tun) tun->wake();
                        reader_doomed = std::move(reader);
                    }
                    if (reader_doomed.joinable()) reader_doomed.join();
                }
                relay::endpoints::RawL3Session s_doomed;
                {
                    std::lock_guard slk(session_mu);
                    s_doomed = std::move(session);
                }
                if (s_doomed) {
                    s_doomed->stop();
                    if (!s_doomed->drained()) all_drained.store(false, std::memory_order_release);
                }
                packet::EndpointTunPort t_doomed;
                {
                    std::lock_guard lk(tun_mu);
                    t_doomed = std::move(tun);
                }
                if (t_doomed) {
                    t_doomed->close();
                    if (!t_doomed->drained()) all_drained.store(false, std::memory_order_release);
                }
                ready.store(false, std::memory_order_release);
            }

            auto status() const -> EndpointSystemTunStatus {
                std::lock_guard lk(status_mu);
                bool const healthy = ok.load(std::memory_order_acquire) &&
                                     ready.load(std::memory_order_acquire) &&
                                     all_drained.load(std::memory_order_acquire);
                std::string msg = detail;
                if (healthy == false && ok.load(std::memory_order_acquire) && msg.empty())
                    msg = "connecting";
                return {
                    .healthy = healthy,
                    .interface_name = live_iface.empty() ? configured_iface : live_iface,
                    .detail = std::move(msg),
                };
            }
        };

        struct TsSlot {
            std::string name;
            std::string configured_iface;
            config::TailscaleEndpoint cfg;
            std::optional<config::DnsRouting> dns;
            std::uint64_t config_generation = 0;
            tailscale_outbound::SystemService svc;
            bool all_drained = true;

            auto start(std::shared_ptr<relay::Server> const& endpoint_server) -> std::expected<void, std::string> {
                all_drained = true;
                auto built = tailscale_outbound::make_system_service(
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
    using endpoint_tun_detail::TsSlot;

    EndpointSystemTunRuntime::EndpointSystemTunRuntime() = default;
    EndpointSystemTunRuntime::~EndpointSystemTunRuntime() { stop(); }
    EndpointSystemTunRuntime::EndpointSystemTunRuntime(EndpointSystemTunRuntime&& other) noexcept
        : raw_slots_(std::move(other.raw_slots_)), ts_slots_(std::move(other.ts_slots_)),
          order_(std::move(other.order_)), draining_(std::exchange(other.draining_, false)) {}
    auto EndpointSystemTunRuntime::operator=(EndpointSystemTunRuntime&& other) noexcept
        -> EndpointSystemTunRuntime& {
        if (this != &other) {
            stop();
            raw_slots_ = std::move(other.raw_slots_);
            ts_slots_ = std::move(other.ts_slots_);
            order_ = std::move(other.order_);
            draining_ = std::exchange(other.draining_, false);
        }
        return *this;
    }

    auto EndpointSystemTunRuntime::configure_endpoint(config::NamedEndpoint const& ep, config::Config const& cfg,
                                                      std::uint64_t config_generation)
        -> std::expected<void, std::string> {
        if (!ep.is_system()) return std::unexpected("endpoint '" + ep.name + "' is not configured with system=#true");
        if (ep.kind == config::EndpointKind::tailscale) {
            auto slot = std::make_unique<TsSlot>();
            slot->name = ep.name;
            slot->configured_iface = ep.l3().interface_name;
            slot->cfg = std::get<config::TailscaleEndpoint>(ep.config);
            slot->dns = cfg.dns;
            slot->config_generation = config_generation;
            order_.emplace_back(true, ts_slots_.size());
            ts_slots_.push_back(std::move(slot));
            return {};
        }
        auto slot = std::make_shared<RawSlot>();
        slot->name = ep.name;
        slot->configured_iface = ep.l3().interface_name;
        slot->detour_index = ep.detour_index();
        slot->config_generation = config_generation;
        if (ep.kind == config::EndpointKind::wireguard)
            slot->cfg = std::get<config::WireGuardEndpoint>(ep.config);
        else if (ep.kind == config::EndpointKind::openvpn_client)
            slot->cfg = std::get<config::OpenVpnClientEndpoint>(ep.config);
        else if (ep.kind == config::EndpointKind::openconnect)
            slot->cfg = std::get<config::OpenConnectEndpoint>(ep.config);
        else
            return std::unexpected("unsupported endpoint kind in EndpointSystemTunRuntime");
        order_.emplace_back(false, raw_slots_.size());
        raw_slots_.push_back(std::move(slot));
        return {};
    }

    auto EndpointSystemTunRuntime::start(std::shared_ptr<relay::Server> endpoint_server)
        -> std::expected<void, std::string> {
        for (auto& ts : ts_slots_) {
            if (auto r = ts->start(endpoint_server); !r) { stop(); return r; }
        }
        for (auto& raw : raw_slots_) {
            if (auto r = raw->start(raw, endpoint_server); !r) { stop(); return r; }
        }
        return {};
    }

    auto EndpointSystemTunRuntime::has_endpoints() const noexcept -> bool {
        return !order_.empty();
    }
    auto EndpointSystemTunRuntime::endpoint_count() const noexcept -> std::size_t {
        return order_.size();
    }
    auto EndpointSystemTunRuntime::endpoint_healthy(std::size_t index) const noexcept -> bool {
        if (index >= order_.size()) return false;
        auto [is_ts, slot_idx] = order_[index];
        return is_ts ? ts_slots_[slot_idx]->healthy()
                     : (raw_slots_[slot_idx]->ok.load(std::memory_order_acquire) &&
                        raw_slots_[slot_idx]->all_drained.load(std::memory_order_acquire));
    }
    auto EndpointSystemTunRuntime::endpoint_status(std::string_view name) const
        -> std::optional<EndpointSystemTunStatus> {
        for (auto const& ts : ts_slots_)
            if (ts->name == name) return ts->status();
        for (auto const& raw : raw_slots_)
            if (raw->name == name) return raw->status();
        return std::nullopt;
    }
    auto EndpointSystemTunRuntime::healthy() const noexcept -> bool {
        for (auto const& ts : ts_slots_) if (!ts->healthy()) return false;
        for (auto const& raw : raw_slots_)
            if (!raw->ok.load(std::memory_order_acquire) || !raw->all_drained.load(std::memory_order_acquire)) return false;
        return true;
    }
    auto EndpointSystemTunRuntime::failure() const -> std::optional<std::string> {
        for (auto const& ts : ts_slots_) {
            if (!ts->healthy()) {
                auto st = ts->status();
                if (!st.detail.empty()) return st.detail;
                return (!ts->all_drained || (ts->svc && !ts->svc->healthy() && !ts->svc->drained()))
                    ? "Tailscale system TUN failed to drain routes/interface"
                    : "Tailscale system TUN failed";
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
    auto EndpointSystemTunRuntime::begin_drain() noexcept -> void {
        draining_ = true;
        stop();
    }
    auto EndpointSystemTunRuntime::drained() const noexcept -> bool {
        for (auto const& ts : ts_slots_) {
            if (ts && !ts->drained()) return false;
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
        for (auto& raw : raw_slots_) if (raw) raw->stop();
        for (auto& ts : ts_slots_) if (ts) ts->stop();
    }
}
