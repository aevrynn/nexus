module cli.tun_enabled;
import std;
import platform.network_state;
import config;
import relay;
import relay.dns_routing;
import cli.outbounds;
import cli.tun_host;
import cli.proxy_run_state;
import cli.masque_tun;
import cli.tun_redirect_config;
import platform.platform_defaults;

namespace cli::tun_enabled {
    Runtime::~Runtime() { stop(); }
    auto Runtime::resize(std::size_t count) -> void { entries_.resize(count); }

    auto Runtime::configure(std::size_t index, config::InboundConfig const& entry, config::Config const& config,
                            std::uint64_t config_generation) -> std::expected<void, std::string> {
        if (!entry.tun) return {};
        if (index >= entries_.size() || entries_[index]) return std::unexpected("invalid TUN slot");
        entries_[index].emplace(Entry{*entry.tun, nullptr});
        auto& redirect=entries_[index]->redirect;
        auto const& extra = entry.tun->extra;
        redirect.input_mark = extra.auto_redirect_input_mark.value_or(0);
        redirect.output_mark = extra.auto_redirect_output_mark.value_or(0);
        redirect.reset_mark = extra.auto_redirect_reset_mark.value_or(0);
        redirect.tproxy_mark = extra.auto_redirect_tproxy_mark.value_or(0);
        redirect.tproxy_port = extra.auto_redirect_tproxy_port.value_or(0);
        for (auto const& r : extra.include_uids)
            if (redirect.include_uid_count < redirect.include_uids.size())
                redirect.include_uids[redirect.include_uid_count++] = {r.min, r.max};
        for (auto user_id : extra.include_android_users) {
            if (redirect.include_uid_count < redirect.include_uids.size()) {
                std::uint32_t base = user_id * platform::kAndroidMultiUserUidRange;
                redirect.include_uids[redirect.include_uid_count++] = {base, base + platform::kAndroidMultiUserUidRange - 1u};
            }
        }
        for (auto const& r : extra.exclude_uids)
            if (redirect.exclude_uid_count < redirect.exclude_uids.size())
                redirect.exclude_uids[redirect.exclude_uid_count++] = {r.min, r.max};
        for (auto const& ifn : extra.include_interfaces) {
            if (redirect.include_if_count < redirect.include_interfaces.size())
                std::ranges::copy_n(ifn.data(), std::min<std::size_t>(ifn.size(), 15),
                    redirect.include_interfaces[redirect.include_if_count++].begin());
        }
        for (auto const& ifn : extra.exclude_interfaces) {
            if (redirect.exclude_if_count < redirect.exclude_interfaces.size())
                std::ranges::copy_n(ifn.data(), std::min<std::size_t>(ifn.size(), 15),
                    redirect.exclude_interfaces[redirect.exclude_if_count++].begin());
        }
        for (auto const& mac : extra.include_mac_addresses)
            if (redirect.include_mac_count < redirect.include_macs.size())
                redirect.include_macs[redirect.include_mac_count++] = mac;
        for (auto const& mac : extra.exclude_mac_addresses)
            if (redirect.exclude_mac_count < redirect.exclude_macs.size())
                redirect.exclude_macs[redirect.exclude_mac_count++] = mac;
        bool has_hijack_dns=config.ordered_tcp &&
            std::ranges::any_of(config.ordered_tcp->rules,[](auto const& rule) {
                return rule.action==config::OrderedTcpAction::hijack_dns;
            });
        if (entry.tun->strict_route && has_hijack_dns && config.dns)
            entries_[index]->config.dns_hijack_tcp=true;
        if (entry.tun->strict_route) {
            redirect.tcp_dns=entries_[index]->config.dns_hijack_tcp;
            redirect.udp_dns=config.ordered_tcp && config.ordered_tcp->udp && has_hijack_dns;
            if (config.dns && config.dns->fakeip) {
                auto const& fake=*config.dns->fakeip;
                if (entry.tun->inet4_address) {
                    auto& prefix=redirect.protected_destinations[redirect.protected_count++];
                    prefix.family=4;
                    prefix.prefix=static_cast<std::uint8_t>(std::countl_zero(fake.last^fake.first));
                    for (unsigned i=0;i<4;++i) prefix.bytes[i]=static_cast<std::uint8_t>(fake.first>>(24-8*i));
                }
                if (entry.tun->inet6_address && fake.ipv6) {
                    auto& prefix=redirect.protected_destinations[redirect.protected_count++];
                    prefix.family=6;
                    prefix.prefix=fake.ipv6->second;
                    std::ranges::copy(fake.ipv6->first,prefix.bytes.begin());
                }
            }
        }
        if (config.dns) entries_[index]->initial_dns = cli::build_relay_dns_routing(*config.dns, {}, config_generation);
        return {};
    }

    auto Runtime::start(std::size_t index, relay::Server& server) -> std::expected<std::string, std::string> {
        if (index >= entries_.size() || !entries_[index]) return std::unexpected("TUN inbound not configured");
        auto& e = *entries_[index];
        if (e.masque) return e.masque->start(server);
        if (e.device_adopted) return std::unexpected("TUN device-fd has already been adopted");
        auto tun_cfg = e.config;
        auto tun_redirect = e.redirect;
        auto global_bridge = platform::global_tun_bridge();
        auto fd_override = (!tun_cfg.extra.bridge_mode && !global_bridge && !tun_cfg.device_fd)
            ? platform::consume_external_tun_fd() : std::optional<platform::ExternalTunFdOverride>{};
        std::optional<int> env_tun_fd;
        if (!tun_cfg.extra.bridge_mode && !global_bridge && !fd_override) {
            auto env_res = receive_tun_fd_from_env_socket();
            if (!env_res) { failure_ = env_res.error(); return std::unexpected(env_res.error()); }
            if (*env_res) {
                env_tun_fd = *env_res;
                tun_cfg.device_fd.reset();
                fd_override = platform::ExternalTunFdOverride{*env_tun_fd, true, true};
            }
        }
        if (tun_cfg.extra.bridge_mode || global_bridge || fd_override) {
            tun_cfg.interface_name.clear();
            tun_cfg.inet4_address.reset();
            tun_cfg.inet6_address.reset();
            tun_cfg.auto_route = false;
            tun_cfg.strict_route = false;
            tun_cfg.auto_redirect = false;
        }
        auto cfg_device_fd = tun_cfg.device_fd;
        e.host = std::make_unique<TunHost>(server, std::move(tun_cfg), tun_redirect, e.initial_dns,
                                          &cli::run_detail::notify_proxy_control_wakeup, logs_);
        auto started = [&]() -> std::expected<std::string, std::string> {
            if (e.config.extra.bridge_mode || global_bridge) {
                auto bridge = global_bridge ? std::move(global_bridge)
                    : std::make_shared<platform::ExternalTunBridge>(e.config.mtu);
                return e.host->start(std::move(bridge));
            }
            bool has_cfg_fd = cfg_device_fd.has_value();
            if (!has_cfg_fd && !fd_override) return e.host->start();
            int fd_num = has_cfg_fd ? cfg_device_fd->number : fd_override->fd;
            bool adopt = has_cfg_fd ? cfg_device_fd->adopt : fd_override->adopt;
            bool skip_ioctl = e.config.extra.device_fd_skip_ioctl || (fd_override && fd_override->skip_ioctl);
            auto device = packet::attach_platform_tun(fd_num, adopt, skip_ioctl);
            if (!device) {
                if (adopt && fd_override && fd_num >= 0) close_adopted_override_fd(fd_num);
                if (auto* system = std::get_if<std::error_code>(&device.error()))
                    return std::unexpected("failed attaching TUN device-fd: " + system->message());
                return std::unexpected("TUN device-fd must be a valid nonblocking read/write TUN");
            }
            e.device_adopted = adopt;
            return e.host->start(std::move(*device));
        }();
        if (!started) { failure_ = started.error(); e.host.reset(); return std::unexpected(started.error()); }
        return *started;
    }

    auto Runtime::configure_endpoint(config::NamedEndpoint const& ep, config::Config const& cfg)
        -> std::expected<void, std::string> {
        if (ep.kind != config::EndpointKind::masque_client || !ep.is_system()) return {};
        auto const& m = std::get<config::MasqueClientEndpoint>(ep.config);
        std::optional<std::string> lower_host;
        if (m.detour_index && *m.detour_index == 1)
            return std::unexpected("MASQUE system TUN endpoint cannot detour via block");
        if (m.detour && !m.detour->empty() && *m.detour != "direct" && (!m.detour_index || *m.detour_index < 2))
            return std::unexpected("MASQUE system TUN endpoint detour '" + *m.detour + "' could not be resolved");
        if (m.detour_index && *m.detour_index >= 2) {
            auto resolve_slot = [&](std::size_t target_idx, std::string& host_out,
                                    std::optional<std::size_t>& next_detour,
                                    std::string& reject_reason) -> bool {
                std::size_t base = 2;
                auto lookup = [&](auto const& list, auto get_host, auto get_detour) -> bool {
                    if (target_idx < base + list.size()) {
                        auto const& item = list[target_idx - base];
                        host_out = std::string(get_host(item));
                        next_detour = get_detour(item);
                        return true;
                    }
                    base += list.size();
                    return false;
                };
                if (lookup(cfg.vless_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }) ||
                    lookup(cfg.shadowsocks_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }) ||
                    lookup(cfg.trojan_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }) ||
                    lookup(cfg.anytls_outbounds, [](auto const& n) -> std::string_view { return n.config.connection.host; }, [](auto const& n) { return n.config.connection.detour_index; }) ||
                    lookup(cfg.hysteria2_outbounds, [](auto const& n) -> std::string_view { return n.config.connection.host; }, [](auto const& n) { return n.config.connection.detour_index; }) ||
                    lookup(cfg.snell_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }) ||
                    lookup(cfg.shadowtls_outbounds, [](auto const& n) -> std::string_view { return n.config.connection.host; }, [](auto const& n) { return n.config.connection.detour_index; }) ||
                    lookup(cfg.tuic_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }) ||
                    lookup(cfg.masque_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }) ||
                    lookup(cfg.ssh_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }) ||
                    lookup(cfg.naive_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }) ||
                    lookup(cfg.tcp_proxy_outbounds, [](auto const& n) -> std::string_view { return n.config.host; }, [](auto const& n) { return n.config.detour_index; }))
                    return true;
                for (auto const& dep : cfg.endpoints) {
                    if (!dep.is_routable()) continue;
                    if (base == target_idx) {
                        next_detour = dep.detour_index();
                        if (dep.kind == config::EndpointKind::wireguard ||
                            dep.kind == config::EndpointKind::tailscale ||
                            dep.kind == config::EndpointKind::masque_client) {
                            reject_reason = "MASQUE system TUN endpoint cannot detour via " +
                                std::string(config::endpoint_kind_name(dep.kind)) +
                                " endpoint '" + dep.name + "' (physical transport peer unavailable)";
                            return true;
                        }
                        if ((dep.kind == config::EndpointKind::openvpn_client || dep.kind == config::EndpointKind::openconnect) &&
                            next_detour && *next_detour >= 2) {
                            reject_reason = "MASQUE system TUN endpoint cannot detour via chained VPN endpoint '" +
                                dep.name + "' (physical transport peer unavailable)";
                            return true;
                        }
                        host_out = std::visit([](auto const& c) -> std::string {
                            if constexpr (requires { c.host; }) return c.host;
                            else return {};
                        }, dep.config);
                        return true;
                    }
                    ++base;
                }
                return false;
            };
            std::size_t cur = *m.detour_index;
            for (int depth = 0; depth < 16; ++depth) {
                std::string hop_host, reject_reason;
                std::optional<std::size_t> next_detour;
                if (!resolve_slot(cur, hop_host, next_detour, reject_reason))
                    return std::unexpected("MASQUE system TUN endpoint detour index is invalid");
                if (!reject_reason.empty()) return std::unexpected(std::move(reject_reason));
                if (depth == 0 && !hop_host.empty()) lower_host = std::move(hop_host);
                if (!next_detour || *next_detour < 2) break;
                cur = *next_detour;
            }
            if (!lower_host || lower_host->empty())
                lower_host = m.detour.value_or(std::string("detour"));
        }
        endpoint_tuns_.push_back(std::make_unique<MasqueTunHost>(m, std::move(lower_host)));
        return {};
    }

    auto Runtime::start_endpoints(std::shared_ptr<relay::Server> accounting) -> std::expected<std::vector<std::string>, std::string> {
        std::vector<std::string> names;
        if (endpoint_tuns_.empty()) return names;
        if (!accounting) {
            auto created = relay::Server::create_routing_only();
            if (!created) return std::unexpected("cannot create MASQUE TUN endpoint accounting server");
            accounting = std::shared_ptr<relay::Server>(std::move(*created));
        }
        names.reserve(endpoint_tuns_.size());
        for (auto& host : endpoint_tuns_) {
            auto started = host->start(accounting);
            if (!started) {
                failure_ = started.error();
                stop();
                return std::unexpected(started.error());
            }
            names.push_back(std::move(*started));
        }
        return names;
    }

    auto Runtime::begin_drain() noexcept -> void {
        for (auto& e : entries_) if (e && e->host) e->host->begin_drain();
    }

    auto Runtime::drained() const noexcept -> bool {
        return std::ranges::all_of(entries_, [](auto const& e) {
            return !e || !e->host || e->host->drained();
        });
    }

    auto Runtime::request_memory_reclaim(std::uint8_t level) noexcept -> void {
        for (auto& e : entries_) if (e && e->host) e->host->request_memory_reclaim(level);
    }

    auto Runtime::request_network_change(std::shared_ptr<platform::network::Snapshot const> const& previous,
        std::shared_ptr<platform::network::Snapshot const> const& current) noexcept -> void {
        for (auto& e : entries_) if (e && e->host) e->host->request_network_change(previous, current);
    }

    auto Runtime::queue_outbound_probe(std::size_t index,std::shared_ptr<relay::OutboundProbe> probe) -> bool {
        return index<entries_.size() && entries_[index] && entries_[index]->host &&
            entries_[index]->host->queue_outbound_probe(std::move(probe));
    }

    auto Runtime::endpoint_healthy(std::size_t idx) const noexcept -> bool {
        return idx < endpoint_tuns_.size() && endpoint_tuns_[idx] && endpoint_tuns_[idx]->healthy();
    }

    auto Runtime::endpoint_device_name(std::size_t idx) const -> std::string {
        return idx < endpoint_tuns_.size() && endpoint_tuns_[idx] ? endpoint_tuns_[idx]->device_name() : std::string{};
    }

    auto Runtime::healthy() const noexcept -> bool {
        bool inbounds_ok = std::ranges::all_of(entries_, [](auto const& e) {
            if (!e) return true;
            if (e->masque) return e->masque->healthy();
            return !e->host || e->host->healthy();
        });
        bool eps_ok = std::ranges::all_of(endpoint_tuns_, [](auto const& h) { return !h || h->healthy(); });
        return inbounds_ok && eps_ok;
    }

    auto Runtime::failure() const -> std::optional<std::string> {
        for (auto const& e : entries_) if (e) {
            if (e->masque) if (auto err = e->masque->failure()) return err;
            if (e->host) if (auto err = e->host->failure()) return err;
        }
        for (auto const& h : endpoint_tuns_) if (h) {
            if (auto err = h->failure()) return err;
        }
        return failure_;
    }

    auto Runtime::stop() noexcept -> void {
        for (auto& h : endpoint_tuns_) if (h) h->stop();
        for (auto& e : entries_) if (e) {
            if (e->masque) e->masque->stop();
            if (e->host) e->host->stop();
        }
    }
}
