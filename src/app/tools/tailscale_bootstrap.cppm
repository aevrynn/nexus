// Async DNS bootstrap, TLS profile construction, and STUN RTT probing for Tailscale endpoints.
export module cli.tailscale_bootstrap;
import std;
import capy;
import corosio;
import crypto;
import cli.tailscale_endpoint;
import dns.corosio_local;
import dns.local_config;
import encoding.hex;
import net.udp_socket;
import platform.ip_address;
import platform.os_fs;
import platform.socket_options;
import relay;
import rulefile;
import tailscale.derp_selector;
import tailscale.stun;
import tls.connector;
import tls.profiles;

export namespace cli::tailscale_endpoint::bootstrap_detail {
    namespace io = ::corosio;
    namespace capy = ::capy;
    using Clock = std::chrono::steady_clock;

    inline auto to_corosio_endpoint(net::UdpEndpoint const& value) -> io::endpoint {
        if (value.family == 6) return {io::ipv6_address(value.address), value.port};
        io::ipv4_address::bytes_type bytes{};
        std::copy_n(value.address.begin(), bytes.size(), bytes.begin());
        return {io::ipv4_address(bytes), value.port};
    }

    inline auto from_corosio_endpoint(io::endpoint const& ep) noexcept -> net::UdpEndpoint {
        net::UdpEndpoint out{};
        auto const addr = ep.address();
        if (addr.is_v4()) {
            out.family = 4;
            auto b = addr.to_v4().to_bytes();
            std::ranges::copy(b, out.address.begin());
        } else {
            out.family = 6;
            out.address = addr.to_v6().to_bytes();
        }
        out.port = ep.port();
        return out;
    }

    inline auto ip_to_corosio_endpoint(platform::IpAddress const& ip, std::uint16_t port) -> io::endpoint {
        if (ip.size == 16) return {io::ipv6_address(ip.bytes), port};
        io::ipv4_address::bytes_type bytes{};
        std::copy_n(ip.bytes.begin(), bytes.size(), bytes.begin());
        return {io::ipv4_address(bytes), port};
    }

    inline auto parse_sha256_pin(std::string_view text) noexcept -> std::optional<std::array<std::uint8_t, 32>> {
        if (text.starts_with("sha256-raw:")) text.remove_prefix(11);
        else if (text.starts_with("sha256:")) text.remove_prefix(7);
        if (text.size() != 64) return std::nullopt;
        std::array<std::uint8_t, 32> out{};
        for (auto& byte : out) {
            unsigned v = 0;
            auto [end, ec] = std::from_chars(text.data(), text.data() + 2, v, 16);
            if (ec != std::errc{} || end != text.data() + 2) return std::nullopt;
            byte = static_cast<std::uint8_t>(v);
            text.remove_prefix(2);
        }
        return out;
    }

    struct BootstrapRoutingGuard {
        std::shared_ptr<std::atomic_bool> alive;
        std::shared_ptr<relay::Server> routing_server;
        Config* owner = nullptr;
        ~BootstrapRoutingGuard() { stop(); }
        auto detour_server() const noexcept -> relay::Server* { return routing_server.get(); }
        auto stop() noexcept -> void {
            if (alive) alive->store(false, std::memory_order_release);
            if (owner) {
                owner->bootstrap_dns.reset(); owner->bootstrap_relay_server.reset();
                owner->detour_relay_server.reset(); owner->detour_relay_slot.reset(); owner = nullptr;
            }
            if (routing_server) { routing_server->stop(); routing_server.reset(); }
        }
        auto init(Config& cfg, io::io_context& ctx, std::stop_token const& stop_tok = {}) -> bool {
            stop();
            owner = &cfg;
            bool const need_bootstrap = !cfg.bootstrap_dns && cfg.bootstrap_relay_server && cfg.bootstrap_relay_index;
            bool const need_detour = cfg.detour_index && *cfg.detour_index >= 2 && (cfg.detour_relay_server || cfg.detour_relay_slot);
            if (!need_bootstrap && !need_detour) return true;
            auto fail_closed = [&] {
                if (need_bootstrap) {
                    cfg.bootstrap_dns = std::make_shared<BootstrapLookupFn>(
                        [](io::io_context&, std::string_view, std::uint16_t, Clock::time_point)
                            -> capy::task<std::expected<std::vector<io::endpoint>, int>> { co_return std::unexpected(1); });
                }
                return false;
            };
            auto created = relay::Server::create_shared(ctx);
            if (!created) return fail_closed();
            if (auto src = cfg.bootstrap_relay_server ? cfg.bootstrap_relay_server : cfg.detour_relay_server) {
                (*created)->inherit_routing(*src, 0, 1, std::nullopt, true);
            } else if (cfg.detour_relay_slot) {
                auto shared = cfg.detour_relay_slot->wait(stop_tok);
                if (!shared || !(*created)->use_shared_outbounds(std::move(shared))) {
                    (*created)->stop();
                    return fail_closed();
                }
            }
            if (!(*created)->prepare_routing(1) || !(*created)->activate_context()) {
                (*created)->stop();
                return fail_closed();
            }
            routing_server = std::shared_ptr<relay::Server>(std::move(*created));
            if (need_bootstrap) {
                std::weak_ptr<relay::Server> weak_srv = routing_server;
                auto idx = *cfg.bootstrap_relay_index;
                alive = std::make_shared<std::atomic_bool>(true);
                cfg.bootstrap_dns = std::make_shared<BootstrapLookupFn>(
                    [weak_srv, idx, flag = alive](io::io_context&, std::string_view host, std::uint16_t port,
                        Clock::time_point deadline) -> capy::task<std::expected<std::vector<io::endpoint>, int>> {
                        auto srv = weak_srv.lock();
                        if (!srv || !flag->load(std::memory_order_acquire)) co_return std::unexpected(1);
                        auto eps = co_await srv->resolve_bootstrap_host(idx, std::string(host), port, deadline);
                        if (!flag->load(std::memory_order_acquire) || !eps || eps->empty()) co_return std::unexpected(1);
                        co_return std::move(*eps);
                    });
            }
            return true;
        }
    };

    auto resolve_host_endpoints(
        io::io_context& context,
        std::string_view host,
        std::uint16_t port,
        std::optional<BootstrapDnsServer> const& bootstrap_server,
        std::shared_ptr<BootstrapLookupFn> const& custom_lookup,
        Clock::time_point deadline,
        bool const& stopped) -> capy::task<std::expected<std::vector<io::endpoint>, int>> {
        if (stopped || Clock::now() >= deadline || host.empty() || !port) co_return std::unexpected(1);
        if (auto ip = platform::parse_ip_address(host)) {
            co_return std::vector<io::endpoint>{ip_to_corosio_endpoint(*ip, port)};
        }
        if (custom_lookup && *custom_lookup) {
            co_return co_await (*custom_lookup)(context, host, port, deadline);
        }
        std::vector<io::endpoint> out;
        if (bootstrap_server) {
            io::endpoint srv = bootstrap_server->ipv6
                ? io::endpoint{io::ipv6_address(bootstrap_server->address), bootstrap_server->port}
                : [&] {
                      io::ipv4_address::bytes_type b{};
                      std::copy_n(bootstrap_server->address.begin(), 4, b.begin());
                      return io::endpoint{io::ipv4_address(b), bootstrap_server->port};
                  }();
            dns::detail::DirectLocalLookup lookup(context);
            auto res = co_await lookup.resolve(
                srv, bootstrap_server->tcp, dns::detail::AddressStrategy::prefer_ipv4, std::string(host), deadline);
            if ((!res || res->empty()) && !stopped && Clock::now() < deadline) {
                res = co_await lookup.resolve(
                    srv, bootstrap_server->tcp, dns::detail::AddressStrategy::ipv4_only, std::string(host), deadline);
            }
            lookup.finish();
            if (!res || res->empty() || stopped) co_return std::unexpected(1);
            out.reserve(res->size());
            for (auto const& addr : *res) {
                if (addr.size == 4) {
                    io::ipv4_address::bytes_type b{};
                    std::copy_n(addr.bytes.begin(), 4, b.begin());
                    out.emplace_back(io::ipv4_address(b), port);
                } else if (addr.size == 16) {
                    out.emplace_back(io::ipv6_address(addr.bytes), port);
                }
            }
            if (out.empty()) co_return std::unexpected(1);
            co_return out;
        }
        auto snap = dns::system_local_snapshots().acquire();
        if (!snap) co_return std::unexpected(1);
        dns::detail::DirectLocalLookup lookup(context);
        dns::detail::BasicLocalAddressResolver resolver(
            lookup, snap->config, snap->hosts, dns::detail::AddressStrategy::prefer_ipv4, 0, true);
        auto res = co_await resolver.resolve(std::string(host), deadline);
        if (!res || res->empty() || stopped) co_return std::unexpected(1);
        out.reserve(res->size());
        for (auto const& addr : *res) {
            if (addr.size == 4) {
                io::ipv4_address::bytes_type b{};
                std::copy_n(addr.bytes.begin(), 4, b.begin());
                out.emplace_back(io::ipv4_address(b), port);
            } else if (addr.size == 16) {
                out.emplace_back(io::ipv6_address(addr.bytes), port);
            }
        }
        if (out.empty()) co_return std::unexpected(1);
        co_return out;
    }

    struct DynamicResolver {
        io::io_context* context = nullptr;
        std::optional<io::endpoint> static_ep;
        std::string host;
        std::uint16_t port = 443;
        std::optional<BootstrapDnsServer> bootstrap_server;
        std::shared_ptr<BootstrapLookupFn> custom_lookup;
        functional::copyable_function<bool(std::vector<io::endpoint>&)> on_resolved;
        std::optional<io::endpoint> alternate_ep{};
        bool disable_ipv4 = false, disable_ipv6 = false;
        bool stopped = false;

        auto cancel() noexcept -> void { stopped = true; }

        auto operator()(Clock::time_point deadline) -> capy::task<std::expected<std::vector<io::endpoint>, int>> {
            if (stopped || Clock::now() >= deadline) co_return std::unexpected(1);
            if (static_ep) {
                std::vector<io::endpoint> v;
                v.reserve(alternate_ep ? 2 : 1);
                v.push_back(*static_ep);
                if (alternate_ep) v.push_back(*alternate_ep);
                if (on_resolved && (!on_resolved(v) || v.empty())) co_return std::unexpected(1);
                co_return v;
            }
            if (!context || (disable_ipv4 && disable_ipv6)) co_return std::unexpected(1);
            auto res = co_await resolve_host_endpoints(
                *context, host, port, bootstrap_server, custom_lookup, deadline, stopped);
            if (stopped) co_return std::unexpected(1);
            if (res && (disable_ipv4 || disable_ipv6)) {
                std::erase_if(*res, [&](auto const& ep) { return ep.is_v6() ? disable_ipv6 : disable_ipv4; });
                if (res->empty()) co_return std::unexpected(1);
            }
            if (res && on_resolved && (!on_resolved(*res) || res->empty())) co_return std::unexpected(1);
            co_return res;
        }
    };

    struct DetourLower {
        relay::Server& server;
        std::size_t outbound;
        DynamicResolver resolver;
        std::optional<relay::Session> session;
        bool attached = false;
        DetourLower(relay::Server& srv, std::size_t out, DynamicResolver res)
            : server(srv), outbound(out), resolver(std::move(res)) {}
        DetourLower(DetourLower const&) = delete;
        auto operator=(DetourLower const&) -> DetourLower& = delete;
        ~DetourLower() { cancel(); }
        struct Candidates { std::vector<io::endpoint> endpoints; std::size_t next = 0; bool resolved = false; };
        auto connect(Clock::time_point deadline, Candidates& c) -> capy::task<tls::detail::ConnectResult> {
            using Result = tls::detail::ConnectResult;
            if (!attached) {
                if (!resolver.context) co_return Result::failed;
                auto lease = server.acquire_session();
                if (!lease) co_return Result::failed;
                session.emplace(*resolver.context);
                server.attach_session(*session, std::move(*lease));
                attached = true;
            }
            if (!c.resolved) {
                c.resolved = true;
                auto eps = co_await resolver(deadline);
                if (!eps) co_return Clock::now() >= deadline ? Result::timeout : Result::failed;
                c.endpoints = std::move(*eps);
            }
            while (c.next < c.endpoints.size() && !resolver.stopped && !session->closed) {
                auto until = tls::detail::dial_deadline(deadline, c.endpoints.size() - c.next);
                switch (co_await server.open_stream(*session, outbound, c.endpoints[c.next++], until)) {
                case relay::PacketConnectResult::connected: co_return Result::connected;
                case relay::PacketConnectResult::retryable: break;
                case relay::PacketConnectResult::timeout:
                    if (until == deadline || Clock::now() >= deadline) co_return Result::timeout;
                    break;
                case relay::PacketConnectResult::failed: co_return Result::failed;
                }
            }
            co_return resolver.stopped || session->closed ? Result::failed : Result::retryable;
        }
        auto retry() noexcept -> bool {
            if (!session) return false;
            if (session->tunnel) session->tunnel->cancel();
            session->tunnel = {};
            return !session->closed;
        }
        auto cancel() noexcept -> void { resolver.cancel(); if (session) session->close(); }
        auto read(std::span<std::uint8_t> bytes) { return session->tunnel->read(bytes); }
        auto send(std::span<std::uint8_t const> bytes) { return session->tunnel->send(bytes); }
        auto close_output() { return session->tunnel->close_output(); }
    };

    using TailscaleConnector = tls::detail::UnifiedConnector<DynamicResolver, DetourLower, tls::ClientProfile>;

    inline auto build_derp_tls_profile(tailscale::derp_selector::DerpTarget const& target, std::string_view ca_file)
        -> std::expected<tls::ClientProfile, std::string> {
        constexpr std::array<std::string_view, 1> alpn{"http/1.1"};
        auto profile = tls::ClientProfile::load(target.tls_server_name, ca_file, 0x001d, false, alpn);
        if (!profile) return std::unexpected(profile.error());
        if (target.tls_cert_sha256) {
            auto pin = parse_sha256_pin(*target.tls_cert_sha256);
            if (!pin) return std::unexpected("invalid DERPMap CertName SHA-256 pin");
            profile->certificate_pins.push_back(*pin);
        }
        return profile;
    }

    inline auto make_derp_resolver(
        io::io_context& context,
        tailscale::derp_selector::DerpTarget const& target,
        std::optional<BootstrapDnsServer> const& bootstrap_server,
        std::shared_ptr<BootstrapLookupFn> const& custom_lookup) -> DynamicResolver {
        DynamicResolver r;
        r.context = &context;
        r.host = target.host_name;
        r.port = target.port;
        r.bootstrap_server = bootstrap_server;
        r.custom_lookup = custom_lookup;
        r.disable_ipv4 = target.ipv4_disabled;
        r.disable_ipv6 = target.ipv6_disabled;
        if (target.ipv4 && !target.ipv4_disabled) {
            if (auto ip = platform::parse_ip_address(*target.ipv4))
                r.static_ep = ip_to_corosio_endpoint(*ip, target.port);
        }
        if (target.ipv6 && !target.ipv6_disabled) {
            if (auto ip = platform::parse_ip_address(*target.ipv6))
                (r.static_ep ? r.alternate_ep : r.static_ep) = ip_to_corosio_endpoint(*ip, target.port);
        }
        return r;
    }

    auto probe_derp_stun(
        io::io_context& context,
        tailscale::derp_selector::DerpMapSelector& selector,
        std::span<tailscale::derp_selector::StunProbeTarget const> targets,
        std::optional<BootstrapDnsServer> const& bootstrap_server,
        std::shared_ptr<BootstrapLookupFn> const& custom_lookup,
        bool const& stopped,
        Clock::time_point deadline,
        functional::copyable_function<bool(io::endpoint const&)> on_endpoint = {}) -> capy::task<void> {
        for (auto const& t : targets) {
            auto const generation = t.generation;
            if (stopped || Clock::now() >= deadline || selector.generation() != generation) co_return;
            std::optional<io::endpoint> ep;
            if (t.ipv4) {
                if (auto ip = platform::parse_ip_address(*t.ipv4)) ep = ip_to_corosio_endpoint(*ip, t.stun_port);
            }
            if (!ep && t.ipv6) {
                if (auto ip = platform::parse_ip_address(*t.ipv6)) ep = ip_to_corosio_endpoint(*ip, t.stun_port);
            }
            if (!ep && !t.host_name.empty()) {
                auto resolved = co_await resolve_host_endpoints(
                    context, t.host_name, t.stun_port, bootstrap_server, custom_lookup,
                    std::min(deadline, Clock::now() + std::chrono::milliseconds(300)), stopped);
                if (resolved) {
                    for (auto const& candidate : *resolved) {
                        if (candidate.is_v6() ? t.ipv6_disabled : t.ipv4_disabled) continue;
                        ep = candidate;
                        break;
                    }
                }
            }
            if (stopped || selector.generation() != generation) co_return;
            if (!ep) continue;
            if (on_endpoint && !on_endpoint(*ep)) continue;
            tailscale::stun::Transaction tx{};
            if (!crypto::random_bytes(tx)) continue;
            auto req = tailscale::stun::encode_request(tx);
            io::udp_socket sock(context);
            if (sock.open(ep->address().family())) continue;
            auto probe_dl = std::min(deadline, Clock::now() + std::chrono::milliseconds(350));
            auto started = Clock::now();
            auto [sec, sent] = co_await io::timeout(sock.send_to(capy::const_buffer(req.data(), req.size()), *ep), probe_dl);
            if (sec || sent != req.size() || stopped) { sock.close(); continue; }
            std::array<std::uint8_t, 512> buf{};
            io::endpoint from;
            auto [rec, n] = co_await io::timeout(sock.recv_from(capy::mutable_buffer(buf.data(), buf.size()), from), probe_dl);
            sock.close();
            if (stopped || selector.generation() != generation) co_return;
            if (rec || !n || from != *ep) continue;
            auto parsed = tailscale::stun::parse_response(std::span(buf).first(n), tx);
            if (parsed) {
                auto rtt = std::chrono::duration_cast<std::chrono::microseconds>(Clock::now() - started);
                selector.record_probe_rtt(t.region_id, t.node_name, std::max(rtt, std::chrono::microseconds(1)), Clock::now(), generation);
            }
        }
    }

    inline auto userspace_config_fingerprint(Config const& cfg) -> std::string {
        if (cfg.detour_index && *cfg.detour_index >= 2) return {};
        auto ctx = crypto::DigestContext::create(crypto::Hash::sha256);
        if (!ctx) return {};
        auto feed_bytes = [&](std::span<std::uint8_t const> b) -> bool {
            std::array<std::uint8_t, 8> len_buf{};
            std::uint64_t n = b.size();
            for (int i = 0; i < 8; ++i) len_buf[i] = static_cast<std::uint8_t>(n >> (i * 8));
            return ctx->update(len_buf).has_value() && (b.empty() || ctx->update(b).has_value());
        };
        auto feed_str = [&](std::string_view s) -> bool {
            return feed_bytes({reinterpret_cast<std::uint8_t const*>(s.data()), s.size()});
        };
        auto feed_u64 = [&](std::uint64_t v) -> bool {
            std::array<std::uint8_t, 8> b{};
            for (int i = 0; i < 8; ++i) b[i] = static_cast<std::uint8_t>(v >> (i * 8));
            return ctx->update(b).has_value();
        };
        auto feed_i64 = [&](std::int64_t v) -> bool { return feed_u64(static_cast<std::uint64_t>(v)); };
        auto feed_ep = [&](net::UdpEndpoint const& ep) -> bool {
            return feed_u64(ep.family) && feed_bytes(ep.address) && feed_u64(ep.port);
        };
        auto feed_opt_ep = [&](std::optional<net::UdpEndpoint> const& ep) -> bool {
            return feed_u64(ep.has_value() ? 1u : 0u) && (!ep || feed_ep(*ep));
        };
        auto feed_relay = [&](RelayConfig const& r) -> bool {
            return feed_str(r.authority) && feed_str(r.server_name) && feed_str(r.ca_file) && feed_str(r.host) &&
                   feed_u64(r.port) && feed_opt_ep(r.server) &&
                   feed_u64(r.pin.has_value() ? 1u : 0u) && (!r.pin || feed_bytes(*r.pin)) && feed_u64(r.region);
        };
        auto feed_file = [&](std::string_view path) -> bool {
            if (path.empty()) return feed_u64(0);
            auto st = platform::stat_file(path, true);
            if (!feed_u64(1) || !feed_u64(st.exists ? 1u : 0u) || !feed_u64(st.is_regular ? 1u : 0u) ||
                !feed_u64(st.dev) || !feed_u64(st.ino) || !feed_u64(st.size) ||
                !feed_i64(st.mtime_sec) || !feed_i64(st.mtime_nsec) ||
                !feed_i64(st.ctime_sec) || !feed_i64(st.ctime_nsec))
                return false;
            auto content = rulefile::read_regular_file(path, 4u * 1024u * 1024u);
            if (!content) return feed_u64(0);
            struct Wipe { std::string& s; ~Wipe() { if (!s.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(s.data()), s.size()}); } } w{*content};
            return feed_u64(1) && feed_str(*content);
        };
        bool ok = feed_str(cfg.tag) && feed_str(cfg.name) && feed_str(cfg.interface) &&
                  feed_str(cfg.authority) && feed_str(cfg.server_name) && feed_str(cfg.ca_file) &&
                  feed_str(cfg.auth_key_file) && feed_str(cfg.state_dir) && feed_str(cfg.control_url) &&
                  feed_str(cfg.control_host) && feed_u64(cfg.control_port) && feed_opt_ep(cfg.control) &&
                  feed_ep(cfg.listen) &&
                  feed_u64(cfg.pin.has_value() ? 1u : 0u) && (!cfg.pin || feed_bytes(*cfg.pin)) &&
                  feed_u64(cfg.mtu) && feed_u64(cfg.system ? 1u : 0u) &&
                  feed_u64(cfg.ephemeral ? 1u : 0u) && feed_u64(cfg.accept_routes ? 1u : 0u) &&
                  feed_u64(cfg.discover_paths ? 1u : 0u) &&
                  feed_u64(cfg.allow_insecure_derp_for_tests ? 1u : 0u) &&
                  feed_str(cfg.exit_node_name) && feed_u64(cfg.exit_node_allow_lan_access ? 1u : 0u) &&
                  feed_u64(cfg.advertise_routes.size());
        for (auto const& r : cfg.advertise_routes) ok = ok && feed_str(r);
        ok = ok && feed_u64(cfg.exit_nodes.size());
        for (auto const& exit : cfg.exit_nodes) ok = ok && feed_str(exit);
        ok = ok && feed_opt_ep(cfg.stun_server) && feed_str(cfg.stun_host) && feed_u64(cfg.stun_port) &&
             feed_u64(cfg.relay.has_value() ? 1u : 0u) && (!cfg.relay || feed_relay(*cfg.relay)) &&
             feed_u64(cfg.relay_candidates.size());
        for (auto const& r : cfg.relay_candidates) ok = ok && feed_relay(r);
        ok = ok && feed_u64(cfg.bootstrap_server.has_value() ? 1u : 0u);
        if (cfg.bootstrap_server) {
            ok = ok && feed_bytes(cfg.bootstrap_server->address) &&
                 feed_u64(cfg.bootstrap_server->ipv6 ? 1u : 0u) &&
                 feed_u64(cfg.bootstrap_server->port) &&
                 feed_u64(cfg.bootstrap_server->tcp ? 1u : 0u);
        }
        ok = ok && feed_u64(static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(cfg.bootstrap_dns.get()))) &&
             feed_u64(cfg.bootstrap_relay_index.has_value() ? 1u : 0u) &&
             (!cfg.bootstrap_relay_index || feed_u64(*cfg.bootstrap_relay_index)) &&
             feed_u64(cfg.bootstrap_relay_server ? 1u : 0u) &&
             feed_file(cfg.auth_key_file) && feed_file(cfg.ca_file);
        if (cfg.relay) ok = ok && feed_file(cfg.relay->ca_file);
        for (auto const& r : cfg.relay_candidates) ok = ok && feed_file(r.ca_file);
        if (!ok) return {};
        auto sum = ctx->snapshot();
        if (!sum || sum->empty()) return {};
        return encoding::hex_encode(*sum);
    }
}
