module;
#include <csignal>
module cli.tailscale_endpoint;
import std;
import containers.inplace_vector;
import cli.tailscale_bootstrap;
import cli.tailscale_identity;
import cli.tailscale_mesh_link;
import cli.tailscale_pkt_wait;
import cli.tailscale_registry;
import cli.tailscale_relay_runner;
import crypto;
import http2.client_channel;
import memory.budget;
import tailscale.control;
import tailscale.control_application;
import tailscale.control_connection;
import tailscale.control_key_fetch;
import tailscale.control_messages;
import tailscale.wireguard_tun;
import tls.connector;
import tls.profiles;
import platform.ip_address;
import platform.platform_defaults;
import platform.socket_options;
import rulefile;
import relay;
import proxy.v4;
import capy;
import corosio;

namespace cli::tailscale_endpoint {
    namespace {
        namespace io = ::corosio;
        namespace capy = ::capy;
        namespace app = tailscale::control_application;
        namespace ckf = tailscale::control_key_fetch;
        namespace cm = tailscale::control_messages;
        namespace noise = tailscale::control;
        using Clock = app::Clock;
        using bootstrap_detail::DynamicResolver;
        using bootstrap_detail::to_corosio_endpoint;
        using runner_detail::Dns01WakeBridge;
        using runner_detail::MapSink;
        using runner_detail::PreparedRelay;
        using runner_detail::RelayState;
        using Connector = tls::detail::PhysicalConnector<DynamicResolver, tls::ClientProfile>;
        using Connection = tailscale::control_connection::Connection<Connector, 4>;
        using Device = tailscale::wireguard_tun::Device;

        auto parse_prefixes(std::span<std::string const> cidrs) -> std::vector<cm::Prefix> {
            std::vector<cm::Prefix> out;
            for (auto const& c : cidrs) {
                auto slash = c.find('/');
                if (slash == std::string::npos) continue;
                auto ip = platform::parse_ip_address(std::string_view(c).substr(0, slash));
                unsigned bits = 0; auto ps = std::string_view(c).substr(slash + 1);
                auto [end, ec] = std::from_chars(ps.data(), ps.data() + ps.size(), bits);
                if (!ip || ec != std::errc{} || end != ps.data() + ps.size() || bits > ip->size * 8u) continue;
                std::size_t full = bits / 8u, rem = bits % 8u;
                bool clean = rem == 0 || (ip->bytes[full] & static_cast<std::uint8_t>((1u << (8u - rem)) - 1u)) == 0;
                for (std::size_t i = full + (rem != 0 ? 1u : 0u); clean && i < ip->size; ++i) clean = ip->bytes[i] == 0;
                if (clean) out.push_back({ip->bytes, static_cast<std::uint8_t>(ip->size == 4 ? 4 : 6), static_cast<std::uint8_t>(bits)});
            }
            return out;
        }

        struct Runtime {
            Config config;
            tls::ClientProfile const& tls_profile;
            noise::MachinePrivate const& machine;
            noise::NodePublic node;
            std::optional<noise::ControlPublic> static_pin;
            ckf::ParsedControlUrl parsed_url;
            Device& device;
            std::string_view auth_key;
            net::UdpEndpoint bound;
            std::span<PreparedRelay const> relays;
            crypto::X25519Private const& node_identity;
            std::stop_token shutdown;
            UserspaceLink* userspace;
            std::shared_ptr<EndpointServices> services;
            io::io_context context;
            bootstrap_detail::BootstrapRoutingGuard bootstrap_guard_;
            Connection* active = nullptr;
            Connector* active_key_conn = nullptr;
            std::stop_source* active_wait_stop = nullptr;
            bool registered = false, done = false, fatal = false;
            int standalone_sig = 0;
            RelayState relay_state;
            std::shared_ptr<Dns01WakeBridge> dns01_bridge = std::make_shared<Dns01WakeBridge>();

            Runtime(Config const& cfg, tls::ClientProfile const& tls_prof, noise::MachinePrivate const& mach,
                    noise::NodePublic nd, std::optional<noise::ControlPublic> pin, ckf::ParsedControlUrl url,
                    Device& dev, std::string_view auth, net::UdpEndpoint bnd, std::span<PreparedRelay const> rel,
                    crypto::X25519Private const& nid, std::stop_token st, UserspaceLink* us,
                    std::shared_ptr<EndpointServices> svc)
                : config(cfg), tls_profile(tls_prof), machine(mach), node(nd), static_pin(pin),
                  parsed_url(std::move(url)), device(dev), auth_key(auth), bound(bnd), relays(rel),
                  node_identity(nid), shutdown(std::move(st)), userspace(us), services(std::move(svc)),
                  relay_state(config, device, context, relays, node_identity, services, fatal) {
                relay_state.userspace = (us != nullptr);
                if (!bootstrap_guard_.init(config, context)) fatal = true;
            }
            PktWaiter pkt_wait_;
            auto notify_pkt() noexcept -> void { pkt_wait_.notify(); }
            ~Runtime() {
                bootstrap_guard_.stop();
                if (services) {
                    services->set_control_connected(false); services->set_control_key_discovered(false);
                    services->fail_pending_set_dns(); services->attach_dns01_wake({});
                }
                if (dns01_bridge) dns01_bridge->close();
                if (userspace) userspace->set_wake(nullptr, nullptr);
                device.set_tun_wake(nullptr, nullptr);
                pkt_wait_.close();
            }
            auto stopping() const noexcept -> bool {
                return shutdown.stop_requested() ||
                    (!userspace && !shutdown.stop_possible() && standalone_sig != 0);
            }

            auto make_control_resolver() -> DynamicResolver {
                DynamicResolver r; r.context = &context;
                r.host = config.control_host.empty() ? parsed_url.host : config.control_host;
                r.port = config.control_port ? config.control_port : parsed_url.port;
                r.bootstrap_server = config.bootstrap_server; r.custom_lookup = config.bootstrap_dns;
                if (config.control) r.static_ep = to_corosio_endpoint(*config.control);
                r.on_resolved = [this](std::vector<io::endpoint>& eps) -> bool {
                    return runner_detail::protect_and_filter_endpoints(relay_state, eps);
                };
                return r;
            }
            auto advertised(std::optional<net::UdpEndpoint> mapping) const -> containers::inplace_vector<cm::Endpoint, 2> {
                auto routable = [](net::UdpEndpoint const& ep) noexcept {
                    std::size_t w = ep.family == 4 ? 4u : ep.family == 6 ? 16u : 0u;
                    return w != 0 && ep.port != 0 && std::ranges::any_of(std::span(ep.address).first(w), [](auto b) { return b != 0; });
                };
                containers::inplace_vector<cm::Endpoint, 2> endpoints;
                if (routable(bound)) endpoints.push_back({bound.address, bound.family, bound.port});
                if (mapping && routable(*mapping) && (!routable(bound) || *mapping != bound)) endpoints.push_back({mapping->address, mapping->family, mapping->port});
                return endpoints;
            }
            auto effective_authority() const noexcept -> std::string_view { return config.authority.empty() ? std::string_view(parsed_url.authority) : std::string_view(config.authority); }

            auto consume(Connection& connection, std::shared_ptr<memory::Budget> const& budget,
                         Clock::time_point deadline, std::uint64_t generation, bool& finished) -> capy::task<capy::results<>> {
                struct Done {
                    Runtime& r; bool& flag;
                    ~Done() { flag = true; if (r.relay_state.active_relay) r.relay_state.active_relay->cancel(); r.relay_state.wake_all(); if (r.dns01_bridge) r.dns01_bridge->event().set(); }
                } completion{*this, finished};
                auto* ch = connection.channel();
                if (!ch || stopping()) co_return capy::results<>{};
                MapSink sink{relay_state, bound.port, userspace, shutdown,
                             [](void const* c) noexcept { return static_cast<Runtime const*>(c)->stopping(); }, this};
                auto endpoints = advertised(device.mapping());
                auto adv = parse_prefixes(config.advertise_routes);
                app::Options options{effective_authority(), {node, auth_key, config.name, platform::host_os_name(), "Nexus", config.ephemeral, adv}, endpoints, generation};
                options.registered = &registered; options.disco = device.discovery_key(); options.on_registration_ctx = this;
                options.on_registration = [](void* c, cm::RegistrationState st, std::string_view url, std::string_view) {
                    auto* s = static_cast<Runtime*>(c); if (!s->services) return;
                    bool need = (st == cm::RegistrationState::pending || st == cm::RegistrationState::expired);
                    s->services->set_auth_state(need, need ? std::string(url) : std::string{});
                    if (need && !url.empty()) std::cerr << "Tailscale endpoint: interactive login required: " << url << "\n";
                };
                if (auto result = co_await app::run(*ch, options, sink, budget, deadline, [this]() noexcept { return stopping(); }); !result && !stopping()) {
                    if (result.error() == app::Error::register_denied) { std::cerr << "Tailscale endpoint: Control registration failed or was denied\n"; fatal = true; }
                    else if (result.error() == app::Error::map_policy) { std::cerr << "Tailscale endpoint: Control Map update could not be authorized\n"; fatal = true; }
                }
                co_return capy::results<>{};
            }

            auto packets(Connection& connection, bool& finished) -> capy::task<capy::results<>> {
                auto published = device.mapping();
                struct ClearWake {
                    UserspaceLink* link = nullptr; Device* dev = nullptr;
                    ~ClearWake() { if (link) link->set_wake(nullptr, nullptr); if (dev) dev->set_tun_wake(nullptr, nullptr); }
                } clear_wake{userspace, &device};
                pkt_wait_.init(context);
                device.set_tun_wake([](void* c) noexcept { static_cast<Runtime*>(c)->notify_pkt(); }, this);
                if (userspace) {
                    userspace->synchronize(device);
                    userspace->set_wake([](void* c) noexcept { static_cast<Runtime*>(c)->notify_pkt(); }, this);
                }
                while (!finished && !stopping()) {
                    if (!device.poll() || (!userspace && !runner_detail::sync_system_dns_tun_state(relay_state))) { if (!stopping()) fatal = true; connection.cancel(); break; }
                    runner_detail::sync_exit_node_relay_pin(relay_state);
                    if (userspace) userspace->synchronize(device);
                    if (auto mapping = device.mapping(); mapping != published) {
                        auto* ch = connection.channel();
                        if (!ch) break;
                        auto endpoints = advertised(mapping);
                        if (!co_await app::update_endpoints(*ch, effective_authority(), node, endpoints,
                                device.discovery_key(), Clock::now() + std::chrono::seconds(5), [this]() noexcept { return stopping(); })) {
                            connection.cancel(); break;
                        }
                        published = mapping;
                    }
                    auto wait_for = device.has_active_peers() ? std::chrono::milliseconds(50) : std::chrono::milliseconds(250);
                    auto [wfds, tgen] = device.watch_fds_with_gen();
                    if (!co_await pkt_wait_.wait(context, wfds, Clock::now() + wait_for, tgen)) break;
                }
                co_return capy::results<>{};
            }

            auto protect_control(Clock::time_point deadline) -> capy::task<bool> {
                if (!config.control) co_return true;
                if (!device.add_protected_endpoint(*config.control, false, false)) co_return false;
                if (userspace) co_return true;
                (void)runner_detail::sync_system_dns_tun_state(relay_state);
                auto const wait_until = std::min(deadline, Clock::now() + std::chrono::seconds(2));
                while (device.tun_sync_pending() && !stopping() && Clock::now() < wait_until)
                    (void)co_await io::delay(std::chrono::milliseconds(5));
                co_return !device.tun_sync_pending() && device.sync_tun_state() &&
                    runner_detail::sync_system_dns_tun_state(relay_state, true);
            }
            auto attempt(std::uint64_t generation) -> capy::task<> {
                struct Complete { Runtime& r; ~Complete() { r.active = nullptr; r.active_key_conn = nullptr; if (r.services) r.services->set_control_connected(false); r.done = true; r.context.stop(); } } complete{*this};
                auto deadline = Clock::now() + std::chrono::seconds(10); platform::TcpSocketOptions binding;
                if (!co_await protect_control(deadline)) co_return;
                std::optional<noise::ControlPublic> control_pin = static_pin;
                if (!control_pin) {
                    Connector key_conn(context, make_control_resolver(), tls_profile, binding);
                    struct ClearKey { Runtime& r; ~ClearKey() { r.active_key_conn = nullptr; } } clear_key{*this};
                    active_key_conn = &key_conn;
                    if (stopping()) co_return;
                    auto fetched = co_await ckf::fetch_control_key(key_conn, parsed_url, deadline);
                    if (!fetched || stopping()) co_return;
                    if (!machine.agree(fetched->public_key)) { std::cerr << "Tailscale endpoint: invalid control public key from /key\n"; fatal = true; co_return; }
                    control_pin = fetched->public_key; if (services) services->set_control_key_discovered(true);
                    if (!co_await protect_control(deadline)) co_return;
                }
                auto budget = std::make_shared<memory::Budget>(16u << 20);
                http2::ClientLimits limits; limits.shared_bytes = budget->limit();
                auto connection = std::make_unique<Connection>(machine, *control_pin, budget, 131072, context,
                    make_control_resolver(), tls_profile, binding);
                struct ClearActive { Runtime& r; ~ClearActive() { r.active = nullptr; } } clear{*this};
                active = connection.get();
                if (stopping()) co_return;
                std::vector<std::uint8_t> early(65536);
                if (!co_await connection->start(effective_authority(), early, deadline, limits, true)) co_return;
                if (services) services->set_control_connected(true);
                bool finished = false;
                auto stop_fn = [this]() noexcept { return stopping(); };
                (void)co_await capy::when_all(
                    connection->run(),
                    consume(*connection, budget, deadline, generation, finished),
                    packets(*connection, finished),
                    runner_detail::run_relay_loop(relay_state, finished, stop_fn),
                    runner_detail::run_relay_probe(relay_state, finished, stop_fn),
                    runner_detail::run_cert_dns_loop(*connection, context, effective_authority(), node, services,
                                                     dns01_bridge, finished, fatal, stop_fn));
                connection->cancel();
                if (!connection->drained()) fatal = true;
            }

            auto run() -> bool {
                auto cancel_all = [&]() noexcept {
                    if (active_key_conn) active_key_conn->cancel();
                    if (active) active->cancel();
                    if (active_wait_stop) active_wait_stop->request_stop();
                    if (relay_state.active_relay) relay_state.active_relay->cancel();
                    relay_state.wake_all(); dns01_bridge->event().set(); pkt_wait_.cancel();
                };
                std::atomic_bool stop_posted{false};
                std::stop_callback on_stop(shutdown, [&]() noexcept {
                    if (stop_posted.exchange(true, std::memory_order_acq_rel)) return;
                    pkt_wait_.cancel();
                    try { capy::post_work(context.get_executor(), [&cancel_all]() noexcept { cancel_all(); }); } catch (...) {}
                });
                bool const standalone = !userspace && !shutdown.stop_possible();
                std::stop_source sig_stop; bool sig_waiting = false;
                std::optional<io::signal_set> sig_set;
                struct SigGuard {
                    io::io_context& ctx; std::stop_source& stop; std::optional<io::signal_set>& sigs; bool& waiting;
                    ~SigGuard() {
                        stop.request_stop();
                        if (sigs) sigs->cancel();
                        while (waiting) { ctx.restart(); if (!ctx.run_one()) break; }
                    }
                } sig_guard{context, sig_stop, sig_set, sig_waiting};
                if (standalone) {
                    standalone_sig = 0;
                    sig_set.emplace(context);
                    (void)sig_set->add(SIGINT);
                    (void)sig_set->add(SIGTERM);
#ifdef SIGHUP
                    (void)sig_set->add(SIGHUP);
#endif
                    auto done_sig = [&]() noexcept { sig_waiting = false; };
                    capy::run_async(context.get_executor(), sig_stop.get_token(), done_sig, [done_sig](std::exception_ptr) noexcept { done_sig(); })(
                        [](Runtime& r, io::signal_set& s) -> capy::task<> {
                            auto [ec, signum] = co_await s.wait();
                            if (!ec && signum != 0) { r.standalone_sig = signum; r.context.stop(); }
                        }(*this, *sig_set));
                    sig_waiting = true;
                }
                auto drive_until = [&](bool const& flag, auto&& on_cancel) {
                    bool canceled = false;
                    while (!flag) { context.restart(); if (stopping() && !canceled) { canceled = true; on_cancel(); } context.run(); }
                };
                auto retry = std::chrono::milliseconds(250);
                for (std::uint64_t generation = 1; !fatal && generation && !stopping(); ++generation) {
                    done = false;
                    capy::run_async(context.get_executor(), []() noexcept {},
                        [this](std::exception_ptr) noexcept { fatal = true; done = true; context.stop(); })(attempt(generation));
                    drive_until(done, cancel_all);
                    device.revoke(); relay_state.synced_tun_ver = 0; if (services) services->revoke_state();
                    if (userspace) userspace->synchronize(device);
                    if (!fatal && !stopping()) {
                        bool waited = false; std::stop_source wait_stop;
                        struct ClearWait { Runtime& r; ~ClearWait() { r.active_wait_stop = nullptr; } } clear_wait{*this};
                        active_wait_stop = &wait_stop;
                        auto done_wait = [&]() noexcept { waited = true; context.stop(); };
                        capy::run_async(context.get_executor(), wait_stop.get_token(), done_wait, [done_wait](std::exception_ptr) noexcept { done_wait(); })(
                            [](Clock::duration d) -> capy::task<> { (void)co_await io::delay(d); }(retry));
                        drive_until(waited, [&] { wait_stop.request_stop(); });
                    }
                    retry = std::min(retry * 2, std::chrono::milliseconds(3000));
                }
                bool const drained_ok = userspace ? true : device.shutdown_tun();
                return !fatal && drained_ok && device.healthy();
            }
        };

        struct PreparedEndpoint {
            struct AuthSecret {
                std::string value;
                AuthSecret() = default; explicit AuthSecret(std::string v) noexcept : value(std::move(v)) {}
                AuthSecret(AuthSecret&&) noexcept = default; auto operator=(AuthSecret&&) noexcept -> AuthSecret& = default;
                ~AuthSecret() { if (!value.empty()) crypto::cleanse(std::span(reinterpret_cast<std::uint8_t*>(value.data()), value.size())); }
            };
            std::unique_ptr<Config> config;
            ckf::ParsedControlUrl parsed_url;
            AuthSecret auth;
            tls::ClientProfile tls_profile;
            std::vector<PreparedRelay> relays;
            std::optional<tailscale_identity::Keys> identity_lock;
            std::optional<noise::MachinePrivate> machine;
            std::optional<noise::NodePublic> public_node;
            std::optional<noise::ControlPublic> static_pin;
            std::optional<crypto::X25519Private> node_identity;
            std::unique_ptr<Device> device;
            net::UdpEndpoint bound{};
        };

        auto prepare_endpoint(Config config, bool check, bool userspace_mode)
            -> std::expected<PreparedEndpoint, std::string> {
            if (userspace_mode && config.system)
                return std::unexpected("system TUN mode is not supported by userspace Tailscale host");
            auto parsed_url = ckf::parse_control_url(config.control_url, config.control_url.starts_with("http://"));
            if (!parsed_url) return std::unexpected("invalid control-url");
            std::string auth;
            if (!config.auth_key_file.empty()) {
                auto loaded = rulefile::read_password_file(config.auth_key_file);
                if (!loaded) return std::unexpected(loaded.error());
                auth = std::move(*loaded);
                if (auth.empty() || auth.size() > 4096) return std::unexpected("invalid auth-key length");
            }
            constexpr std::array<std::string_view, 1> alpn{"http/1.1"};
            auto sni = config.server_name.empty() ? std::string_view(parsed_url->host) : std::string_view(config.server_name);
            auto tls_profile = tls::ClientProfile::load(sni, config.ca_file, 0x001d, false, alpn);
            if (!tls_profile) return std::unexpected(tls_profile.error());
            PreparedEndpoint out{};
            out.config = std::make_unique<Config>(std::move(config));
            out.parsed_url = std::move(*parsed_url);
            out.auth = PreparedEndpoint::AuthSecret(std::move(auth));
            out.tls_profile = std::move(*tls_profile);
            auto relay_options = out.config->relay ? std::span(&*out.config->relay, 1) : std::span<RelayConfig const>(out.config->relay_candidates);
            for (auto const& relay : relay_options) {
                auto rsni = relay.server_name.empty() ? std::string_view(relay.host) : std::string_view(relay.server_name);
                auto rca = relay.ca_file.empty() ? std::string_view(out.config->ca_file) : std::string_view(relay.ca_file);
                auto profile = tls::ClientProfile::load(rsni, rca, 0x001d, false, alpn);
                if (!profile) return std::unexpected(profile.error());
                out.relays.push_back({&relay, std::move(*profile)});
            }
            auto keys = tailscale_identity::load(out.config->state_dir, out.config->ephemeral, check);
            if (!keys) return std::unexpected(keys.error());
            if (out.config->pin) {
                auto parsed_pin = noise::ControlPublic::from_bytes(*out.config->pin);
                if (!parsed_pin) return std::unexpected("invalid control pin");
                out.static_pin = *parsed_pin;
            }
            if (check) return out;
            auto mach = noise::MachinePrivate::from_bytes(keys->machine.view()); keys->machine.clear();
            auto node_priv = noise::NodePrivate::from_bytes(keys->node.view());
            if (!mach || !node_priv) return std::unexpected("invalid identity keys");
            auto fail_err = [&](std::string_view msg) -> std::expected<PreparedEndpoint, std::string> { return std::unexpected(std::string(msg)); };
            out.machine.emplace(std::move(*mach));
            if (out.static_pin && !out.machine->agree(*out.static_pin)) return fail_err("invalid identity or control pin");
            auto pub_node = node_priv->public_key(); if (!pub_node) return fail_err("cannot derive node identity");
            out.public_node = *pub_node;
            auto nid = crypto::X25519Private::from_bytes(keys->node.view()); if (!nid) return fail_err("invalid DERP node key");
            out.node_identity.emplace(std::move(*nid));
            std::vector<net::UdpEndpoint> protected_endpoints{out.config->listen};
            if (out.config->bootstrap_server)
                protected_endpoints.push_back({static_cast<std::uint8_t>(out.config->bootstrap_server->ipv6 ? 6 : 4), out.config->bootstrap_server->address, out.config->bootstrap_server->port});
            if (out.config->control) protected_endpoints.push_back(*out.config->control);
            if (out.config->stun_server) protected_endpoints.push_back(*out.config->stun_server);
            for (auto const& relay : relay_options) {
                if (relay.pin && !out.node_identity->agree(*relay.pin)) return fail_err("invalid DERP server pin");
                if (relay.server) protected_endpoints.push_back(*relay.server);
            }
            auto adv = parse_prefixes(out.config->advertise_routes);
            tailscale::wireguard_tun::Options dev_opts{userspace_mode ? std::string_view{} : std::string_view(out.config->interface),
                out.config->listen, protected_endpoints, out.config->mtu, out.config->accept_routes, 0, out.config->discover_paths, out.config->stun_server};
            dev_opts.exit_node_name = out.config->exit_node_name; dev_opts.exit_node_allow_lan_access = out.config->exit_node_allow_lan_access; dev_opts.advertise_routes = adv;
            out.device = std::make_unique<Device>(keys->node.view(), dev_opts); keys->node.clear();
            out.identity_lock.emplace(std::move(*keys));
            if (!out.device->open()) return std::unexpected(std::format("cannot bind Tailscale UDP listener on port {}", out.config->listen.port));
            auto bound = out.device->local_endpoint(); if (!bound) return fail_err("cannot inspect UDP listener");
            out.bound = *bound; return out;
        }
        auto run_impl(Config const& config, bool check, std::stop_token stop, UserspaceLink* userspace,
                      std::shared_ptr<EndpointServices> services) -> int {
            auto reject = [](std::string_view reason) { std::cerr << "Tailscale endpoint: " << reason << '\n'; return 1; };
            auto prepared = prepare_endpoint(config, check, userspace != nullptr);
            if (!prepared) { if (services) services->mark_startup_failed(prepared.error()); return reject(prepared.error()); }
            if (check) { std::cout << "Tailscale endpoint configuration valid\n"; return 0; }
            EndpointRegistry::Registration local_reg;
            if (!services) {
                auto tag = config.tag.empty() ? config.name : config.tag;
                services = std::make_shared<EndpointServices>(tag, config.state_dir);
                local_reg = EndpointRegistry::instance().register_endpoint(tag, services, config.config_generation);
            }
            Runtime runtime{*prepared->config, prepared->tls_profile, *prepared->machine, *prepared->public_node,
                            prepared->static_pin, prepared->parsed_url, *prepared->device, prepared->auth.value,
                            prepared->bound, prepared->relays, *prepared->node_identity, stop, userspace, services};
            runtime.relay_state.selector.set_options({.allow_insecure_for_tests = config.allow_insecure_derp_for_tests});
            services->mark_startup_ready();
            if (!runtime.run()) return reject("control or data plane failed");
#ifdef SIGHUP
            if (!userspace && runtime.standalone_sig == SIGHUP) return reject("SIGHUP reload is unsupported");
#endif
            return 0;
        }
        class LiveSystemService final {
            std::optional<PreparedEndpoint> prepared_;
            std::shared_ptr<EndpointServices> services_;
            EndpointRegistry::Registration reg_;
            std::atomic_bool ok_{true};
            bool drained_ = true, stopped_ = false;
            mutable std::mutex err_mu_; std::string err_;
            std::jthread thread_;
        public:
            LiveSystemService(PreparedEndpoint p, std::shared_ptr<EndpointServices> s, EndpointRegistry::Registration r)
                : prepared_(std::move(p)), services_(std::move(s)), reg_(std::move(r)),
                  thread_([this](std::stop_token stop) {
                      auto fail_svc = [&](char const* msg) { std::lock_guard lk(err_mu_); err_ = msg; ok_.store(false, std::memory_order_release); };
                      try {
                          Runtime runtime{*prepared_->config, prepared_->tls_profile, *prepared_->machine, *prepared_->public_node, prepared_->static_pin, prepared_->parsed_url, *prepared_->device, prepared_->auth.value, prepared_->bound, prepared_->relays, *prepared_->node_identity, stop, nullptr, services_};
                          runtime.relay_state.selector.set_options({.allow_insecure_for_tests = prepared_->config->allow_insecure_derp_for_tests});
                          if (!runtime.run() && !stop.stop_requested()) fail_svc("Tailscale system TUN control or data plane failed");
                      } catch (...) { fail_svc("Tailscale system TUN worker threw exception"); }
                  }) {}
            ~LiveSystemService() { stop(); }
            auto healthy() const noexcept -> bool { return !stopped_ && ok_.load(std::memory_order_acquire) && (!prepared_ || !prepared_->device || prepared_->device->healthy()); }
            auto drained() const noexcept -> bool { return drained_ && (stopped_ || !prepared_ || !prepared_->device || prepared_->device->drained()); }
            auto device_name() const -> std::string { return (!stopped_ && prepared_ && prepared_->device) ? prepared_->device->device_name() : std::string{}; }
            auto failure() const -> std::optional<std::string> { if (stopped_) return std::nullopt; std::lock_guard lk(err_mu_); return err_.empty() ? std::nullopt : std::optional(err_); }
            auto stop() noexcept -> void {
                if (stopped_) return;
                stopped_ = true; thread_.request_stop(); if (thread_.joinable()) thread_.join();
                if (prepared_ && prepared_->device) drained_ = drained_ && prepared_->device->shutdown_tun();
                reg_.reset(); services_.reset(); prepared_.reset();
            }
        };
    }
    auto run(Config const& config, bool check, bool) -> int { return run_impl(config, check, {}, nullptr, {}); }

    auto make_userspace(Config config) -> relay::MeshLink {
        auto tag = config.tag.empty() ? config.name : config.tag;
        auto fp = config.config_generation != 0 ? bootstrap_detail::userspace_config_fingerprint(config) : std::string{};
        if (config.config_generation != 0 && !fp.empty()) {
            if (auto [reused, reused_svc] = LiveUserspaceTable::instance().find_reusable(tag, fp); reused && reused_svc) {
                auto alias_reg = EndpointRegistry::instance().alias_generation(tag, config.config_generation);
                if (alias_reg.generation() != 0 && alias_reg.services() == reused_svc)
                    return pro::make_proxy_shared<relay::MeshLinkFacade, AliasedOutboundLink>(std::move(reused), std::move(alias_reg));
            }
        }
        auto services = std::make_shared<EndpointServices>(tag, config.state_dir); services->expect_startup();
        auto reg = std::make_shared<EndpointRegistry::Registration>(EndpointRegistry::instance().register_endpoint(tag, services, config.config_generation));
        auto owned = std::make_shared<OutboundLink>([config = std::move(config), services, reg = std::move(reg)](std::stop_token stop, UserspaceLink& link) mutable {
            try { return run_impl(config, false, stop, &link, services); }
            catch (...) { services->mark_startup_failed("Tailscale endpoint worker threw during startup"); throw; }
        });
        if (config.config_generation != 0 && !fp.empty()) LiveUserspaceTable::instance().record(tag, std::move(fp), owned, services);
        return pro::make_proxy_shared<relay::MeshLinkFacade, AliasedOutboundLink>(std::move(owned));
    }
    auto make_system_service(Config config) -> std::expected<SystemService, std::string> {
        if (!config.system) return std::unexpected("Tailscale system service requires system = true");
        auto tag = config.tag.empty() ? config.name : config.tag;
        auto prepared = prepare_endpoint(config, false, false);
        if (!prepared) return std::unexpected(prepared.error());
        auto services = std::make_shared<EndpointServices>(tag, config.state_dir); services->set_system_mode(true);
        auto reg = EndpointRegistry::instance().register_endpoint(tag, services, config.config_generation);
        return SystemService(std::make_unique<LiveSystemService>(std::move(*prepared), std::move(services), std::move(reg)));
    }
}
