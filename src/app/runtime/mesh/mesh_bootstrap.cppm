// Transport-only bootstrap, detour and profile reuse for IP endpoint channels.
export module cli.mesh_bootstrap;
import std;
import capy;
import config.kdl_common;
import corosio;
import crypto;
import cli.mesh_endpoint;
import dns.corosio_local;
import dns.local_config;
import encoding.hex;
import functional;
import net.tcp_connect;
import net.udp_socket;
import platform.ip_address;
import platform.os_fs;
import platform.socket_options;
import relay;
import rulefile;
import tls.connector;
import tls.profiles;

export namespace cli::mesh_endpoint::bootstrap_detail {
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
            bool const need_detour = cfg.uses_detour() && (cfg.detour_relay_server || cfg.detour_relay_slot);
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

    struct DynamicResolver {
        io::io_context* context = nullptr;
        std::optional<io::endpoint> static_ep;
        std::string host;
        std::uint16_t port = 443;
        std::optional<BootstrapDnsServer> bootstrap_server;
        dns::detail::ProtectedQuery const* bootstrap_transport = nullptr;
        std::string_view protect_path;
        dns::detail::DirectLocalLookup* active_query = nullptr;
        std::shared_ptr<BootstrapLookupFn> custom_lookup;
        functional::copyable_function<capy::task<bool>(std::vector<io::endpoint>&, Clock::time_point)> on_resolved;
        std::optional<io::endpoint> alternate_ep{};
        bool disable_ipv4 = false, disable_ipv6 = false;
        bool stopped = false;

        auto cancel() noexcept -> void {
            stopped = true;
            if (active_query) active_query->cancel();
        }

        // Keep the large DNS query state out of numeric, custom and preselected
        // dials. Both DNS policies return the same address representation.
        auto lookup(Clock::time_point deadline) -> capy::task<std::optional<std::vector<io::endpoint>>> {
            platform::SocketBinding binding;
            if (!bootstrap_transport) binding.protect_path = protect_path;
            dns::detail::DirectLocalLookup query(*context, {}, std::move(binding));
            active_query = &query;
            struct Clear {
                DynamicResolver& owner;
                ~Clear() { owner.active_query = nullptr; }
            } clear{*this};
            using Strategy = dns::detail::AddressStrategy;
            auto strategy = disable_ipv4 ? Strategy::ipv6_only : disable_ipv6 ? Strategy::ipv4_only : Strategy::prefer_ipv4;
            std::expected<std::vector<dns::Address>, dns::detail::ResolveError> answer;
            if (bootstrap_transport) {
                answer = co_await query.resolve({}, false, strategy, host, deadline, bootstrap_transport);
            } else if (bootstrap_server) {
                auto const& server = *bootstrap_server;
                auto const destination = to_corosio_endpoint({
                    .family = static_cast<std::uint8_t>(server.ipv6 ? 6 : 4),
                    .address = server.address, .port = server.port});
                answer = co_await query.resolve(destination, server.tcp, strategy, host, deadline);
                if ((!answer || answer->empty()) && !stopped && strategy == Strategy::prefer_ipv4 && Clock::now() < deadline)
                    answer = co_await query.resolve(destination, server.tcp, Strategy::ipv4_only, host, deadline);
                query.finish();
            } else {
                auto snap = dns::system_local_snapshots().acquire();
                if (!snap) co_return std::nullopt;
                dns::detail::BasicLocalAddressResolver resolver(
                    query, snap->config, snap->hosts, strategy, 0, true);
                answer = co_await resolver.resolve(host, deadline);
            }
            if (!answer || answer->empty() || stopped) co_return std::nullopt;
            std::vector<io::endpoint> out;
            out.reserve(answer->size());
            for (auto const& addr : *answer) {
                if (addr.size == 4) {
                    io::ipv4_address::bytes_type bytes{};
                    std::copy_n(addr.bytes.begin(), bytes.size(), bytes.begin());
                    out.emplace_back(io::ipv4_address(bytes), port);
                } else if (addr.size == 16) out.emplace_back(io::ipv6_address(addr.bytes), port);
            }
            if (out.empty()) co_return std::nullopt;
            co_return out;
        }

        auto operator()(Clock::time_point deadline) -> capy::task<std::optional<std::vector<io::endpoint>>> {
            if (stopped || Clock::now() >= deadline) co_return std::nullopt;
            std::vector<io::endpoint> endpoints;
            if (static_ep) {
                endpoints.reserve(alternate_ep ? 2 : 1);
                endpoints.push_back(*static_ep);
                if (alternate_ep) endpoints.push_back(*alternate_ep);
            } else {
                if (!context || (disable_ipv4 && disable_ipv6) || host.empty() || !port) co_return std::nullopt;
                if (auto ip = platform::parse_ip_address(host)) {
                    endpoints.push_back(ip_to_corosio_endpoint(*ip, port));
                } else if (custom_lookup && *custom_lookup) {
                    auto result = co_await (*custom_lookup)(*context, host, port, deadline);
                    if (stopped || !result) co_return std::nullopt;
                    endpoints = std::move(*result);
                } else {
                    auto result = co_await lookup(deadline);
                    if (stopped || !result) co_return std::nullopt;
                    endpoints = std::move(*result);
                }
                if (disable_ipv4 || disable_ipv6) {
                    std::erase_if(endpoints, [&](auto const& ep) { return ep.is_v6() ? disable_ipv6 : disable_ipv4; });
                    if (endpoints.empty()) co_return std::nullopt;
                }
            }
            if (on_resolved && (!co_await on_resolved(endpoints, deadline) || stopped || endpoints.empty()))
                co_return std::nullopt;
            co_return endpoints;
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
        using Candidates = net::DialCandidates;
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

    using Connector = tls::detail::UnifiedConnector<DynamicResolver, DetourLower, tls::ClientProfile>;

    inline auto userspace_config_fingerprint(Config const& cfg) -> std::string {
        if (cfg.uses_detour()) return {};
        // The option text only identifies paths. A live link can be reused
        // across generations only if the files assigned to its factory match.
        std::vector<std::string_view> files;
        if (cfg.spec.structured_options) {
            if (!config::kdl::plugin_files(cfg.spec.structured_options, files)) return {};
            std::ranges::sort(files);
            files.erase(std::ranges::unique(files).begin(), files.end());
        }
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
        struct Wipe {
            std::string& text;
            ~Wipe() {
                if (!text.empty()) crypto::cleanse({reinterpret_cast<std::uint8_t*>(text.data()), text.size()});
            }
        };
        auto feed_file = [&](std::string_view path) -> bool {
            if (path.empty()) return feed_u64(0);
            bool assigned = std::ranges::binary_search(files, path);
            auto st = platform::stat_file(path, !assigned);
            if (!st.exists || !st.is_regular || !feed_u64(1) ||
                !feed_u64(st.dev) || !feed_u64(st.ino) || !feed_u64(st.size) ||
                !feed_i64(st.mtime_sec) || !feed_i64(st.mtime_nsec) ||
                !feed_i64(st.ctime_sec) || !feed_i64(st.ctime_nsec))
                return false;
            if (assigned) {
                // Match plugin::Options, including its file policy and the
                // erasing owner of the borrowed binary contents.
                auto content = rulefile::read_private_file(path);
                if (!content) return false;
                auto bytes = content->bytes();
                return feed_str({bytes.data(), bytes.size()});
            }
            auto content = rulefile::read_regular_file(path, 4u * 1024u * 1024u);
            if (!content) return false;
            Wipe wipe{*content};
            return feed_str(*content);
        };
        std::string storage;
        Wipe wipe{storage};
        auto options = cfg.spec.option_text(storage);
        bool ok = options && feed_str(cfg.spec.library) && feed_str(cfg.spec.protocol) &&
                  feed_u64(cfg.spec.structured_options ? 1u : 0u) && feed_str(*options) &&
                  feed_str(cfg.tag) && feed_str(cfg.name) && feed_str(cfg.interface) &&
                  feed_str(cfg.ca_file) && feed_str(cfg.auth_key_file) && feed_str(cfg.state_dir) &&
                  feed_ep(cfg.listen) && feed_u64(cfg.mtu) && feed_u64(cfg.system) &&
                  feed_u64(cfg.ephemeral) && feed_u64(cfg.supplies_certificates) && feed_u64(cfg.supplies_names) &&
                  feed_u64(cfg.idle_timeout.count()) && feed_u64(cfg.exit_nodes.size());
        for (auto const& exit : cfg.exit_nodes) ok = ok && feed_str(exit);
        ok = ok && feed_u64(cfg.detour_index.value_or(0)) && feed_u64(cfg.channel_detours.size());
        for (auto const& channel : cfg.channel_detours)
            ok = ok && feed_str(channel.role) && feed_u64(channel.index.value_or(0));
        ok = ok && feed_u64(cfg.profile_ca_files.size());
        for (auto const& path : cfg.profile_ca_files) ok = ok && feed_str(path) && feed_file(path);
        ok = ok && feed_str(cfg.bootstrap_bridge) && feed_u64(cfg.bootstrap_server.has_value() ? 1u : 0u);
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
        for (auto const& path : files) {
            if (path.empty() || path == cfg.auth_key_file || path == cfg.ca_file ||
                std::ranges::contains(cfg.profile_ca_files, path)) continue;
            ok = ok && feed_file(path);
        }
        if (!ok) return {};
        auto sum = ctx->snapshot();
        if (!sum || sum->empty()) return {};
        return encoding::hex_encode(*sum);
    }
}
