// Signal handling & trust dependency tracking for rule watch clients.
export module cli.rule_watch_client;
import std;
import corosio;
import cli.dns_transports;
import cli.route_files;
import cli.rule_fetch_alternative;
export import cli.watch_signal_arm;
import config;
import http.named_client;
import platform.os_fs;
import platform.platform_defaults;
import state.core;

export namespace cli::rule_fetch_detail {
    using FileIdentity = std::tuple<std::uint64_t, std::uint64_t, std::uint64_t, std::int64_t, std::int64_t, std::int64_t, std::int64_t>;
    using WatchDependencies = std::vector<FileIdentity>;

    struct WatchState {
        std::string config;
        std::optional<Alternative> alternative;
        std::optional<PublishedValidator> validator;
        std::optional<WatchDependencies> dependencies;
        std::unique_ptr<http::NamedHttpClient> client;
    };

    inline auto wait_watch_interval(WatchState& watch, std::chrono::steady_clock::time_point next) -> void {
        wait_watch_interval_on(watch.client ? &watch.client->executor() : nullptr, next);
    }

    inline auto query_file_identity(char const* path, bool follow) -> std::optional<FileIdentity> {
        if (!path || !path[0]) return std::nullopt;
        auto st = platform::stat_file(path, follow);
        if (!st.exists || !st.is_regular) return std::nullopt;
        return FileIdentity{st.dev, st.ino, st.size, st.mtime_sec, st.mtime_nsec, st.ctime_sec, st.ctime_nsec};
    }

    inline auto watch_dependencies(config::Config const& config, std::string_view name)
        -> std::optional<WatchDependencies> {
        auto selected = std::ranges::find(config.http_clients, name, [](auto const& x) noexcept -> auto const& { return x.name; });
        // Proxied clients also own outbound credentials and state. Rebuild
        // those clients each refresh until their dependencies can be tracked.
        if (selected == config.http_clients.end() || selected->outbound_index || !config.dns ||
            cli::uses_proxy_dns(config.dns)) return {};

        WatchDependencies result;
        auto record = [&](char const* path, bool follow = true) {
            auto id = query_file_identity(path, follow);
            if (!id) return false;
            result.push_back(*id);
            return true;
        };
        if (!record(selected->ca_file.c_str()) ||
            (!selected->ech_config_file.empty() && !record(selected->ech_config_file.c_str(), false))) return {};
        bool local = false;
        for (auto const& server : config.dns->servers) {
            if (!server.hosts_file.empty() && !record(server.hosts_file.c_str())) return {};
            if (!server.upstream) local = true;
            else if (server.upstream->tls && !record(server.upstream->tls->ca_file.c_str())) return {};
        }
        if constexpr (platform::kIsWindows) {
            if (local) return {};
        } else {
            if (local && (!record("/etc/resolv.conf") || !record("/etc/hosts"))) return {};
        }
        return result;
    }

    auto pool_config_signature(config::Config const& config, std::string_view name) -> std::string {
        std::string raw = cli::http_client_signature(config, name);
        auto push = [&](std::string_view s) {
            raw += std::to_string(s.size());
            raw.push_back(':');
            raw.append(s);
            raw.push_back(';');
        };
        auto push_binding = [&](auto const& b) {
            push(b.interface_name()); push(b.network_namespace); push(b.protect_path);
            raw += std::format("bi={};mk={};ad={};", b.interface_index, b.routing_mark.value_or(0), int(b.auto_detect_interface));
            raw.push_back(static_cast<char>(b.inet4_prefix));
            raw.push_back(static_cast<char>(b.inet6_prefix));
            if (b.inet4_bind_address) raw.append(reinterpret_cast<char const*>(b.inet4_bind_address->data()), 4);
            if (b.inet6_bind_address) raw.append(reinterpret_cast<char const*>(b.inet6_bind_address->data()), 16);
        };
        std::string_view eff = name.empty() ? std::string_view(config.default_http_client) : name;
        if (auto it = std::ranges::find(config.http_clients, eff, [](auto const& x) noexcept -> auto const& { return x.name; });
            it != config.http_clients.end()) {
            auto const& t = config.direct_tcp_options;
            raw += std::format("to={};dct={};tfo={};ka={};mp={};", it->timeout_ms, config.direct_connect_timeout_ms,
                t.tcp_fast_open.has_value() ? (*t.tcp_fast_open ? 2 : 1) : 0,
                t.keepalive.has_value() ? (*t.keepalive ? 2 : 1) : 0,
                t.multipath_tcp.has_value() ? (*t.multipath_tcp ? 2 : 1) : 0);
            push_binding(t.binding);
        }
        if (config.direct_network) {
            auto const& dn = *config.direct_network;
            raw += std::format("dn={}:{}:{}:{};", static_cast<unsigned>(dn.strategy),
                static_cast<unsigned>(dn.preferred), dn.fallback ? static_cast<int>(*dn.fallback) : -1,
                dn.fallback_delay.count());
            for (auto const& iface : dn.interfaces) {
                push(iface.name);
                raw += std::format("it={};", static_cast<unsigned>(iface.type));
            }
        }
        if (config.dns) {
            raw += std::format("ds={};df={};edns={};sn={};", static_cast<unsigned>(config.dns->strategy),
                config.dns->final, int(config.dns->edns), config.dns->servers.size());
            for (auto const& s : config.dns->servers) {
                raw += std::format("k={};", static_cast<unsigned>(s.kind));
                push(s.name); push(s.hosts_file); push(s.interface_name); push(s.bridge_socket);
                if (s.upstream) {
                    auto const& u = *s.upstream;
                    raw += std::format("v6={};p={};t={};r={};", int(u.ipv6), u.port, int(u.tcp),
                        u.resolver ? static_cast<long long>(*u.resolver) : -1LL);
                    raw.append(reinterpret_cast<char const*>(u.address.data()), u.address.size());
                    push(u.host); push_binding(u.binding);
                    if (u.tls) {
                        raw += std::format("tr={};ed={};", static_cast<unsigned>(u.tls->transport), int(u.tls->early_data));
                        push(u.tls->server_name); push(u.tls->ca_file); push(u.tls->path);
                    }
                }
                for (auto const& h : s.hosts_entries) {
                    push(h.domain);
                    if (h.cname) push(*h.cname);
                    for (auto const& ip : h.addresses)
                        raw.append(reinterpret_cast<char const*>(ip.bytes.data()), ip.size);
                }
            }
        }
        auto fp = ::state::fingerprint(std::as_bytes(std::span(raw)));
        return std::string(reinterpret_cast<char const*>(fp.data()), fp.size());
    }

    // Bounded persistent NamedHttpClient pool owned via std::shared_ptr<void> on managers.
    class ManagedClientPool {
        struct Entry {
            std::string key;
            std::string config_sig;
            WatchDependencies deps;
            std::unique_ptr<http::NamedHttpClient> client;
            std::uint64_t seq = 0;
        };
        static constexpr std::size_t max_entries = 16;
        std::mutex mutex_;
        std::vector<Entry> entries_;
        std::uint64_t seq_ = 0;

        static auto make_key(std::string_view name, std::string_view authority) -> std::string {
            std::string key;
            key.reserve(name.size() + 1 + authority.size());
            key.append(name);
            key.push_back('\0');
            key.append(authority);
            return key;
        }
    public:
        struct Acquired {
            std::unique_ptr<http::NamedHttpClient> client;
            std::optional<WatchDependencies> deps;
            std::string config_sig;
        };
        auto acquire(config::Config const& config, std::string_view name, std::string_view authority)
            -> std::expected<Acquired, std::string> {
            auto deps = watch_dependencies(config, name);
            auto sig = deps ? pool_config_signature(config, name) : std::string{};
            if (deps) {
                auto key = make_key(name, authority);
                std::lock_guard lock(mutex_);
                auto it = std::ranges::find(entries_, key, [](auto const& x) noexcept -> auto const& { return x.key; });
                if (it != entries_.end()) {
                    if (it->config_sig == sig && it->deps == *deps && it->client) {
                        auto client = std::move(it->client);
                        entries_.erase(it);
                        return Acquired{std::move(client), std::move(deps), std::move(sig)};
                    }
                    entries_.erase(it);
                }
            }
            auto created = http::NamedHttpClient::create(config, name, authority);
            if (!created) return std::unexpected(std::move(created.error()));
            return Acquired{std::move(*created), std::move(deps), std::move(sig)};
        }
        auto release(std::string_view name, std::string_view authority, std::optional<WatchDependencies> deps,
            std::string config_sig, std::unique_ptr<http::NamedHttpClient> client) -> void {
            if (!deps || !client) return;
            auto key = make_key(name, authority);
            std::lock_guard lock(mutex_);
            if (auto it = std::ranges::find(entries_, key, [](auto const& x) noexcept -> auto const& { return x.key; }); it != entries_.end()) {
                it->config_sig = std::move(config_sig);
                it->deps = std::move(*deps);
                it->client = std::move(client);
                it->seq = ++seq_;
                return;
            }
            if (entries_.size() >= max_entries) {
                auto oldest = std::ranges::min_element(entries_, {}, [](auto const& x) noexcept { return x.seq; });
                if (oldest != entries_.end()) entries_.erase(oldest);
            }
            entries_.push_back(Entry{std::move(key), std::move(config_sig), std::move(*deps), std::move(client), ++seq_});
        }
    };

    inline auto acquire_pooled_client(void* pool_ptr, config::Config const& config, std::string_view name,
        std::string_view authority) -> std::expected<ManagedClientPool::Acquired, std::string> {
        if (pool_ptr) return static_cast<ManagedClientPool*>(pool_ptr)->acquire(config, name, authority);
        auto created = http::NamedHttpClient::create(config, name, authority);
        if (!created) return std::unexpected(std::move(created.error()));
        return ManagedClientPool::Acquired{std::move(*created), std::nullopt, {}};
    }

    inline auto release_pooled_client(void* pool_ptr, std::string_view name, std::string_view authority,
        std::optional<WatchDependencies> deps, std::string config_sig,
        std::unique_ptr<http::NamedHttpClient> client) -> void {
        if (pool_ptr && deps && client)
            static_cast<ManagedClientPool*>(pool_ptr)->release(name, authority, std::move(deps), std::move(config_sig), std::move(client));
    }
}
