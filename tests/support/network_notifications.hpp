#pragma once

void test_network_notifications() {
    using Snapshot = std::shared_ptr<platform::network::Snapshot const>;
    struct Server {
        Snapshot before, after;
        int count = 0;
        void request_network_change(platform::network::Change const& change) {
            before = change.previous; after = change.current; ++count;
        }
    } active, retired, endpoint, tun, system;
    struct Services {
        int changes{};
        void network_changed() { ++changes; }
    } services;
    struct Listener { Server* server; };
    struct Generation { std::vector<Listener> listeners; } old{{{&retired}}};
    struct Dns {
        std::size_t retired = 0;
        int resets = 0;
        void reset_network() { ++resets; }
        void retire_idle_detours(std::span<std::size_t const> ids) { retired = ids.front(); }
    } dns;
    std::array<Listener, 2> listeners{{{&active}, {}}};
    std::array<Generation*, 2> generations{&old, nullptr};
    Server* current_endpoint = nullptr;
    auto notify = cli::run_detail::make_network_notifier(listeners, generations, current_endpoint, tun, dns, system, services);
    auto a = std::make_shared<platform::network::Snapshot>();
    auto b = std::make_shared<platform::network::Snapshot>();
    notify({}, a);
    current_endpoint = &endpoint;
    notify(a, b);
    notify.retire_idle_detours(std::array<std::size_t, 1>{3});
    require(dns.retired == 3, "selective DNS retirement forwards the original detour");
    require(active.count == 2 && retired.count == 2 && endpoint.count == 1 && tun.count == 2 && dns.resets == 2 &&
            system.count == 2 && services.changes == 2,
        "manual and observed changes reach all live generations and the current endpoint");
    for (auto* server : {&active, &retired, &endpoint, &tun, &system})
        require(server->before == a && server->after == b, "network delta remains selective");
}
