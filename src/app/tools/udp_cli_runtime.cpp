module cli.udp_enabled;
import std;
import cli.route_files;
import config;
import cli.dns_transports;
import platform.socket_options;
import rules;
import rules.rule_input;
import relay;
import relay.principal_limits;
import shadowsocks.key;
import shadowsocks.identity;
import ss_udp.shared_coordinator;
import ss_udp.ordered_sender;
#ifdef NEXUS_PROTOCOL_MODULES
import cli.udp_dispatch;
#endif

namespace cli {
    std::atomic<ShadowsocksUdpRuntime::UndrainedNode*> ShadowsocksUdpRuntime::undrained_head_{nullptr};
    std::atomic<bool> ShadowsocksUdpRuntime::undrained_fallback_shared_io_{false};

    auto ShadowsocksUdpRuntime::resize(std::size_t count, bool has_shadowsocks) -> void {
        if (has_shadowsocks) keys_.resize(count);
    }

    auto ShadowsocksUdpRuntime::remember(std::size_t index, std::span<std::uint8_t const> bytes,
        std::span<relay::ShadowsocksUserKey const> users) -> void {
        auto keys = std::make_unique<ListenerKeys>();
        std::ranges::copy(bytes, keys->primary.bytes.begin());
        keys->users.reserve(users.size());
        for (auto const& user : users) {
            auto& entry = keys->users.emplace_back();
            entry.name = user.name;
            std::ranges::copy(user.key, entry.secret.bytes.begin());
        }
        keys_[index] = std::move(keys);
    }

    auto ShadowsocksUdpRuntime::configure(config::Config const& config,
        std::span<rules::ProgramRule const> ordered_rules,
        relay::Server* parent, std::span<relay::Server* const> traffic, std::span<DnsProtection const> protection,
        relay::SharedWorkerPool* shared_pool)
        -> std::expected<void, std::string> {
        if (config.ordered_tcp && !config.ordered_tcp->udp) { decltype(keys_){}.swap(keys_); return {}; }
        if (!std::ranges::any_of(config.inbounds, [](auto const& item) { return item.shadowsocks.has_value(); })) {
            return {};
        }
        bool const need_ingress = staged_admission_ || dynamic_users_ ||
            std::ranges::any_of(keys_, [](auto const& keys) { return keys && !keys->users.empty(); });
        if (need_ingress && generation_ == 0) generation_ = 1;
        borrowed_server_cap_ = std::max(traffic.size(), config.inbounds.size());
        auto const native_outbound = std::ranges::any_of(config.shadowsocks_outbounds, [](auto const& entry) { return entry.config.udp_native; });
        auto const need_routing = config.ordered_tcp.has_value() || native_outbound || uses_proxy_dns(config.dns);
        if (need_routing && !parent) return std::unexpected("UDP routing parent is unavailable");

        std::size_t const shard_count = (shared_pool && shared_pool->worker_count() > 1 && platform::supports_reuse_port())
            ? static_cast<std::size_t>(shared_pool->worker_count())
            : std::size_t{1};
        shared_pool_ = shard_count > 1 ? shared_pool : nullptr;
        shared_context_ = false;
        shared_io_ptrs_.clear();
        shards_.clear();
        shards_.resize(shard_count);

        std::shared_ptr<rules::RouteProgram const> ordered_policy;
        if (config.ordered_tcp || native_outbound) {
            auto program = rules::RouteProgram::compile(ordered_rules, 2 + config.tunnel_count());
            if (!program) return std::unexpected("UDP routing: " + program.error().message);
            ordered_policy = std::make_shared<rules::RouteProgram const>(std::move(*program));
        }

        struct CompiledInbound {
            rules::RouteProgram policy;
            std::size_t key_size;
            shadowsocks::CipherMethod method;
            relay::Server* traffic_listener;
            corosio::endpoint listen;
            std::size_t index;
        };
        std::vector<CompiledInbound> compiled;
        compiled.reserve(config.inbounds.size());
        for (std::size_t i = 0; i < config.inbounds.size(); ++i) {
            auto const& entry = config.inbounds[i];
            if (!entry.shadowsocks) continue;
            auto policy = rules::RouteProgram::compile_policy(ordered_rules, config.default_outbound,
                2 + config.tunnel_count(),
                rules::SourceMetadata::provided, entry.name, rules::AuthMetadata::provided);
            if (!policy) return std::unexpected("UDP routing: " + policy.error().message);
            auto size = entry.shadowsocks->method == "2022-blake3-aes-128-gcm" ? 16U : 32U;
            auto method = entry.shadowsocks->method == "2022-blake3-chacha20-poly1305" ?
                shadowsocks::CipherMethod::chacha20 : shadowsocks::CipherMethod::aes;
            auto* traffic_listener = traffic.empty() ? nullptr : traffic[i];
            auto listen = relay::udp_runtime::make_udp_listen_endpoint(entry.port, entry.listen_ipv6, entry.listen_address);
            if (!listen) return std::unexpected("shadowsocks UDP: " + listen.error());
            compiled.push_back({std::move(*policy), size, method, traffic_listener, *listen, i});
        }

        dns_ = relay::udp_runtime::udp_dns_config(config);
        for (std::size_t index = 0; index < protection.size(); ++index)
            dns_->servers[index].protection = protection[index];

        auto const* ordered_cfg = config.ordered_tcp ? &*config.ordered_tcp : nullptr;
        for (std::size_t w = 0; w < shard_count; ++w) {
            auto& shard = shards_[w];
            if (need_ingress) {
                if (staged_ingresses_.size() == shard_count && staged_ingresses_[w]) shard.ingress = staged_ingresses_[w];
                else shard.ingress = std::make_shared<shadowsocks::detail::UdpListenerIngress>();
            }
            if (shared_pool_) {
                auto& worker_io = shared_pool_->context(w);
                shared_context_ = true;
                shared_io_ptrs_.push_back(&worker_io);
                if (need_routing) {
                    shard.routing = std::make_unique<relay::Server>(relay::RoutingOnly{}, worker_io);
                    shard.routing->inherit_routing(*parent, w, shard_count);
                }
                shard.inbounds = std::make_unique<relay::udp_runtime::CoordinatorUdpInbounds>(worker_io);
                shard.inbounds->set_reuse_port(true);
            } else if (need_routing) {
                shard.routing = std::make_unique<relay::Server>(relay::RoutingOnly{});
                shard.routing->inherit_routing(*parent, 0, 1);
                shard.inbounds = std::make_unique<relay::udp_runtime::CoordinatorUdpInbounds>(shard.routing->executor_context());
            } else if (parent && parent->uses_shared_context()) {
                shard.inbounds = std::make_unique<relay::udp_runtime::CoordinatorUdpInbounds>(parent->executor_context());
                shared_context_ = true;
                shared_io_ptrs_.push_back(&parent->executor_context());
            } else {
                shard.inbounds = std::make_unique<relay::udp_runtime::CoordinatorUdpInbounds>();
            }
            if (ordered_policy) {
                if (!shard.inbounds->set_ordered(relay::udp_runtime::make_ordered_udp_sender(*shard.routing, ordered_policy,
                    config.default_outbound, ordered_cfg && ordered_cfg->skip_unknown,
                    std::chrono::milliseconds(ordered_cfg ? ordered_cfg->sniff_timeout_ms : 300),
                    ordered_cfg ? ordered_cfg->sniff_max_packets : 16u,
                    ordered_cfg ? ordered_cfg->sniff_max_bytes : 65535u,
                    ordered_cfg ? ordered_cfg->sniff_max_flows : 0u)))
                    return std::unexpected("cannot configure ordered UDP routing");
            }
            if (shard.ingress) shard.inbounds->set_ingress(*shard.ingress, generation_);
            if (!shard.inbounds->set_socket_binding(config.direct_tcp_options.binding))
                return std::unexpected("cannot configure UDP socket binding");
            for (auto const& item : compiled) {
                auto const& keys = *keys_[item.index];
                auto primary = std::span(keys.primary.bytes).first(item.key_size);
                if (keys.users.empty()) {
                    if (item.method == shadowsocks::CipherMethod::aes && dynamic_users_) {
                        auto added = shard.inbounds->add_dynamic_base(primary, item.listen, item.policy, item.traffic_listener, dynamic_users_);
                        if (!added) return std::unexpected("shadowsocks UDP: " + added.error());
                        continue;
                    }
                    auto added = shard.inbounds->add(primary, item.listen, item.policy, item.traffic_listener, item.method);
                    if (!added) return std::unexpected("shadowsocks UDP: " + added.error());
                    continue;
                }
                if (item.method == shadowsocks::CipherMethod::aes && dynamic_users_) {
                    auto added = shard.inbounds->add_dynamic_base(primary, item.listen, item.policy, item.traffic_listener, dynamic_users_);
                    if (!added) return std::unexpected("shadowsocks UDP: " + added.error());
                }
                auto identity = std::make_shared<shadowsocks::detail::UdpIdentitySecret const>(primary);
                auto* principals = item.traffic_listener ? item.traffic_listener->principal_policy() : nullptr;
                for (auto const& user : keys.users) {
                    auto key = std::span(user.secret.bytes).first(item.key_size);
                    auto added = shard.inbounds->add(key, item.listen, item.policy, item.traffic_listener, item.method,
                        shadowsocks::detail::UdpIdentityRoute{identity, shadowsocks::identity_hash(key), user.name,
                            principals ? principals->find(user.name) : nullptr});
                    if (!added) return std::unexpected("shadowsocks UDP: " + added.error());
                }
            }
        }
        staged_ingresses_.clear();
        decltype(keys_){}.swap(keys_);
        return {};
    }

    auto ShadowsocksUdpRuntime::bind_shared_dns(relay::SharedDnsGeneration& generation, std::size_t group, std::size_t reader) -> bool {
        if (shards_.empty()) return true;
        std::size_t cursor = reader;
        for (auto& shard : shards_) {
            if (!shard.inbounds) continue;
            auto const inb_reader = cursor++;
            if (shard.routing) {
                auto const rt_reader = cursor++;
                if (!shard.routing->bind_shared_dns(generation, group, rt_reader)) return false;
            }
            auto& setup = shard.inbounds->setup();
#ifdef NEXUS_DNS_RESPONSE
            if (::policy::dns_has_response_program(dns_->rules)) {
                auto* cache = generation.ensure_response_cache();
                if (!cache || !setup.bind_response_cache(*cache)) return false;
            }
#endif
            if (!setup.bind(generation.cache(), group, inb_reader) ||
                !setup.bind_coordinator(generation.coordinator(), generation.registry(), *dns_, dns_->optimistic_cache_seconds != 0, std::chrono::seconds(30)) ||
                !setup.bind_local(generation.local_registry()))
                return false;
        }
        return true;
    }

    ShadowsocksUdpRuntime::~ShadowsocksUdpRuntime() {
        if (stop() || !has_listeners() || drained()) return;
        // Zero-allocation intrusive retention using pre-allocated UndrainedNode.
        if (auto* node = retention_slot_.release()) {
            node->shared_io_ptrs = std::move(shared_io_ptrs_);
            node->dns = std::move(dns_);
            node->dynamic_users = std::move(dynamic_users_);
            node->shards = std::move(shards_);
            auto* cur = undrained_head_.load(std::memory_order_relaxed);
            do {
                node->next = cur;
            } while (!undrained_head_.compare_exchange_weak(cur, node, std::memory_order_release, std::memory_order_relaxed));
            return;
        }
        for (auto& shard : shards_) { (void)shard.inbounds.release(); (void)shard.routing.release(); }
        if (!shared_io_ptrs_.empty()) undrained_fallback_shared_io_.store(true, std::memory_order_release);
    }

    auto ShadowsocksUdpRuntime::prepare_retention_slot(std::size_t server_cap) -> bool {
        try {
            if (!retention_slot_) retention_slot_ = std::make_unique<UndrainedNode>();
            if (retention_slot_->servers.capacity() < server_cap) retention_slot_->servers.reserve(server_cap);
            return true;
        } catch (std::bad_alloc const&) {
            return false;
        }
    }

    auto ShadowsocksUdpRuntime::retain_dns_owner(std::unique_ptr<relay::SharedDnsGeneration> dns_gen) noexcept -> void {
        if (!dns_gen) return;
        if (retention_slot_ && !retention_slot_->dns_gen) retention_slot_->dns_gen = std::move(dns_gen);
        else if (has_listeners() && !drained()) (void)dns_gen.release();
    }

    auto ShadowsocksUdpRuntime::retain_server_owner(std::unique_ptr<relay::Server> server) noexcept -> void {
        if (!server) return;
        if (retention_slot_ && retention_slot_->servers.size() < retention_slot_->servers.capacity())
            retention_slot_->servers.push_back(std::move(server));
        else if (has_listeners() && !drained())
            (void)server.release();
    }

    auto ShadowsocksUdpRuntime::has_retained_shared_context(corosio::io_context const* ctx) noexcept -> bool {
        if (!ctx) return false;
        if (undrained_fallback_shared_io_.load(std::memory_order_acquire)) return true;
        for (auto* n = undrained_head_.load(std::memory_order_acquire); n; n = n->next) {
            for (auto const* ptr : n->shared_io_ptrs)
                if (ptr == ctx) return true;
        }
        return false;
    }

    auto ShadowsocksUdpRuntime::publish_admission() noexcept -> void {
        for (std::size_t w = 0; w < shards_.size(); ++w) {
            if (!shards_[w].ingress) continue;
            try {
                exec_shard(w, [&] { shards_[w].ingress->publish(generation_); });
            } catch (...) {}
        }
    }

    auto ShadowsocksUdpRuntime::start() -> std::expected<void, std::string> {
        if (has_listeners() && !prepare_retention_slot(borrowed_server_cap_))
            return std::unexpected("UDP runtime setup: out of memory");
        for (std::size_t w = 0; w < shards_.size(); ++w) {
            auto& shard = shards_[w];
            std::expected<void, std::string> res;
            exec_shard(w, [&] {
                if (shard.routing) {
                    auto prepared = shard.routing->prepare_routing(1);
                    if (!prepared) { shard.routing->stop(); res = std::unexpected("UDP routing setup: " + prepared.error().message()); return; }
                    auto activated = shard.routing->activate_context();
                    if (!activated) { shard.routing->stop(); res = std::unexpected("UDP routing setup: " + activated.error().message()); return; }
                    shard.routing_active = true;
                }
                if (shard.inbounds) {
                    if (auto error = shard.inbounds->start(*dns_)) {
                        res = std::unexpected("cannot listen for SS-2022 UDP: " + error.message());
                        return;
                    }
                }
            });
            if (!res) { (void)stop(); return res; }
        }
        if (dynamic_users_) last_dynamic_rev_ = dynamic_users_->revision();
        return {};
    }

    auto ShadowsocksUdpRuntime::healthy() const noexcept -> bool {
        return std::ranges::all_of(shards_, [](auto const& s) noexcept { return !s.inbounds || s.inbounds->healthy(); });
    }
    auto ShadowsocksUdpRuntime::failed() const noexcept -> bool { return !healthy(); }

    auto ShadowsocksUdpRuntime::idle() const noexcept -> bool {
        for (std::size_t w = 0; w < shards_.size(); ++w) {
            auto const& shard = shards_[w];
            if (!shard.inbounds) continue;
            bool ok = false;
            try { exec_shard(w, [&] { ok = shard.inbounds->idle(); }); } catch (...) { return false; }
            if (!ok) return false;
        }
        return true;
    }

    auto ShadowsocksUdpRuntime::drained() const noexcept -> bool {
        for (std::size_t w = 0; w < shards_.size(); ++w) {
            auto const& shard = shards_[w];
            if (!shard.inbounds) continue;
            bool ok = false;
            try { exec_shard(w, [&] { ok = shard.inbounds->drained(); }); } catch (...) { return false; }
            if (!ok) return false;
        }
        return true;
    }

    auto ShadowsocksUdpRuntime::wait(std::chrono::milliseconds value) const noexcept -> std::chrono::milliseconds {
        if (!has_listeners() || shared_context_) return value;
        return std::min(value, std::chrono::milliseconds(2));
    }

    auto ShadowsocksUdpRuntime::poll(std::chrono::milliseconds wait) -> void {
        if (shards_.empty()) return;
        if (shared_pool_) {
            if (dynamic_users_) {
                auto rev = dynamic_users_->revision();
                if (rev != last_dynamic_rev_) {
                    for (std::size_t w = 0; w < shards_.size(); ++w)
                        shared_pool_->exec_on_worker(w, [&] { if (shards_[w].inbounds) shards_[w].inbounds->poll_dynamic_users(); });
                    last_dynamic_rev_ = rev;
                }
            }
            return;
        }
        if (shards_[0].inbounds) shards_[0].inbounds->poll(wait);
    }

    auto ShadowsocksUdpRuntime::stop() noexcept -> bool {
        bool all_stopped = true;
        for (std::size_t w = 0; w < shards_.size(); ++w) {
            auto& shard = shards_[w];
            bool ok = false;
            try {
                exec_shard(w, [&] {
                    ok = !shard.inbounds || shard.inbounds->stop();
                    if (ok && shard.routing_active) { shard.routing->stop(); shard.routing_active = false; }
                });
            } catch (...) { ok = false; }
            all_stopped &= ok;
        }
        return all_stopped;
    }
}

#ifdef NEXUS_PROTOCOL_MODULES
namespace cli {
    auto nx_shadowsocks_udp() -> udp_dispatch::Factory {
        return {
            [](std::size_t count, udp_dispatch::Listener const* previous, std::uint64_t generation)
                -> std::unique_ptr<udp_dispatch::Listener> {
                auto runtime = std::make_unique<ShadowsocksUdpRuntime>();
                if (generation) runtime->stage_admission(static_cast<ShadowsocksUdpRuntime const*>(previous), generation);
                runtime->resize(count, true);
                return runtime;
            },
            &ShadowsocksUdpRuntime::has_retained_shared_context
        };
    }
}
#endif
