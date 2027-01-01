module;
#include "../../../../include/nexus/protocol_control.h"
#include "../../../../include/nexus/protocol_services.h"
module cli.proxy_services;
import std;
import corosio;
import cli.mesh_outbound;
import config;
import relay.plugin;
import functional;
import logging;
import logging.cli;

namespace cli {
    namespace svc_detail {
        PluginServiceState::~PluginServiceState() {
            listener = {};
            if (active) profile->api->service->stop(profile->configuration);
            stopping.request_stop();
        }

        auto PluginServiceState::known_peer(void*, nx_option_text tag, std::uint8_t const* key,
                                            std::size_t length) noexcept -> int {
            if (!tag.data || !tag.size || !key || length != 32) return 0;
            std::array<std::uint8_t, 32> public_key;
            std::copy_n(key, public_key.size(), public_key.data());
            return mesh_outbound::has_known_node_key({tag.data, tag.size}, public_key);
        }

        auto PluginServiceState::emit(void* context, std::uint32_t level, std::uint32_t code,
                                      std::uint64_t value) noexcept -> void {
            auto& self = *static_cast<PluginServiceState*>(context);
            auto severity = level == relay::plugin::log_error ? logging::Level::error :
                level == relay::plugin::log_warn ? logging::Level::warn : logging::Level::info;
            try {
                self.logs.emit(severity, logging::Domain::core, 127, {},
                    "service={} event={} value={}", self.name, code, value);
            } catch (...) {} // Logging cannot throw through the service ABI.
        }

        auto PluginServiceState::poll(void* context, std::uint64_t now, logging::Runtime&) noexcept -> void {
            auto& self = *static_cast<PluginServiceState*>(context);
            self.profile->api->service->poll(self.profile->configuration, now);
        }

        auto start_plugin_service(relay::plugin::Handle profile, logging::Runtime& logs, std::string name,
                                  corosio::io_context* io)
            -> std::expected<ServiceHandle, std::string> {
            auto state = std::make_unique<PluginServiceState>(std::move(profile), logs, std::move(name));
            state->control = nx_protocol_control(state->profile->api);
            if (state->control) {
#ifdef MCPP_FEATURE_SERVICE_CONTROL
                if (!nx_control_valid(state->control))
                    return std::unexpected("invalid service control ABI: " + state->name);
                state->stopping = std::stop_source{};
#else
                return std::unexpected("service control is unavailable in this build: " + state->name);
#endif
            }
            auto const& api = *state->profile->api->service;
            if (api.start(state->profile->configuration, state.get(), PluginServiceState::emit) != NX_READY)
                return std::unexpected("plugin service failed to start: " + state->name);
            state->active = true;
            if (nx_service_listener(&api)) {
                if (!io) return std::unexpected("missing service listener executor: " + state->name);
                if (auto ok = state->attach_listener(*io); !ok) return std::unexpected(state->name + ": " + ok.error());
            }
            return ServiceHandle::create(std::move(state), api.poll ? PluginServiceState::poll : nullptr);
        }
    }

    namespace {
        struct ProviderRegistry {
            mutable std::mutex mu;
            std::unordered_map<std::string, std::shared_ptr<void>> entries;
        };

        auto provider_registry() -> ProviderRegistry& {
            static ProviderRegistry reg;
            return reg;
        }

        auto sanitize_domain_dir(std::string_view domain) -> std::string {
            std::string out;
            out.reserve(domain.size());
            for (unsigned char c : domain) {
                if (std::isalnum(c) || c == '-' || c == '.' || c == '_') out.push_back(static_cast<char>(std::tolower(c)));
                else out.push_back('_');
            }
            return (out.empty() || out == "." || out == "..") ? std::string("default") : out;
        }

        auto cert_cache_dir_for(std::string_view endpoint_tag, std::string_view domain) -> std::string {
            auto root = mesh_outbound::cert_state_dir(endpoint_tag);
            return acme_cache_dir(root, {}, domain);
        }

        struct TailscaleCertProviderState {
            std::string name;
            std::string endpoint_tag;
            std::shared_ptr<void> credential;
            mutable std::mutex mu;
            std::uint64_t last_poll_ms = 0;
            std::size_t last_cert_hash = 0;
            std::int64_t last_not_after = 0;
            std::shared_ptr<std::atomic<int>> dns_result;
            std::chrono::steady_clock::time_point dns_deadline{};
            std::uint64_t ticket = 0;

            auto publish_validated_bundle(std::string_view domain, cert_provider_detail::IssuedCertBundle const& bundle,
                                          logging::Runtime* logs, std::uint64_t expected_generation = 0)
                -> std::expected<std::uint64_t, std::string> {
                // M-10: Validate PEM pair on a temporary slot AND authorize/store against Tailscale CertDomains
                // and endpoint generation BEFORE mutating the live TLS AtomicServerCredential!
                if (auto valid = cert_provider_detail::validate_credential_pem(bundle.cert_pem, bundle.key_pem); !valid)
                    return std::unexpected(valid.error());
                mesh_outbound::CertPem cert;
                cert.cert_pem = bundle.cert_pem;
                cert.key_pem = bundle.key_pem;
                cert.not_before_epoch = bundle.not_before_epoch;
                cert.not_after_epoch = bundle.not_after_epoch;
                cert.domains = bundle.domains.empty() ? std::vector<std::string>{std::string(domain)} : bundle.domains;
                std::uint64_t published_gen = 0;
                auto commit_tls = [&](std::string_view) -> std::expected<void, std::string> {
                    auto gen = cert_provider_detail::update_credential_pem(credential, bundle.cert_pem, bundle.key_pem);
                    if (!gen) return std::unexpected(gen.error());
                    published_gen = *gen;
                    return {};
                };
                if (auto stored = mesh_outbound::cert_store_for_generation(
                        endpoint_tag, expected_generation, domain, std::move(cert), commit_tls); !stored)
                    return std::unexpected(stored.error());
                {
                    std::lock_guard lk(mu);
                    last_cert_hash = std::hash<std::string_view>{}(bundle.cert_pem);
                    last_not_after = bundle.not_after_epoch;
                }
                if (logs) {
                    logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                        "Tailscale certificate-provider '{}' updated for '{}' from endpoint '{}' (generation={})",
                        name, domain, endpoint_tag, published_gen);
                }
                return published_gen;
            }

            auto sync_now(std::string_view sni, logging::Runtime* logs) -> std::expected<bool, std::string> {
                auto now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                std::optional<mesh_outbound::CertPem> found;
                std::string matched_domain;
                auto const expected_gen = mesh_outbound::endpoint_generation(endpoint_tag);
                auto domains = mesh_outbound::cert_domains(endpoint_tag);
                if (!sni.empty()) {
                    found = mesh_outbound::cert_get(endpoint_tag, sni, now_epoch);
                    matched_domain.assign(sni);
                } else {
                    for (auto const& dom : domains) {
                        found = mesh_outbound::cert_get(endpoint_tag, dom, now_epoch);
                        if (found) { matched_domain = dom; break; }
                    }
                }
                if (!found) {
                    if (!sni.empty()) domains = {std::string(sni)};
                    for (auto const& dom : domains) {
                        auto dir = cert_cache_dir_for(endpoint_tag, dom);
                        auto persisted = cert_provider_detail::load_persisted_cert_bundle(dir);
                        if (!persisted) continue;
                        if (persisted->not_before_epoch > now_epoch || persisted->not_after_epoch <= now_epoch ||
                            !std::ranges::contains(persisted->domains, dom)) continue;
                        auto pub = publish_validated_bundle(dom, *persisted, logs, expected_gen);
                        if (pub) return true;
                    }
                    return false;
                }
                auto h = std::hash<std::string_view>{}(found->cert_pem);
                {
                    std::lock_guard lk(mu);
                    if (h == last_cert_hash && found->not_after_epoch == last_not_after &&
                        cert_provider_detail::credential_generation(credential) > 0) {
                        return false;
                    }
                }
                std::uint64_t published_gen = 0;
                auto commit_tls = [&](std::string_view) -> std::expected<void, std::string> {
                    auto gen = cert_provider_detail::update_credential_pem(credential, found->cert_pem, found->key_pem);
                    if (!gen) return std::unexpected(gen.error());
                    published_gen = *gen;
                    return {};
                };
                if (auto committed = mesh_outbound::cert_commit_cached_for_generation(
                        endpoint_tag, expected_gen, matched_domain, now_epoch, commit_tls); !committed)
                    return std::unexpected(committed.error());
                {
                    std::lock_guard lk(mu);
                    last_cert_hash = h;
                    last_not_after = found->not_after_epoch;
                }
                if (logs) {
                    logs->emit(logging::Level::info, logging::Domain::core, 102, {},
                        "Tailscale certificate-provider '{}' updated from endpoint '{}' (generation={})",
                        name, endpoint_tag, published_gen);
                }
                return true;
            }
        };

        auto tick_tailscale_cert_provider(void* raw, std::uint64_t now_ms, logging::Runtime& logs) noexcept -> void {
            auto* st = static_cast<TailscaleCertProviderState*>(raw);
            if (!st) return;
            if (st->last_poll_ms != 0 && now_ms - st->last_poll_ms < 500) return;
            st->last_poll_ms = now_ms;
            try {
                (void)st->sync_now({}, &logs);
            } catch (...) {}
        }
    }

    auto CertificateProviderScope::prepare(std::span<config::CertificateProviderConfig const> providers)
        -> std::expected<void, std::string> {
        clear();
        for (auto const& cp : providers) {
            if (cp.name.empty()) return std::unexpected("certificate-provider name must not be empty");
            auto cred = cert_provider_detail::make_credential_erased();
            if (!cred) return std::unexpected("certificate-provider '" + cp.name + "' requires the tls build feature");
            {
                auto& reg = provider_registry();
                std::lock_guard lk(reg.mu);
                reg.entries[cp.name] = cred;
            }
            owned_.emplace_back(cp.name, std::move(cred));
        }
        return {};
    }

    auto CertificateProviderScope::find(std::string_view name) const -> std::shared_ptr<void> {
        for (auto const& [k, v] : owned_) {
            if (k == name) return v;
        }
        return {};
    }

    auto CertificateProviderScope::clear() noexcept -> void {
        if (owned_.empty()) return;
        auto& reg = provider_registry();
        std::lock_guard lk(reg.mu);
        for (auto const& [k, v] : owned_) {
            auto it = reg.entries.find(k);
            if (it != reg.entries.end() && it->second == v) reg.entries.erase(it);
        }
        owned_.clear();
    }

    auto resolve_certificate_provider(std::string_view name, std::shared_ptr<void> const& acme_credential)
        -> std::shared_ptr<void> {
        if (name.empty()) return {};
        if (name == "acme" && acme_credential) return acme_credential;
        auto& reg = provider_registry();
        std::lock_guard lk(reg.mu);
        auto it = reg.entries.find(std::string(name));
        return it == reg.entries.end() ? nullptr : it->second;
    }

    auto init_tailscale_certificate_provider(config::CertificateProviderConfig const& cfg, logging::Runtime& logs,
                                             std::shared_ptr<void> shared_credential)
        -> std::expected<ServiceHandle, std::string> {
        if (cfg.kind != config::CertificateProviderKind::tailscale)
            return std::unexpected("unsupported certificate-provider kind");
        if (cfg.endpoint_tag.empty())
            return std::unexpected("Tailscale certificate-provider '" + cfg.name + "' requires endpoint tag");
        auto cred = shared_credential ? std::move(shared_credential) : cert_provider_detail::make_credential_erased();
        if (!cred)
            return std::unexpected("Tailscale certificate-provider '" + cfg.name + "' requires the tls build feature");
        auto st = std::make_unique<TailscaleCertProviderState>();
        st->name = cfg.name;
        st->endpoint_tag = cfg.endpoint_tag;
        st->credential = std::move(cred);
        (void)st->sync_now({}, &logs);
        return ServiceHandle::create(std::move(st), &tick_tailscale_cert_provider);
    }

    auto tailscale_cert_provider_generation(ServiceHandle const& handle) noexcept -> std::uint64_t {
        auto const* st = static_cast<TailscaleCertProviderState const*>(handle.state.get());
        return st ? cert_provider_detail::credential_generation(st->credential) : 0;
    }

    auto tailscale_cert_provider_domains(ServiceHandle const& handle) -> std::vector<std::string> {
        auto const* st = static_cast<TailscaleCertProviderState const*>(handle.state.get());
        return st ? mesh_outbound::cert_domains(st->endpoint_tag) : std::vector<std::string>{};
    }

    auto tailscale_cert_provider_install_pem(
        ServiceHandle& handle, std::string_view domain, std::string_view cert_pem, std::string_view key_pem,
        std::int64_t not_before_epoch, std::int64_t not_after_epoch) -> std::expected<std::uint64_t, std::string> {
        auto* st = static_cast<TailscaleCertProviderState*>(handle.state.get());
        if (!st) return std::unexpected("Tailscale certificate-provider handle is empty");
        cert_provider_detail::IssuedCertBundle bundle;
        bundle.cert_pem.assign(cert_pem);
        bundle.key_pem.assign(key_pem);
        bundle.not_before_epoch = not_before_epoch;
        bundle.not_after_epoch = not_after_epoch;
        bundle.domains.emplace_back(domain);
        return st->publish_validated_bundle(domain, bundle, nullptr);
    }

    auto tailscale_cert_provider_set_dns01(
        ServiceHandle& handle, std::string_view domain, std::string_view txt_value,
        std::chrono::steady_clock::time_point deadline,
        functional::move_only_function<void(std::expected<void, std::string>)> done) -> void {
        auto* st = static_cast<TailscaleCertProviderState*>(handle.state.get());
        if (!st) {
            if (done) done(std::unexpected("Tailscale certificate-provider handle is empty"));
            return;
        }
        mesh_outbound::cert_set_dns_txt(st->endpoint_tag, domain, txt_value, deadline, std::move(done));
    }

    auto acme_cache_dir(std::string_view root, std::string_view socket, std::string_view domain) -> std::string {
        auto parent = root.empty() ? std::filesystem::path(socket).parent_path() : std::filesystem::path(root);
        if (parent.empty() || domain.empty()) return {};
        return (parent / "certs" / sanitize_domain_dir(domain)).string();
    }

    // Local administrator only. The caller cannot submit a path, PEM or an arbitrary DNS name.
    auto OptionalServicesRuntime::acme_control(std::span<std::string_view const> args, std::string_view socket)
        -> std::expected<std::string, std::string> {
        if (args.size() < 2) return std::unexpected("missing ACME action or endpoint");
        auto [action, tag] = std::pair{args[0], args[1]};
        TailscaleCertProviderState* state = nullptr;
        for (auto& handle : services_) {
            if (handle.tick != &tick_tailscale_cert_provider || !handle.state) continue;
            auto* st = static_cast<TailscaleCertProviderState*>(handle.state.get());
            if (st->endpoint_tag == tag) { state = st; break; }
        }
        if (!state) return std::unexpected("unknown Tailscale certificate provider");
        auto generation = mesh_outbound::endpoint_generation(tag);
        auto domains = mesh_outbound::cert_domains(tag);
        if (!generation || domains.empty()) return std::unexpected("Tailscale certificate domains are not ready");
        auto id = std::to_string(generation);
        if (action == "domains" && args.size() == 2) {
            for (auto const& name : domains) {
                if (name.empty() || name.find_first_of("\r\n") != std::string::npos)
                    return std::unexpected("invalid Tailscale certificate domain");
                id += "\n" + name;
            }
            return id;
        }
        if (args.size() < 3 || args[2] != id) return std::unexpected("stale Tailscale endpoint generation");
        using Clock = std::chrono::steady_clock;
        if (action == "txt" && args.size() == 5) {
            if (!std::ranges::contains(domains, args[3]) || args[4].size() != 43 ||
                !std::ranges::all_of(args[4], [](unsigned char c) {
                    return std::isalnum(c) || c == '-' || c == '_';
                })) return std::unexpected("invalid Tailscale ACME challenge");
            if (state->dns_result && !state->dns_result->load() && Clock::now() < state->dns_deadline)
                return std::unexpected("Tailscale DNS update in progress");
            state->dns_deadline = Clock::now() + std::chrono::seconds(15);
            state->dns_result = std::make_shared<std::atomic<int>>(0);
            mesh_outbound::cert_set_dns_txt(tag, args[3], args[4], state->dns_deadline,
                [result = state->dns_result](std::expected<void, std::string> ok) { result->store(ok ? 1 : -1); });
            return std::to_string(++state->ticket);
        }
        if (action == "result" && args.size() == 4 && state->dns_result && args[3] == std::to_string(state->ticket)) {
            int status = state->dns_result->load();
            if (status > 0) return std::string("done");
            if (!status && Clock::now() < state->dns_deadline) return std::string("pending");
            return std::unexpected("Tailscale DNS update failed or timed out");
        }
        if (action == "install" && args.size() == 3) {
            auto dir = acme_cache_dir(mesh_outbound::cert_state_dir(tag), socket, domains.front());
            auto bundle = cert_provider_detail::load_persisted_cert_bundle(dir);
            auto now = std::chrono::system_clock::to_time_t(std::chrono::system_clock::now());
            if (!bundle || bundle->not_before_epoch > now || bundle->not_after_epoch <= now)
                return std::unexpected("Tailscale credential unavailable or expired");
            for (auto const& name : domains)
                if (!std::ranges::contains(bundle->domains, name))
                    return std::unexpected("Tailscale credential missing authorized domain");
            for (auto const& name : domains) {
                auto live = mesh_outbound::cert_get(tag, name, now);
                if (live && live->cert_pem == bundle->cert_pem &&
                    cert_provider_detail::credential_generation(state->credential)) continue;
                auto result = state->publish_validated_bundle(name, *bundle, nullptr, generation);
                if (!result) return std::unexpected(result.error());
            }
            return std::string("installed");
        }
        return std::unexpected("invalid ACME action or ticket");
    }

    auto OptionalServicesRuntime::start(config::ServicesConfig const& cfg, logging::Runtime& logs, ServiceHooks hooks)
        -> std::expected<void, std::string> {
        stop();
        auto add = [&](auto const& opt, auto init_fn) -> std::expected<void, std::string> {
            if (!opt) return {};
            auto h = init_fn(*opt, logs);
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
            return {};
        };
        if (cfg.memory_watchdog) {
            auto h = init_watchdog_service(*cfg.memory_watchdog, logs, std::move(hooks.watchdog));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        if (auto ok = add(cfg.sni_demux, init_sni_demux_service); !ok) return ok;
        if (cfg.acme) {
            auto h = init_acme_consumer(*cfg.acme, logs, std::move(hooks.acme));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        if (auto ok = add(cfg.reverse_tunnel, init_reverse_tunnel_service); !ok) return ok;
        if (auto ok = add(cfg.bridge, init_bridge_service); !ok) return ok;
        if (auto ok = add(cfg.tor, init_tor_service); !ok) return ok;
        for (auto const& service : cfg.plugins) {
            // Mounted handlers belong to the HTTP control executor. Their
            // directory and cache outlive the ordinary service stop phase.
            if (!service.control_http.empty()) continue;
            auto profile = relay::plugin::load_service(service.spec);
            if (!profile) { stop(); return std::unexpected(service.name + ": " + profile.error()); }
            if (!hooks.executor && nx_service_listener((*profile)->api->service)) {
                listener_io_ = std::make_unique<corosio::io_context>(corosio::unsafe_io_options());
                hooks.executor = listener_io_.get();
            }
            auto handle = svc_detail::start_plugin_service(std::move(*profile), logs, service.name, hooks.executor);
            if (!handle) { stop(); return std::unexpected(std::move(handle.error())); }
            services_.push_back(std::move(*handle));
        }
        if (!hooks.defer_admission) publish_listeners();
        return {};
    }

    auto OptionalServicesRuntime::publish_listeners(this OptionalServicesRuntime& self) -> void {
        // No service may receive traffic until the complete generation has
        // acquired its bindings, identities and certificate providers.
        for (auto const& svc : self.services_)
            if (auto state = svc.get_if<svc_detail::PluginServiceState>(); state && state->activate)
                state->activate(state->listener.state.get());
    }

    auto OptionalServicesRuntime::listener_info(this OptionalServicesRuntime const& self, std::string_view name)
        noexcept -> ListenerInfo const* {
        for (auto const& svc : self.services_)
            if (auto state = svc.get_if<svc_detail::PluginServiceState>(); state && state->listener.state && state->name == name)
                return &state->info;
        return nullptr;
    }

    auto OptionalServicesRuntime::listener_metrics(this OptionalServicesRuntime const& self, std::string_view name)
        noexcept -> std::optional<ListenerMetrics> {
        for (auto const& svc : self.services_) {
            auto state = svc.get_if<svc_detail::PluginServiceState>();
            if (!state || !state->listener.state || state->name != name) continue;
            auto api = nx_service_listener(state->profile->api->service);
            if (!api || api->size < offsetof(nx_service_listener_v1, snapshot) + sizeof(api->snapshot) ||
                !api->snapshot) break;
            ListenerMetrics data{};
            api->snapshot(state->profile->configuration, &data);
            return data;
        }
        return std::nullopt;
    }

    auto OptionalServicesRuntime::start_certificate_providers(
        std::span<config::CertificateProviderConfig const> providers,
        CertificateProviderScope const& scope,
        logging::Runtime& logs) -> std::expected<void, std::string> {
        for (auto const& cp : providers) {
            auto h = init_tailscale_certificate_provider(cp, logs, scope.find(cp.name));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        return {};
    }

    auto OptionalServicesRuntime::poll(std::uint64_t now_ms, logging::Runtime& logs) noexcept -> void {
        for (auto& svc : services_) {
            if (svc.tick && svc.state) svc.tick(svc.state.get(), now_ms, logs);
        }
    }

    auto OptionalServicesRuntime::network_changed(this OptionalServicesRuntime& self) noexcept -> void {
        for (auto const& svc : self.services_)
            if (auto state = svc.get_if<svc_detail::PluginServiceState>(); state && state->cancel)
                state->cancel(state->listener.state.get(), true);
    }

    auto OptionalServicesRuntime::stop() noexcept -> void {
        // All listeners using this executor must close admission before any
        // destructor drives pending completions for its own operations.
        for (auto const& svc : services_ | std::views::reverse)
            if (auto state = svc.get_if<svc_detail::PluginServiceState>(); state && state->cancel)
                state->cancel(state->listener.state.get(), false);
        while (!services_.empty()) services_.pop_back();
        listener_io_.reset();
    }
}
