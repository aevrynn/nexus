module cli.proxy_services;
import std;
import cli.tailscale_outbound;
import config;
import functional;
import logging;
import logging.cli;

namespace cli {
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
            auto root = tailscale_outbound::cert_state_dir(endpoint_tag);
            if (root.empty() || domain.empty()) return {};
            return (std::filesystem::path(root) / "certs" / sanitize_domain_dir(domain)).string();
        }

        struct TailscaleCertProviderState {
            std::string name;
            std::string endpoint_tag;
            std::shared_ptr<void> credential;
            mutable std::mutex mu;
            std::string acme_directory_url = "https://acme-v02.api.letsencrypt.org/directory";
            std::string acme_ca_file;
            std::int64_t renew_before_seconds = 30 * 24 * 3600;
            std::uint64_t last_poll_ms = 0;
            std::uint64_t next_issue_after_ms = 0;
            std::uint64_t issue_backoff_ms = 5000;
            std::size_t last_cert_hash = 0;
            std::int64_t last_not_after = 0;
            std::atomic<bool> issuance_in_flight{false};
            std::jthread issuer_thread;

            ~TailscaleCertProviderState() {
                if (issuer_thread.joinable()) {
                    issuer_thread.request_stop();
                    issuer_thread.join();
                }
            }

            auto publish_validated_bundle(std::string_view domain, cert_provider_detail::IssuedCertBundle const& bundle,
                                          bool persist_disk, logging::Runtime* logs, std::uint64_t expected_generation = 0)
                -> std::expected<std::uint64_t, std::string> {
                // M-10: Validate PEM pair on a temporary slot AND authorize/store against Tailscale CertDomains
                // and endpoint generation BEFORE mutating the live TLS AtomicServerCredential!
                if (auto valid = cert_provider_detail::validate_credential_pem(bundle.cert_pem, bundle.key_pem); !valid)
                    return std::unexpected(valid.error());
                tailscale_outbound::CertPem cert;
                cert.cert_pem = bundle.cert_pem;
                cert.key_pem = bundle.key_pem;
                cert.not_before_epoch = bundle.not_before_epoch;
                cert.not_after_epoch = bundle.not_after_epoch;
                cert.domains = bundle.domains.empty() ? std::vector<std::string>{std::string(domain)} : bundle.domains;
                std::uint64_t published_gen = 0;
                std::string authorized_state_dir;
                auto commit_tls = [&](std::string_view state_dir) -> std::expected<void, std::string> {
                    auto gen = cert_provider_detail::update_credential_pem(credential, bundle.cert_pem, bundle.key_pem);
                    if (!gen) return std::unexpected(gen.error());
                    published_gen = *gen;
                    authorized_state_dir.assign(state_dir);
                    return {};
                };
                if (auto stored = tailscale_outbound::cert_store_for_generation(
                        endpoint_tag, expected_generation, domain, std::move(cert), commit_tls); !stored)
                    return std::unexpected(stored.error());
                if (persist_disk && !authorized_state_dir.empty() && !domain.empty()) {
                    auto dir = (std::filesystem::path(authorized_state_dir) / "certs" / sanitize_domain_dir(domain)).string();
                    (void)cert_provider_detail::save_persisted_cert_bundle(dir, bundle);
                }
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
                std::optional<tailscale_outbound::CertPem> found;
                std::string matched_domain;
                auto const expected_gen = tailscale_outbound::endpoint_generation(endpoint_tag);
                auto domains = tailscale_outbound::cert_domains(endpoint_tag);
                if (!sni.empty()) {
                    found = tailscale_outbound::cert_get(endpoint_tag, sni, now_epoch);
                    matched_domain.assign(sni);
                } else {
                    for (auto const& dom : domains) {
                        found = tailscale_outbound::cert_get(endpoint_tag, dom, now_epoch);
                        if (found) { matched_domain = dom; break; }
                    }
                }
                if (!found) {
                    std::vector<std::string> disk_candidates;
                    if (!sni.empty()) disk_candidates.emplace_back(sni);
                    else disk_candidates = domains;
                    for (auto const& dom : disk_candidates) {
                        auto dir = cert_cache_dir_for(endpoint_tag, dom);
                        auto persisted = cert_provider_detail::load_persisted_cert_bundle(dir);
                        if (!persisted) continue;
                        if (persisted->not_after_epoch <= now_epoch) continue;
                        auto pub = publish_validated_bundle(dom, *persisted, false, logs, expected_gen);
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
                if (auto committed = tailscale_outbound::cert_commit_cached_for_generation(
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

            auto needs_issuance_now(std::vector<std::string> const& domains) const -> bool {
                if (domains.empty()) return false;
                auto now_epoch = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                std::int64_t renew_before = 30 * 24 * 3600;
                {
                    std::lock_guard lk(mu);
                    renew_before = renew_before_seconds;
                }
                for (auto const& dom : domains) {
                    if (!tailscale_outbound::cert_get(endpoint_tag, dom, now_epoch, renew_before))
                        return true;
                }
                return cert_provider_detail::credential_generation(credential) == 0;
            }

            auto run_issuance_once(std::vector<std::string> const& domains, logging::Runtime* logs,
                                   std::stop_token stop) -> std::expected<std::uint64_t, std::string> {
                if (domains.empty()) return std::unexpected("no Tailscale CertDomains discovered");
                auto const expected_gen = tailscale_outbound::endpoint_generation(endpoint_tag);
                if (expected_gen == 0)
                    return std::unexpected("Tailscale endpoint '" + endpoint_tag + "' is not active");
                std::string dir_url, ca_file;
                std::int64_t renew_before = 30 * 24 * 3600;
                {
                    std::lock_guard lk(mu);
                    dir_url = acme_directory_url;
                    ca_file = acme_ca_file;
                    renew_before = renew_before_seconds;
                }
                auto cache_dir = cert_cache_dir_for(endpoint_tag, domains.front());
                auto publish_dns01 = [tag = endpoint_tag, stop](std::string_view dom, std::string_view txt) -> bool {
                    if (stop.stop_requested()) return false;
                    // Completion may outlive issuance after cancellation or timeout.
                    struct Reply {
                        std::mutex mutex;
                        std::condition_variable_any ready;
                        std::optional<bool> ok;
                    };
                    auto reply = std::make_shared<Reply>();
                    auto dl = std::chrono::steady_clock::now() + std::chrono::seconds(15);
                    tailscale_outbound::cert_set_dns_txt(tag, dom, txt, dl,
                        [reply](std::expected<void, std::string> res) {
                            {
                                std::lock_guard lock(reply->mutex);
                                reply->ok = res.has_value();
                            }
                            reply->ready.notify_one();
                        });
                    std::unique_lock lock(reply->mutex);
                    return reply->ready.wait_until(lock, stop, dl, [&] { return reply->ok.has_value(); }) &&
                           !stop.stop_requested() && *reply->ok;
                };
                auto issued = cert_provider_detail::issue_dns01_cert_bundle(
                    dir_url, cache_dir, ca_file, domains, renew_before, publish_dns01, stop);
                if (!issued) return std::unexpected(issued.error());
                std::uint64_t gen = 0;
                for (auto const& dom : domains) {
                    auto pub = publish_validated_bundle(dom, *issued, true, logs, expected_gen);
                    if (!pub) return std::unexpected(pub.error());
                    gen = *pub;
                }
                return gen;
            }

            auto record_issuance_failure(std::uint64_t now_ms, logging::Runtime& logs, std::string_view reason) noexcept -> void {
                try {
                    std::lock_guard lk(mu);
                    next_issue_after_ms = now_ms + issue_backoff_ms;
                    issue_backoff_ms = std::min<std::uint64_t>(issue_backoff_ms * 2, 300000);
                } catch (...) {}
                try {
                    logs.emit(logging::Level::warn, logging::Domain::core, 108, {},
                        "Tailscale certificate-provider '{}' issuance attempt failed: {}", name, reason);
                } catch (...) {}
            }

            auto maybe_start_async_issuance(std::uint64_t now_ms, logging::Runtime& logs) -> void {
                if (issuance_in_flight.load(std::memory_order_acquire)) return;
                auto domains = tailscale_outbound::cert_domains(endpoint_tag);
                if (!needs_issuance_now(domains)) return;
                {
                    std::lock_guard lk(mu);
                    if (now_ms < next_issue_after_ms) return;
                }
                if (issuer_thread.joinable()) issuer_thread.join();
                if (issuance_in_flight.exchange(true, std::memory_order_acq_rel)) return;
                try {
                    issuer_thread = std::jthread([this, domains = std::move(domains), &logs](std::stop_token stop) noexcept {
                        struct ClearInFlight {
                            std::atomic<bool>& flag;
                            ~ClearInFlight() { flag.store(false, std::memory_order_release); }
                        } clear_guard{issuance_in_flight};
                        auto now_epoch_ms = []() noexcept -> std::uint64_t {
                            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                std::chrono::steady_clock::now().time_since_epoch()).count());
                        };
                        try {
                            auto res = run_issuance_once(domains, &logs, stop);
                            auto const finished_ms = now_epoch_ms();
                            if (res) {
                                std::lock_guard lk(mu);
                                issue_backoff_ms = 5000;
                                next_issue_after_ms = finished_ms + 60000;
                            } else {
                                record_issuance_failure(finished_ms, logs, res.error());
                            }
                        } catch (std::exception const& e) {
                            record_issuance_failure(now_epoch_ms(), logs, e.what());
                        } catch (...) {
                            record_issuance_failure(now_epoch_ms(), logs, "unexpected issuance exception");
                        }
                    });
                } catch (std::exception const& e) {
                    issuance_in_flight.store(false, std::memory_order_release);
                    record_issuance_failure(now_ms, logs, e.what());
                } catch (...) {
                    issuance_in_flight.store(false, std::memory_order_release);
                    record_issuance_failure(now_ms, logs, "failed to start issuance thread");
                }
            }
        };

        auto tick_tailscale_cert_provider(void* raw, std::uint64_t now_ms, logging::Runtime& logs) noexcept -> void {
            auto* st = static_cast<TailscaleCertProviderState*>(raw);
            if (!st) return;
            if (st->last_poll_ms != 0 && now_ms - st->last_poll_ms < 500) return;
            st->last_poll_ms = now_ms;
            try {
                (void)st->sync_now({}, &logs);
                st->maybe_start_async_issuance(now_ms, logs);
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
        return st ? tailscale_outbound::cert_domains(st->endpoint_tag) : std::vector<std::string>{};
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
        return st->publish_validated_bundle(domain, bundle, true, nullptr);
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
        tailscale_outbound::cert_set_dns_txt(st->endpoint_tag, domain, txt_value, deadline, std::move(done));
    }

    auto tailscale_cert_provider_configure_acme(
        ServiceHandle& handle, std::string directory_url, std::string ca_file, std::int64_t renew_before_seconds) -> void {
        auto* st = static_cast<TailscaleCertProviderState*>(handle.state.get());
        if (!st) return;
        std::lock_guard lk(st->mu);
        if (!directory_url.empty()) st->acme_directory_url = std::move(directory_url);
        st->acme_ca_file = std::move(ca_file);
        st->renew_before_seconds = renew_before_seconds;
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
            auto h = init_acme_service(*cfg.acme, logs, std::move(hooks.acme));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        if (auto ok = add(cfg.reverse_tunnel, init_reverse_tunnel_service); !ok) return ok;
        if (auto ok = add(cfg.bridge, init_bridge_service); !ok) return ok;
        if (cfg.tor) {
            auto h = init_tor_service(*cfg.tor, logs, std::move(hooks.tor));
            if (!h) { stop(); return std::unexpected(std::move(h.error())); }
            services_.push_back(std::move(*h));
        }
        if (auto ok = add(cfg.derp_server, init_derp_server_service); !ok) return ok;
        return {};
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

    auto OptionalServicesRuntime::stop() noexcept -> void {
        while (!services_.empty()) services_.pop_back();
    }
}
