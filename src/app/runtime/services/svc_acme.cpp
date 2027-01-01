module cli.proxy_services;
import std;
import acme.store;
import config;
import logging;
import logging.cli;
import platform.os_fs;

namespace cli {
    namespace {
        struct AcmeConsumer {
            std::filesystem::path dir;
            std::string file;
            std::vector<std::string> domains;
            AcmeHooks hooks;
            platform::OsFileStat stamp{};
            std::uint64_t next_check = 0;

            // Only swap a complete, current pair covering all configured SANs.
            // Keep the previous generation if the file disappears or is invalid.
            auto reload(logging::Runtime& logs) -> void {
                auto current = platform::stat_file(file, false);
                if (current == stamp) return;
                stamp = current;
                if (!current.is_regular) return;
                auto pair = acme::CertificateStore::load_from_dir(dir);
                if (!pair) {
                    logs.emit(logging::Level::warn, logging::Domain::core, 108, {},
                        "ACME credential rejected: {}", pair.error());
                    return;
                }
                auto now = std::chrono::duration_cast<std::chrono::seconds>(
                    std::chrono::system_clock::now().time_since_epoch()).count();
                if (!acme::CertificateStore::valid_for(*pair, now, 0, domains)) {
                    if (pair->not_before_epoch > now) stamp = {};
                    logs.emit(logging::Level::warn, logging::Domain::core, 108, {},
                        "ACME credential is outside its validity period or does not cover configured domains");
                    return;
                }
                auto gen = cert_provider_detail::update_credential_pem(hooks.shared_credential, pair->cert_pem, pair->key_pem);
                if (!gen) {
                    logs.emit(logging::Level::warn, logging::Domain::core, 108, {}, "ACME credential rejected: {}", gen.error());
                    return;
                }
                if (hooks.on_credential_updated) hooks.on_credential_updated(pair->cert_pem, pair->key_pem);
                logs.emit(logging::Level::info, logging::Domain::core, 102, {}, "ACME credential loaded (generation={})", *gen);
            }
        };

        auto tick_acme_consumer(void* raw, std::uint64_t now, logging::Runtime& logs) noexcept -> void {
            auto& st = *static_cast<AcmeConsumer*>(raw);
            if (now < st.next_check) return;
            st.next_check = now + 1000;
            try { st.reload(logs); } catch (...) { st.stamp = {}; }
        }
    }

    auto init_acme_consumer(config::AcmeServiceConfig const& cfg, logging::Runtime& logs, AcmeHooks hooks)
        -> std::expected<ServiceHandle, std::string> {
        if (cfg.state_dir.empty() || cfg.domains.empty()) return std::unexpected("acme: state_dir and domains required");
        auto st = std::make_unique<AcmeConsumer>();
        st->dir = cfg.state_dir;
        st->file = (st->dir / "credential.pem").string();
        st->domains = cfg.domains;
        if (!hooks.shared_credential) hooks.shared_credential = cert_provider_detail::make_credential_erased();
        st->hooks = std::move(hooks);
        st->reload(logs);
        if (!cert_provider_detail::credential_generation(st->hooks.shared_credential))
            logs.emit(logging::Level::warn, logging::Domain::core, 108, {}, "Waiting for nxd acme watch to publish {}", st->file);
        return ServiceHandle::create(std::move(st), &tick_acme_consumer);
    }

    auto acme_credential_generation(ServiceHandle const& h) noexcept -> std::uint64_t {
        if (!h.state || h.tick != &tick_acme_consumer) return 0;
        return cert_provider_detail::credential_generation(static_cast<AcmeConsumer const*>(h.state.get())->hooks.shared_credential);
    }

    auto acme_has_valid_credential(ServiceHandle const& h) noexcept -> bool {
        return acme_credential_generation(h) != 0;
    }

    namespace cert_provider_detail {
        auto load_persisted_cert_bundle(std::string_view dir) -> std::optional<IssuedCertBundle> {
            if (dir.empty()) return std::nullopt;
            auto loaded = acme::CertificateStore::load_from_dir(std::filesystem::path(dir));
            if (!loaded) return std::nullopt;
            return IssuedCertBundle{std::move(loaded->cert_pem), std::move(loaded->key_pem),
                loaded->not_before_epoch, loaded->not_after_epoch, std::move(loaded->domains)};
        }
    }
}
