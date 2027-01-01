export module cli.quic_listener_tls;
import std;
import cli.cert_reloader;
import cli.proxy_services;
import logging.cli;
import tls.ech_server;
import tls.profiles;
import tls.server_credential;

export namespace cli {
    struct QuicListenerTls {
        std::optional<tls::ServerCredential> credential;
        std::shared_ptr<tls::AtomicServerCredential> current;
        std::shared_ptr<tls::EchServerKeys const> ech;
    };

    [[gnu::cold]] inline auto prepare_quic_listener_tls(std::string const& certificate_file,
        std::string const& private_key_file, std::string_view provider, std::string const& ech_key_file,
        bool reload, CertReloaderHub* reloaders, logging::Runtime const* logs)
        -> std::expected<QuicListenerTls, std::string> {
        QuicListenerTls result;
        if (!provider.empty()) {
            auto resolved = resolve_certificate_provider(provider);
            if (!resolved) return std::unexpected("QUIC certificate provider is unavailable");
            result.current = std::static_pointer_cast<tls::AtomicServerCredential>(std::move(resolved));
        } else if (reload) {
            if (!reloaders) return std::unexpected("QUIC certificate reload is unavailable");
            auto watched = reloaders->watch(certificate_file, private_key_file, logs);
            if (!watched) return std::unexpected(std::move(watched.error()));
            result.current = std::static_pointer_cast<tls::AtomicServerCredential>(std::move(*watched));
        } else {
            auto credential = tls::load_server_credential(certificate_file, private_key_file);
            if (!credential) return std::unexpected(std::move(credential.error()));
            result.credential.emplace(std::move(*credential));
        }
        if (!ech_key_file.empty()) {
            auto ech = tls::load_ech_server_keys_file(ech_key_file);
            if (!ech) return std::unexpected(std::move(ech.error()));
            result.ech = std::move(*ech);
        }
        return result;
    }
}
