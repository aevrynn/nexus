module cli.quic_application;
import std;
import config;
import relay;
import relay.quic_application_host;
import relay.quic_application_profile;
import cli.cert_reloader;
import cli.proxy_services;
import logging.cli;
import tls.ech_server;
import tls.server_credential;
import tls.profiles;
import corosio;

namespace cli::quic_application {
    Runtime::~Runtime() { stop(); }
    auto Runtime::configure(std::size_t index, config::InboundConfig const& entry,
                            std::shared_ptr<void> const& acme, cli::CertReloaderHub* reloaders,
                            logging::Runtime const* logs) -> std::expected<void, std::string> {
        if (!entry.quic_app) return {};
        if (index >= listeners_.size() || listeners_[index]) return std::unexpected("invalid QUIC listener index");
        auto const& cfg = *entry.quic_app;
        auto binding = relay::quic_app::Binding::load(cfg);
        if (!binding) return std::unexpected(entry.name + " " + binding.error());
        auto listener = std::make_unique<Listener>();
        auto& profile = listener->profile;
        profile.binding = std::move(*binding);
        using Label = config::QuicAppInbound::Label;
        using Protocol = relay::TrafficProtocol;
        if (cfg.label == Label::tuic) profile.labels = {Protocol::tuic, Protocol::tuic_udp};
        if (cfg.label == Label::hysteria2) profile.labels = {Protocol::hysteria2, Protocol::hysteria2_udp};
        if (!cfg.certificate_provider.empty()) {
            auto provider = cli::resolve_certificate_provider(cfg.certificate_provider, acme);
            if (!provider) return std::unexpected("QUIC certificate provider is unavailable");
            profile.current = std::static_pointer_cast<tls::AtomicServerCredential>(std::move(provider));
        } else if (cfg.cert_hot_reload) {
            if (!reloaders) return std::unexpected("QUIC certificate reload is unavailable");
            auto watching = reloaders->watch(cfg.certificate_file, cfg.private_key_file, logs);
            if (!watching) return std::unexpected(watching.error());
            profile.current = std::static_pointer_cast<tls::AtomicServerCredential>(*watching);
        } else {
            auto credential = tls::load_server_credential(cfg.certificate_file, cfg.private_key_file);
            if (!credential) return std::unexpected(credential.error());
            profile.credential.emplace(std::move(*credential));
        }
        if (!cfg.ech_key_file.empty()) {
            auto ech = tls::load_ech_server_keys_file(cfg.ech_key_file);
            if (!ech) return std::unexpected(ech.error());
            profile.ech = std::move(*ech);
        }
        listener->address = cfg.listen_address;
        listeners_[index] = std::move(listener);
        return {};
    }

    auto Runtime::start(std::size_t index, relay::Server& server, std::uint16_t port, bool ipv6, unsigned count)
        -> std::expected<std::uint16_t, std::string> {
        if (index >= listeners_.size() || !listeners_[index]) return std::unexpected("QUIC listener not configured");
        auto& listener = *listeners_[index];
        listener.host = std::make_unique<relay::quic_app::Host>(server, listener.profile);
        corosio::endpoint local;
        if (ipv6) local = {corosio::ipv6_address(listener.address), port};
        else {
            corosio::ipv4_address::bytes_type bytes{};
            std::copy_n(listener.address.data(), bytes.size(), bytes.begin());
            local = {corosio::ipv4_address(bytes), port};
        }
        auto result = listener.host->start(local, count);
        if (!result) {
            failure_ = result.error();
            listener.host.reset();
        }
        return result;
    }

    auto Runtime::queue_outbound_probe(std::size_t index, std::shared_ptr<relay::OutboundProbe> probe) -> bool {
        return index < listeners_.size() && listeners_[index] && listeners_[index]->host &&
            listeners_[index]->host->queue_outbound_probe(std::move(probe));
    }
    auto Runtime::healthy() const noexcept -> bool {
        return std::ranges::all_of(listeners_, [](auto const& item) {
            return !item || !item->host || item->host->healthy();
        });
    }
    auto Runtime::failure() const -> std::optional<std::string> {
        if (failure_) return failure_;
        for (auto const& item : listeners_)
            if (item && item->host) if (auto error = item->host->failure()) return error;
        return {};
    }
    auto Runtime::stop() noexcept -> void {
        for (auto& item : listeners_) if (item && item->host) item->host->stop();
    }
}
