module cli.quic_application;
import std;
import config;
import relay;
import relay.quic_application_host;
import relay.quic_application_profile;
import cli.cert_reloader;
import cli.quic_listener_tls;
import logging.cli;
import tls.ech_server;
import tls.server_credential;
import corosio;

namespace cli::quic_application {
    Runtime::~Runtime() { stop(); }
    auto Runtime::configure(std::size_t index, config::InboundConfig const& entry,
                            cli::CertReloaderHub* reloaders,
                            logging::Runtime const* logs) -> std::expected<void, std::string> {
        if (!entry.quic_app && !entry.http3_datagrams) return {};
        if (index >= listeners_.size() || listeners_[index]) return std::unexpected("invalid QUIC listener index");
        auto listener = std::make_unique<Listener>();
        if (entry.http3_datagrams) {
#ifdef NEXUS_ENABLE_MASQUE
            auto configured = configure_http3(*listener, *entry.http3_datagrams, reloaders, logs);
            if (!configured) return std::unexpected(std::move(configured.error()));
            listeners_[index] = std::move(listener);
            return {};
#else
            return std::unexpected("HTTP/3 tunnel listener is unavailable in this build");
#endif
        }
        auto const& cfg = *entry.quic_app;
        auto binding = relay::quic_app::Binding::load(cfg);
        if (!binding) return std::unexpected(entry.name + " " + binding.error());
        auto& profile = listener->profile.emplace();
        profile.binding = std::move(*binding);
        using Label = config::QuicAppInbound::Label;
        using Protocol = relay::TrafficProtocol;
        if (cfg.label == Label::tuic) profile.labels = {Protocol::tuic, Protocol::tuic_udp};
        if (cfg.label == Label::hysteria2) profile.labels = {Protocol::hysteria2, Protocol::hysteria2_udp};
        auto tls = prepare_quic_listener_tls(cfg.certificate_file, cfg.private_key_file, cfg.certificate_provider,
            cfg.ech_key_file, cfg.cert_hot_reload, reloaders, logs);
        if (!tls) return std::unexpected(std::move(tls.error()));
        profile.credential = std::move(tls->credential);
        profile.current = std::move(tls->current);
        profile.ech = std::move(tls->ech);
        listener->address = cfg.listen_address;
        listeners_[index] = std::move(listener);
        return {};
    }

    auto Runtime::start(std::size_t index, relay::Server& server, std::uint16_t port, bool ipv6, unsigned count)
        -> std::expected<std::uint16_t, std::string> {
        if (index >= listeners_.size() || !listeners_[index]) return std::unexpected("QUIC listener not configured");
        auto& listener = *listeners_[index];
        auto local = local_endpoint(listener.address, port, ipv6);
#ifdef NEXUS_ENABLE_MASQUE
        if (listener.http3) return start_http3(*listener.http3, server, local, count);
#endif
        listener.host = std::make_unique<relay::quic_app::Host>(server, *listener.profile);
        auto result = listener.host->start(local, count);
        if (!result) {
            failure_ = result.error();
            listener.host.reset();
        }
        return result;
    }

    auto Runtime::local_endpoint(std::array<std::uint8_t, 16> const& address, std::uint16_t port, bool ipv6)
        -> corosio::endpoint {
        if (ipv6) return {corosio::ipv6_address(address), port};
        corosio::ipv4_address::bytes_type bytes{};
        std::copy_n(address.begin(), bytes.size(), bytes.begin());
        return {corosio::ipv4_address(bytes), port};
    }

    auto Runtime::queue_outbound_probe(std::size_t index, std::shared_ptr<relay::OutboundProbe> probe) -> bool {
        if (index >= listeners_.size() || !listeners_[index]) return false;
        auto& listener = *listeners_[index];
#ifdef NEXUS_ENABLE_MASQUE
        if (listener.http3) return listener.http3->workers.queue_outbound_probe(probe);
#endif
        return listener.host && listener.host->queue_outbound_probe(std::move(probe));
    }
    auto Runtime::healthy() const noexcept -> bool {
#ifdef NEXUS_ENABLE_MASQUE
        if (!std::ranges::all_of(http3_endpoints_, [](auto const& item) { return item->workers.healthy(); }))
            return false;
#endif
        return std::ranges::all_of(listeners_, [](auto const& item) {
#ifdef NEXUS_ENABLE_MASQUE
            if (item && item->http3) return item->http3->workers.healthy();
#endif
            return !item || !item->host || item->host->healthy();
        });
    }
    auto Runtime::failure() const -> std::optional<std::string> {
        if (failure_) return failure_;
        for (auto const& item : listeners_) {
            if (!item) continue;
            if (item->host) {
                if (auto error = item->host->failure()) return error;
            }
#ifdef NEXUS_ENABLE_MASQUE
            if (item->http3) {
                if (auto error = item->http3->workers.failure()) return error;
            }
#endif
        }
#ifdef NEXUS_ENABLE_MASQUE
        for (auto const& item : http3_endpoints_)
            if (auto error = item->workers.failure()) return error;
#endif
        return {};
    }
    auto Runtime::stop() noexcept -> void {
#ifdef NEXUS_ENABLE_MASQUE
        for (auto& item : http3_endpoints_) stop_http3(*item);
#endif
        for (auto& item : listeners_) {
            if (!item) continue;
#ifdef NEXUS_ENABLE_MASQUE
            if (item->http3) stop_http3(*item->http3);
#endif
            if (item->host) item->host->stop();
        }
    }

#ifdef NEXUS_ENABLE_MASQUE
    auto Runtime::endpoint_count() const noexcept -> std::size_t { return http3_endpoints_.size(); }

    auto Runtime::endpoint_bound_port(std::size_t index) const noexcept -> std::uint16_t {
        return index < http3_endpoints_.size() ? http3_endpoints_[index]->bound_port : 0;
    }

    auto Runtime::endpoint_device_name(std::size_t index) const -> std::string {
        return index < http3_endpoints_.size() && http3_endpoints_[index]->ip
            ? http3_endpoints_[index]->ip->device_name() : std::string{};
    }

    auto Runtime::endpoint_healthy(std::size_t index) const noexcept -> bool {
        if (index >= http3_endpoints_.size()) return false;
        auto const& item = *http3_endpoints_[index];
        return item.bound_port && !item.workers.stopping() && item.workers.healthy();
    }
#else
    auto Runtime::configure_endpoint(std::string_view, config::Http3ServerEndpoint const&,
        CertReloaderHub*, logging::Runtime const*) -> std::expected<std::size_t, std::string> {
        return std::unexpected("HTTP/3 tunnel endpoint is unavailable in this build");
    }
    auto Runtime::start_endpoints(std::shared_ptr<relay::Server>, unsigned)
        -> std::expected<std::vector<std::uint16_t>, std::string> { return {}; }
    auto Runtime::endpoint_count() const noexcept -> std::size_t { return 0; }
    auto Runtime::endpoint_bound_port(std::size_t) const noexcept -> std::uint16_t { return 0; }
    auto Runtime::endpoint_device_name(std::size_t) const -> std::string { return {}; }
    auto Runtime::endpoint_healthy(std::size_t) const noexcept -> bool { return false; }
#endif
}
