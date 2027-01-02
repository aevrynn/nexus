module cli.dns_transports;
import std;
import platform.wall_clock;
import config;
import dns.corosio_query;
import dns.tls_query;
import dns.https_query;
import dns.quic_query;
import cli.dns_proxy_tls;
import platform.os_fs;
import state.core;
import state.serde;
import tls.certificate_trust;
import tls.profiles;

namespace cli {
    namespace {
        auto hash_trust_anchors(tls::TrustAnchors const& anchors) -> std::expected<std::string, std::string> {
            if (anchors.views.empty()) return std::unexpected("empty DNS cache trust identity");
            if (anchors.views.size() == 1 && tls::detail::is_os_delegated_anchor(anchors.views[0])) {
                auto fp = tls::detail::os_delegated_trust_fingerprint();
                if (!fp) return std::string{};
                ::state::Bytes tagged;
                constexpr std::string_view prefix = "nx-os-trust-v1:";
                tagged.reserve(prefix.size() + fp->size());
                tagged.append_range(std::as_bytes(std::span(prefix)));
                tagged.append_range(std::as_bytes(std::span(*fp)));
                auto hash = ::state::fingerprint(tagged);
                return std::string(reinterpret_cast<char const*>(hash.data()), hash.size());
            }
            ::state::Bytes combined;
            std::size_t total = 0;
            for (auto const& v : anchors.views) total += 4 + v.size();
            combined.reserve(total);
            for (auto const& v : anchors.views) {
                ::state::append_le(combined, v.size(), 4);
                combined.append_range(std::as_bytes(v));
            }
            auto hash = ::state::fingerprint(combined);
            return std::string(reinterpret_cast<char const*>(hash.data()), hash.size());
        }
    }

    auto prepare_encrypted_dns_transport(config::DnsTls const& profile,config::TcpSocketOptions const& options,
        std::optional<std::chrono::milliseconds> connect_timeout,std::optional<std::size_t> proxy_outbound,
        dns::detail::TransportSnapshotRef snapshot,std::optional<std::string>* trust_identity_out,
        PinnedTrustAnchors const* pinned_anchors,PinnedTrustAnchors* trust_anchors_out,
        std::shared_ptr<platform::WallClock> const& clock)
        -> std::expected<dns::detail::ProtectedQuery,std::string> {
        if (trust_identity_out) trust_identity_out->reset();
        if (trust_anchors_out) trust_anchors_out->reset();
        std::optional<tls::ScopedPreloadedTrustAnchors> preloaded;
        if (!profile.ca_file.empty()) {
            if (!platform::is_absolute_path(profile.ca_file))
                return std::unexpected("TLS CA path must be absolute");
            tls::SharedTrustAnchors anchors;
            if (pinned_anchors && *pinned_anchors)
                anchors = std::static_pointer_cast<tls::TrustAnchors const>(*pinned_anchors);
            else {
                auto loaded = tls::load_shared_trust_bundle(profile.ca_file);
                if (!loaded) return std::unexpected("cannot load TLS CA bundle");
                anchors = std::move(*loaded);
            }
            if (trust_identity_out) {
                auto id = hash_trust_anchors(*anchors);
                if (!id) return std::unexpected(std::move(id.error()));
                *trust_identity_out = std::move(*id);
            }
            if (trust_anchors_out) *trust_anchors_out = anchors;
            preloaded.emplace(profile.ca_file, std::move(anchors));
        }
        switch (profile.transport) {
        case config::DnsSecurity::tls:
            if (proxy_outbound)
                return prepare_proxy_tls(profile.server_name,profile.ca_file,*proxy_outbound,snapshot,clock);
            return dns::make_tls_query(profile.server_name,profile.ca_file,options,connect_timeout.value_or(std::chrono::seconds(5)),clock);
        case config::DnsSecurity::https:
            if (proxy_outbound)
                return prepare_proxy_https(profile.server_name,profile.ca_file,profile.path,*proxy_outbound,snapshot,clock);
            return dns::make_https_query(profile.server_name,profile.ca_file,profile.path,options,connect_timeout,clock);
        case config::DnsSecurity::https3:
            return prepare_dns_https3(profile.server_name,profile.ca_file,profile.path,options.binding,connect_timeout,proxy_outbound,snapshot,clock);
        case config::DnsSecurity::quic:
            if (proxy_outbound)
                return prepare_proxy_quic(profile.server_name,profile.ca_file,*proxy_outbound,profile.early_data,snapshot,clock);
            return dns::make_quic_query(profile.server_name,profile.ca_file,options.binding,connect_timeout.value_or(std::chrono::seconds(5)),profile.early_data,{},clock);
        }
        std::unreachable();
    }
}
