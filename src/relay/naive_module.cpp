module relay;
import std;
import proxy.v4;
import config;
import crypto;
import naive.padding;
import quic.http3_client_profile;
import quic.transport_options;
import rulefile;
import tls.profiles;
import tls.fingerprint;
import tls.connector;
import corosio;
import :quic_ech;
import :naive_outbound_common;
import :naive_outbound_h3;
import :naive_outbound_h2;

namespace relay {
#ifdef NEXUS_PROTOCOL_MODULES
#define make_naive_factory nx_naive
#endif
    auto make_naive_factory(config::NaiveOutbound const& cfg, bool dns_available) -> std::expected<TunnelFactory, std::string> {
        using namespace naive_out_detail;
        if ((cfg.ech.dns || !cfg.ech.config_file.empty()) && cfg.fingerprint == config::TlsFingerprint::tls12)
            return std::unexpected("NaiveProxy ECH requires TLS 1.3");
        auto ech = quic_ech::Profile::load(cfg.ech, cfg.server_name, dns_available);
        if (!ech) return std::unexpected(ech.error());
        auto pw = rulefile::read_password_file(cfg.password_file);
        if (!pw) return std::unexpected("NaiveProxy password-file: " + pw.error());
        struct Wipe {
            std::string& s;
            ~Wipe() { if (!s.empty()) crypto::cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(s.data()), s.size())); }
        } wipe{*pw};
        auto auth = naive::make_basic_auth(cfg.username, *pw);
        std::uint16_t kx = cfg.key_exchange == config::TlsKeyExchange::x25519 ? 0x001d : 0x11ec;
        bool hybrid_only = cfg.key_exchange == config::TlsKeyExchange::x25519_mlkem768_only;
        std::vector<std::string_view> alpn;
        if (!cfg.alpn.empty()) {
            alpn.reserve(cfg.alpn.size());
            for (auto const& proto : cfg.alpn) alpn.emplace_back(proto);
        } else {
            alpn.push_back(cfg.protocol == config::NaiveProtocol::h3 ? "h3" : "h2");
        }
        auto tls_id = tls::ClientProfile::load(cfg.server_name, cfg.ca_file, kx, hybrid_only, alpn);
        if (!tls_id) return std::unexpected(tls_id.error());
        tls_id->certificate_pins = cfg.certificate_sha256;
        tls_id->tls_fragment = {
            .enabled = cfg.tls_fragment.enabled,
            .record_fragment = cfg.tls_fragment.record_fragment,
            .min_bytes = cfg.tls_fragment.min_bytes,
            .max_bytes = cfg.tls_fragment.max_bytes,
            .fallback_delay_ms = cfg.tls_fragment.fallback_delay_ms,
        };
        if (cfg.protocol == config::NaiveProtocol::h3) {
            quic::TransportOptions opts{std::chrono::milliseconds(cfg.handshake_timeout_ms),
                                        std::chrono::milliseconds(cfg.idle_timeout_ms), cfg.native_bytes, false};
            opts.receive_windows = {cfg.stream_window, cfg.stream_window, cfg.connection_window, cfg.connection_window};
            auto mp = make_h3_client_profile(*tls_id, cfg.server_name, cfg.port, opts, cfg.fingerprint);
            auto owner = std::make_unique<H3Profile>(
                cfg.host, cfg.port, std::move(auth), cfg.extra_headers, cfg.padding,
                cfg.bootstrap_index, cfg.connect_timeout_ms, cfg.max_sessions, cfg.tcp_options, std::move(mp), std::move(*ech));
            owner->rotation_ms = cfg.connection_rotation_ms;
            return make_h3_factory(std::move(owner), cfg.connect_timeout_ms, cfg.tcp_options.configured(), false);
        }
        auto shaped = tls::ShapedClientProfile::create(std::move(*tls_id), cfg.fingerprint);
        if (!shaped) return std::unexpected(shaped.error());
        bool fo = cfg.tcp_fast_open.value_or(cfg.tcp_options.tcp_fast_open.value_or(false));
        auto owner = std::make_unique<H2Profile>(
            cfg.host, cfg.port, std::move(auth), cfg.extra_headers, cfg.padding, false, fo,
            cfg.bootstrap_index, cfg.connect_timeout_ms, cfg.max_sessions, cfg.tcp_options, std::move(*shaped), std::move(*ech));
        owner->stream_window = cfg.stream_window;
        owner->connection_window = cfg.connection_window;
        owner->rotation_ms = cfg.connection_rotation_ms;
        return make_h2_factory(std::move(owner), cfg.connect_timeout_ms, cfg.tcp_options.configured() || fo);
    }
}
