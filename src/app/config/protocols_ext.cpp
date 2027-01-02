module config;
import std;
import config.kdl_common;
import glaze;

namespace config {
    auto parse_quic_spki_der(std::string_view) -> std::expected<std::vector<std::uint8_t>, std::string>;
    auto dns_ipv4(std::string_view) -> std::optional<std::array<std::uint8_t,4>>;
    auto dns_ipv6(std::string_view) -> std::optional<std::array<std::uint8_t,16>>;
    auto dns_hostname(std::string_view) -> bool;
    auto parse_tcp_dial_option(glaze::KdlNode const&,TcpSocketOptions&) -> std::expected<bool,std::string>;
    auto parse_finalmask(glaze::KdlNode const&) -> std::expected<config::CarrierTransforms,std::string>;

    auto parse_quic_ech_field(kdl::Node const& field, QuicEchOptions& options) -> bool {
        if (field.name == "ech-query-server-name") {
            auto name = kdl::scalar(field);
            if (!options.query_server_name.empty() || !name || name->size() > 253 ||
                !dns_hostname(*name) || dns_ipv4(*name))
                return false;
            options.query_server_name = *name;
            return true;
        }
        if (options.dns || !options.config_file.empty()) return false;
        if (field.name == "ech-dns" && kdl::boolean(field) == true) { options.dns = true; return true; }
        if (field.name != "ech-config-file") return false;
        auto path = kdl::scalar(field);
        if (!path || !kdl::absolute_path(*path)) return false;
        options.config_file = *path;
        return true;
    }

    auto validate_quic_ech(QuicEchOptions const& ech, std::string_view name, bool has_dns)
        -> std::expected<void, std::string> {
        if (!ech.query_server_name.empty()) {
            if (!ech.dns) return kdl::error("ech-query-server-name requires ech-dns");
            if (ech.query_server_name.size() > 253 || !dns_hostname(ech.query_server_name) ||
                dns_ipv4(ech.query_server_name))
                return kdl::error("invalid ech-query-server-name");
        }
        if ((ech.dns || !ech.config_file.empty()) && (!dns_hostname(name) || dns_ipv4(name)))
            return kdl::error("QUIC ECH requires a DNS server-name");
        if (ech.dns) {
#ifdef NEXUS_DNS_RESPONSE
            if (!has_dns) return kdl::error("ech-dns requires configured DNS servers");
#else
            return kdl::error("ech-dns requires the dns-response feature");
#endif
        }
        (void)has_dns;
        return {};
    }

    using namespace config::kdl;

    auto parse_quic_tls_block(Node const& child, std::string& sni, std::string& ca,
                              TlsKeyExchange& exchange, TlsFingerprint& fp, QuicEchOptions& ech,
                              std::vector<std::array<std::uint8_t,32>>& pins,
                              std::string_view label,
                              std::vector<std::uint8_t>* remote_public_key_spki = nullptr,
                              bool require_explicit_verify_and_sni = true)
        -> std::expected<void, std::string> {
        if (child.tag || !child.arguments.empty() || !child.properties.empty())
            return error("invalid ", label, " TLS");
        bool verify = false, kx_seen = false, fp_seen = false;
        for (auto const& field : child.children) {
            auto val = scalar(field);
            if (field.name == "server-name" && sni.empty() && val && endpoint_name(*val)) sni = *val;
            else if (field.name == "ca-file" && ca.empty() && val && absolute_path(*val)) ca = *val;
            else if (remote_public_key_spki && field.name == "remote-public-key") {
                if (!remote_public_key_spki->empty() || !val)
                    return error("invalid or duplicate ", label, " TLS remote-public-key");
                auto parsed = parse_quic_spki_der(*val);
                if (!parsed) return error({"invalid ", label, " TLS remote-public-key: ", parsed.error()});
                *remote_public_key_spki = std::move(*parsed);
            } else if (field.name == "certificate-sha256") {
                if (auto ok = parse_certificate_sha256(field, pins); !ok) return std::unexpected(std::move(ok.error()));
            } else if (field.name == "key-exchange" && !kx_seen && val) {
                if (*val == "x25519") exchange = TlsKeyExchange::x25519;
                else if (*val == "x25519-mlkem768") exchange = TlsKeyExchange::x25519_mlkem768;
                else if (*val == "x25519-mlkem768-only") exchange = TlsKeyExchange::x25519_mlkem768_only;
                else return error("invalid ", label, " TLS key-exchange");
                kx_seen = true;
            } else if (field.name == "fingerprint" && !fp_seen && val) {
                auto parsed = parse_tls_fingerprint(*val);
                if (!parsed || *parsed == TlsFingerprint::tls12) return error("invalid ", label, " TLS fingerprint");
                fp = *parsed;
                fp_seen = true;
            } else if (field.name == "verify" && !verify && boolean(field) == true) verify = true;
            else if (!parse_quic_ech_field(field, ech))
                return error("unsupported or duplicate ", label, " TLS field");
        }
        if (!kx_seen && fingerprint_defaults_pq(fp))
            exchange = TlsKeyExchange::x25519_mlkem768;
        if (require_explicit_verify_and_sni && (!verify || sni.empty()))
            return error(label, " requires authenticated TLS");
        if (remote_public_key_spki && !remote_public_key_spki->empty()) {
            if (!ca.empty())
                return error(label, " TLS remote-public-key cannot be combined with ca-file");
            if (!pins.empty())
                return error(label, " TLS remote-public-key cannot be combined with certificate-sha256");
            if (ech.dns || !ech.config_file.empty() || !ech.query_server_name.empty())
                return error(label, " TLS remote-public-key cannot be combined with ECH");
        }
        return {};
    }

}
