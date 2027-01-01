export module cli.svc_acme_alpn;
import std;
import containers.flat_hash_map;
import capy;
import corosio;
import tls.server_credential;

export namespace cli::acme_detail {
    inline auto normalize_sni_domain(std::string_view domain) -> std::string {
        while (!domain.empty() && domain.back() == '.') domain.remove_suffix(1);
        std::string out(domain);
        for (char& c : out) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        return out;
    }

    // Per-SNI TLS-ALPN-01 challenge certificate registry so multi-domain orders can
    // concurrently present the exact validation certificate requested by the ACME CA.
    class Alpn01CertRegistry {
        mutable std::mutex mu_;
        containers::FlatHashMap<std::string, std::shared_ptr<tls::AtomicServerCredential>,
            containers::FlatStringHash, std::equal_to<>> by_sni_;
        std::shared_ptr<tls::AtomicServerCredential> fallback_;
    public:
        auto put_pem(std::string_view domain, std::string_view cert_pem, std::string_view key_pem) -> bool {
            auto holder = std::make_shared<tls::AtomicServerCredential>();
            if (!holder->update_pem(cert_pem, key_pem)) return false;
            auto key = normalize_sni_domain(domain);
            std::lock_guard lk(mu_);
            by_sni_[key] = holder;
            fallback_ = std::move(holder);
            return true;
        }

        auto clear() noexcept -> void {
            std::lock_guard lk(mu_);
            by_sni_.clear();
            fallback_.reset();
        }

        [[nodiscard]] auto clone_for_sni(std::string_view sni) const
            -> std::expected<tls::ServerCredential, tls::ServerCredentialError> {
            std::shared_ptr<tls::AtomicServerCredential> holder;
            {
                std::lock_guard lk(mu_);
                if (!sni.empty()) {
                    auto key = normalize_sni_domain(sni);
                    if (auto it = by_sni_.find(key); it != by_sni_.end()) holder = it->second;
                }
                if (!holder) holder = fallback_;
            }
            if (!holder) return std::unexpected(tls::ServerCredentialError::invalid_state);
            return holder->clone_current();
        }
    };

    inline auto extract_client_hello_sni_from_record(std::span<std::uint8_t const> buf) -> std::optional<std::string> {
        if (buf.size() < 9 || buf[0] != 0x16) return std::nullopt;
        std::size_t const rec_len = (std::size_t(buf[3]) << 8) | buf[4];
        if (buf.size() < 5 + rec_len) return std::nullopt;
        auto hs = buf.subspan(5, rec_len);
        if (hs.size() < 4 || hs[0] != 0x01) return std::nullopt;
        std::size_t const hs_len = (std::size_t(hs[1]) << 16) | (std::size_t(hs[2]) << 8) | hs[3];
        if (hs.size() < 4 + hs_len) return std::nullopt;
        auto body = hs.subspan(4, hs_len);
        std::size_t pos = 0;
        if (body.size() < 35) return std::nullopt;
        pos += 34; // legacy_version (2) + random (32)
        std::size_t const sid_len = body[pos++];
        if (pos + sid_len + 2 > body.size()) return std::nullopt;
        pos += sid_len;
        std::size_t const cs_len = (std::size_t(body[pos]) << 8) | body[pos + 1];
        pos += 2;
        if (pos + cs_len + 1 > body.size()) return std::nullopt;
        pos += cs_len;
        std::size_t const comp_len = body[pos++];
        if (pos + comp_len + 2 > body.size()) return std::nullopt;
        pos += comp_len;
        std::size_t const ext_total = (std::size_t(body[pos]) << 8) | body[pos + 1];
        pos += 2;
        if (pos + ext_total > body.size()) return std::nullopt;
        std::size_t const ext_end = pos + ext_total;
        while (pos + 4 <= ext_end) {
            std::uint16_t const ext_type = (std::uint16_t(body[pos]) << 8) | body[pos + 1];
            std::size_t const ext_len = (std::size_t(body[pos + 2]) << 8) | body[pos + 3];
            pos += 4;
            if (pos + ext_len > ext_end) return std::nullopt;
            if (ext_type == 0x0000 && ext_len >= 5) {
                auto ext = body.subspan(pos, ext_len);
                std::size_t const list_len = (std::size_t(ext[0]) << 8) | ext[1];
                std::size_t ep = 2;
                if (ep + list_len <= ext.size()) {
                    std::size_t const list_end = ep + list_len;
                    while (ep + 3 <= list_end) {
                        std::uint8_t const name_type = ext[ep];
                        std::size_t const name_len = (std::size_t(ext[ep + 1]) << 8) | ext[ep + 2];
                        ep += 3;
                        if (ep + name_len > list_end) break;
                        if (name_type == 0x00 && name_len > 0 && name_len <= 255) {
                            return std::string(reinterpret_cast<char const*>(ext.data() + ep), name_len);
                        }
                        ep += name_len;
                    }
                }
            }
            pos += ext_len;
        }
        return std::nullopt;
    }

    struct PeekedClientHello {
        std::string sni;
        std::vector<std::uint8_t> raw_bytes;
    };

    inline auto peek_client_hello_sni(corosio::tcp_socket& sock, std::chrono::steady_clock::time_point deadline)
        -> capy::task<std::optional<PeekedClientHello>> {
        std::vector<std::uint8_t> raw;
        raw.reserve(512);
        std::array<std::uint8_t, 2048> chunk{};
        std::size_t expected_len = 5;
        while (raw.size() < 16389 && std::chrono::steady_clock::now() < deadline) {
            auto [ec, n] = co_await corosio::timeout(sock.read_some(capy::mutable_buffer(chunk.data(), chunk.size())), deadline);
            if (ec || n == 0) break;
            auto take = std::min<std::size_t>(n, 16389 - raw.size());
            raw.insert(raw.end(), chunk.begin(), chunk.begin() + static_cast<std::ptrdiff_t>(take));
            if (raw.size() >= 5) {
                if (raw[0] != 0x16) break;
                expected_len = 5 + ((std::size_t(raw[3]) << 8) | raw[4]);
                if (expected_len > 16389 || raw.size() >= expected_len) break;
            }
        }
        if (raw.empty()) co_return std::nullopt;
        auto sni = extract_client_hello_sni_from_record(raw);
        co_return PeekedClientHello{sni ? std::move(*sni) : std::string{}, std::move(raw)};
    }
}
