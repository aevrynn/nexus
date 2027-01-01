module tls.client_credential;
import tls.handshake;
import rulefile;
import std;

namespace tls {
    namespace {
        auto map_error(ServerCredentialError error) noexcept -> ClientCredentialError {
            switch (error) {
            case ServerCredentialError::invalid_certificate: return ClientCredentialError::invalid_certificate;
            case ServerCredentialError::invalid_private_key: return ClientCredentialError::invalid_private_key;
            case ServerCredentialError::key_mismatch: return ClientCredentialError::key_mismatch;
            case ServerCredentialError::unsupported_key: return ClientCredentialError::unsupported_key;
            case ServerCredentialError::invalid_transcript: return ClientCredentialError::invalid_transcript;
            case ServerCredentialError::invalid_state: return ClientCredentialError::invalid_state;
            case ServerCredentialError::crypto_error: return ClientCredentialError::crypto_error;
            }
            return ClientCredentialError::crypto_error;
        }

        auto strip_optional_ec_params(std::string_view key_pem) noexcept -> std::string_view {
            auto trim = [](std::string_view v) {
                auto ws = [](char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; };
                while (!v.empty() && ws(v.front())) v.remove_prefix(1);
                while (!v.empty() && ws(v.back())) v.remove_suffix(1);
                return v;
            };
            key_pem = trim(key_pem);
            constexpr std::string_view begin = "-----BEGIN EC PARAMETERS-----";
            constexpr std::string_view end = "-----END EC PARAMETERS-----";
            if (key_pem.starts_with(begin)) {
                auto pos = key_pem.find(end, begin.size());
                if (pos != std::string_view::npos) {
                    key_pem.remove_prefix(pos + end.size());
                    key_pem = trim(key_pem);
                }
            }
            return key_pem;
        }

        auto put24(crypto::Bytes& out, std::size_t n) -> void {
            out.push_back(static_cast<std::uint8_t>(n >> 16));
            out.push_back(static_cast<std::uint8_t>(n >> 8));
            out.push_back(static_cast<std::uint8_t>(n));
        }
    }

    ClientCredential::ClientCredential(ServerCredential&& inner) noexcept : inner_(std::move(inner)) {}
    ClientCredential::~ClientCredential() noexcept { inner_.reset(); }
    ClientCredential::ClientCredential(ClientCredential&& other) noexcept : inner_(std::move(other.inner_)) {
        other.inner_.reset();
    }
    auto ClientCredential::operator=(ClientCredential&& other) noexcept -> ClientCredential& {
        if (this != &other) {
            inner_ = std::move(other.inner_);
            other.inner_.reset();
        }
        return *this;
    }

    auto ClientCredential::create(std::span<std::uint8_t const> certificate, std::span<std::uint8_t const> private_key)
        -> std::expected<ClientCredential, ClientCredentialError> {
        auto parsed = ServerCredential::create(certificate, private_key);
        if (!parsed) return std::unexpected(map_error(parsed.error()));
        return ClientCredential(std::move(*parsed));
    }

    auto ClientCredential::create_file_contents(std::span<std::uint8_t const> certificate, std::span<std::uint8_t const> private_key)
        -> std::expected<ClientCredential, ClientCredentialError> {
        std::string_view key_sv(reinterpret_cast<char const*>(private_key.data()), private_key.size());
        auto stripped = strip_optional_ec_params(key_sv);
        auto key_span = std::span<std::uint8_t const>(reinterpret_cast<std::uint8_t const*>(stripped.data()), stripped.size());
        auto parsed = ServerCredential::create_file_contents(certificate, key_span);
        if (!parsed) return std::unexpected(map_error(parsed.error()));
        return ClientCredential(std::move(*parsed));
    }

    auto ClientCredential::create_pem(std::string_view certificate_pem, std::string_view private_key_pem)
        -> std::expected<ClientCredential, ClientCredentialError> {
        if (certificate_pem.empty()) return std::unexpected(ClientCredentialError::invalid_certificate);
        if (private_key_pem.empty()) return std::unexpected(ClientCredentialError::invalid_private_key);
        crypto::Bytes key_copy(private_key_pem.begin(), private_key_pem.end());
        struct Wipe { crypto::Bytes& bytes; ~Wipe() { crypto::cleanse(bytes); } } wipe{key_copy};
        auto cert_bytes = std::span<std::uint8_t const>(
            reinterpret_cast<std::uint8_t const*>(certificate_pem.data()), certificate_pem.size());
        return create_file_contents(cert_bytes, key_copy);
    }

    auto ClientCredential::load_files(std::string_view certificate_path, std::string_view private_key_path)
        -> std::expected<ClientCredential, ClientCredentialError> {
        auto certificate = rulefile::read_regular_file(certificate_path);
        if (!certificate) return std::unexpected(ClientCredentialError::io_error);
        auto key = rulefile::read_private_file(private_key_path);
        if (!key) return std::unexpected(ClientCredentialError::io_error);
        auto cert_bytes = std::span<std::uint8_t const>(
            reinterpret_cast<std::uint8_t const*>(certificate->data()), certificate->size());
        auto key_chars = key->bytes();
        auto key_bytes = std::span<std::uint8_t const>(
            reinterpret_cast<std::uint8_t const*>(key_chars.data()), key_chars.size());
        return create_file_contents(cert_bytes, key_bytes);
    }

    auto ClientCredential::clone() const -> std::expected<ClientCredential, ClientCredentialError> {
        if (!inner_) return std::unexpected(ClientCredentialError::invalid_state);
        auto copy = inner_->clone();
        if (!copy) return std::unexpected(map_error(copy.error()));
        return ClientCredential(std::move(*copy));
    }

    auto ClientCredential::valid() const noexcept -> bool { return inner_ && inner_->scheme().has_value(); }
    auto ClientCredential::scheme() const noexcept -> std::optional<std::uint16_t> { return inner_ ? inner_->scheme() : std::nullopt; }
    auto ClientCredential::signature_schemes() const noexcept -> std::span<std::uint16_t const> {
        return inner_ ? inner_->signature_schemes() : std::span<std::uint16_t const>{};
    }
    auto ClientCredential::tls12_signature_schemes() const noexcept -> std::span<std::uint16_t const> {
        return inner_ ? inner_->tls12_signature_schemes() : std::span<std::uint16_t const>{};
    }
    auto ClientCredential::tls12_certificate_type() const noexcept -> std::uint8_t {
        return inner_ ? inner_->tls12_certificate_type() : 0;
    }
    auto ClientCredential::max_signature_size() const noexcept -> std::optional<std::size_t> {
        return inner_ ? inner_->max_signature_size() : std::nullopt;
    }
    auto ClientCredential::certificate() const noexcept -> std::span<std::uint8_t const> {
        return inner_ ? inner_->certificate() : std::span<std::uint8_t const>{};
    }
    auto ClientCredential::chain() const noexcept -> std::span<crypto::Bytes const> {
        return inner_ ? inner_->chain() : std::span<crypto::Bytes const>{};
    }

    auto ClientCredential::select_tls13_scheme(std::span<std::uint16_t const> peer_schemes) const noexcept -> std::optional<std::uint16_t> {
        if (!valid()) return std::nullopt;
        for (auto candidate : signature_schemes()) {
            if (std::ranges::contains(peer_schemes, candidate)) return candidate;
        }
        return std::nullopt;
    }

    auto ClientCredential::select_tls12_scheme(std::span<std::uint8_t const> certificate_types,
        std::span<std::uint16_t const> peer_schemes) const noexcept -> std::optional<std::uint16_t> {
        if (!valid()) return std::nullopt;
        auto cert_type = tls12_certificate_type();
        if (!cert_type || !std::ranges::contains(certificate_types, cert_type)) return std::nullopt;
        for (auto candidate : tls12_signature_schemes()) {
            if (std::ranges::contains(peer_schemes, candidate)) return candidate;
        }
        return std::nullopt;
    }

    auto ClientCredential::encode_tls13_certificate(std::span<std::uint8_t const> request_context) const
        -> std::expected<crypto::Bytes, ClientCredentialError> {
        if (!valid()) return std::unexpected(ClientCredentialError::invalid_state);
        if (request_context.size() > 255) return std::unexpected(ClientCredentialError::invalid_state);
        auto leaf = certificate();
        if (leaf.empty() || leaf.size() > max_certificate_list_size - 5)
            return std::unexpected(ClientCredentialError::invalid_certificate);
        std::size_t list_size = leaf.size() + 5;
        for (auto const& inter : chain()) {
            if (inter.empty() || inter.size() > max_certificate_list_size - 5 || list_size > max_certificate_list_size - inter.size() - 5)
                return std::unexpected(ClientCredentialError::invalid_certificate);
            list_size += inter.size() + 5;
        }
        crypto::Bytes body;
        body.reserve(1 + request_context.size() + 3 + list_size);
        body.push_back(static_cast<std::uint8_t>(request_context.size()));
        body.insert(body.end(), request_context.begin(), request_context.end());
        put24(body, list_size);
        auto append_entry = [&](std::span<std::uint8_t const> der) {
            put24(body, der.size());
            body.insert(body.end(), der.begin(), der.end());
            body.insert(body.end(), {0, 0});
        };
        append_entry(leaf);
        for (auto const& inter : chain()) append_entry(inter);
        auto encoded = HandshakeDecoder::encode(11, body, max_certificate_list_size + 260);
        if (!encoded) return std::unexpected(ClientCredentialError::crypto_error);
        return std::move(*encoded);
    }

    auto ClientCredential::sign_tls13(std::uint16_t scheme, crypto::Hash hash, std::span<std::uint8_t const> transcript_hash) const
        -> std::expected<crypto::Bytes, ClientCredentialError> {
        if (!inner_) return std::unexpected(ClientCredentialError::invalid_state);
        auto sig = inner_->sign_client(scheme, hash, transcript_hash);
        if (!sig) return std::unexpected(map_error(sig.error()));
        return std::move(*sig);
    }

    auto ClientCredential::encode_tls12_certificate() const -> std::expected<crypto::Bytes, ClientCredentialError> {
        if (!valid()) return std::unexpected(ClientCredentialError::invalid_state);
        auto leaf = certificate();
        if (leaf.empty() || leaf.size() > max_certificate_list_size - 3)
            return std::unexpected(ClientCredentialError::invalid_certificate);
        std::size_t list_size = leaf.size() + 3;
        for (auto const& inter : chain()) {
            if (inter.empty() || inter.size() > max_certificate_list_size - 3 || list_size > max_certificate_list_size - inter.size() - 3)
                return std::unexpected(ClientCredentialError::invalid_certificate);
            list_size += inter.size() + 3;
        }
        crypto::Bytes body;
        body.reserve(3 + list_size);
        put24(body, list_size);
        auto append_entry = [&](std::span<std::uint8_t const> der) {
            put24(body, der.size());
            body.insert(body.end(), der.begin(), der.end());
        };
        append_entry(leaf);
        for (auto const& inter : chain()) append_entry(inter);
        auto encoded = HandshakeDecoder::encode(11, body, max_certificate_list_size + 4);
        if (!encoded) return std::unexpected(ClientCredentialError::crypto_error);
        return std::move(*encoded);
    }

    auto ClientCredential::sign_tls12(std::uint16_t scheme, std::span<std::uint8_t const> handshake_messages) const
        -> std::expected<crypto::Bytes, ClientCredentialError> {
        if (!inner_) return std::unexpected(ClientCredentialError::invalid_state);
        auto sig = inner_->sign_tls12_client(scheme, handshake_messages);
        if (!sig) return std::unexpected(map_error(sig.error()));
        return std::move(*sig);
    }

    auto make_shared_client_credential(ClientCredential&& credential) -> SharedClientCredential {
        if (!credential.valid()) return {};
        return std::make_shared<ClientCredential const>(std::move(credential));
    }

    auto encode_empty_tls13_certificate(std::span<std::uint8_t const> request_context)
        -> std::expected<crypto::Bytes, ClientCredentialError> {
        if (request_context.size() > 255) return std::unexpected(ClientCredentialError::invalid_state);
        crypto::Bytes body;
        body.reserve(1 + request_context.size() + 3);
        body.push_back(static_cast<std::uint8_t>(request_context.size()));
        body.insert(body.end(), request_context.begin(), request_context.end());
        body.insert(body.end(), {0, 0, 0});
        auto encoded = HandshakeDecoder::encode(11, body, 260);
        if (!encoded) return std::unexpected(ClientCredentialError::crypto_error);
        return std::move(*encoded);
    }

    auto encode_empty_tls12_certificate() -> crypto::Bytes {
        return crypto::Bytes{11, 0, 0, 3, 0, 0, 0};
    }
}
