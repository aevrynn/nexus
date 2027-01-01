module;
#include <nexus/protocol_keyed.h>
module plugin.openvpn.tls_crypt;
import std;

namespace ovpn {
    namespace {
        constexpr std::string_view kClientBegin = "-----BEGIN OpenVPN tls-crypt-v2 client key-----";
        constexpr std::string_view kClientEnd = "-----END OpenVPN tls-crypt-v2 client key-----";
        constexpr std::string_view kServerBegin = "-----BEGIN OpenVPN tls-crypt-v2 server key-----";
        constexpr std::string_view kServerEnd = "-----END OpenVPN tls-crypt-v2 server key-----";

        [[nodiscard]] auto read_be16(std::span<std::uint8_t const> s) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t(s[0]) << 8) | s[1]);
        }

        auto extract_pem_bytes(std::string_view pem, std::string_view begin_mark, std::string_view end_mark)
            -> std::expected<std::vector<std::uint8_t>, std::string> {
            auto bpos = pem.find(begin_mark);
            if (bpos == std::string_view::npos) return std::unexpected("missing tls-crypt-v2 PEM begin marker");
            bpos += begin_mark.size();
            auto epos = pem.find(end_mark, bpos);
            if (epos == std::string_view::npos) return std::unexpected("missing tls-crypt-v2 PEM end marker");
            auto decoded = decode_base64_pem(pem.substr(bpos, epos - bpos));
            if (!decoded || decoded->empty()) return std::unexpected("invalid base64 in tls-crypt-v2 PEM block");
            return std::move(*decoded);
        }

        auto format_pem_block(std::string_view begin_mark, std::string_view end_mark,
                              std::span<std::uint8_t const> raw) -> std::string {
            auto b64 = encode_base64(raw);
            std::string out;
            out.reserve(begin_mark.size() + end_mark.size() + b64.size() + b64.size() / 64 + 8);
            out += begin_mark;
            out.push_back('\n');
            for (std::size_t i = 0; i < b64.size(); i += 64) {
                out.append(b64.data() + i, std::min<std::size_t>(64, b64.size() - i));
                out.push_back('\n');
            }
            out += end_mark;
            out.push_back('\n');
            cleanse(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(b64.data()), b64.size()));
            return out;
        }
    }

    TlsCryptV2ClientKey::~TlsCryptV2ClientKey() {
        cleanse(client_key);
        cleanse(wrapped_key);
    }

    TlsCryptV2ClientKey::TlsCryptV2ClientKey(TlsCryptV2ClientKey&& other) noexcept
        : client_key(other.client_key), wrapped_key(std::move(other.wrapped_key)) {
        cleanse(other.client_key);
    }

    auto TlsCryptV2ClientKey::operator=(TlsCryptV2ClientKey&& other) noexcept -> TlsCryptV2ClientKey& {
        if (this != &other) {
            cleanse(client_key);
            cleanse(wrapped_key);
            client_key = other.client_key;
            wrapped_key = std::move(other.wrapped_key);
            cleanse(other.client_key);
        }
        return *this;
    }

    TlsCryptV2ServerKey::~TlsCryptV2ServerKey() { cleanse(key); }

    TlsCryptV2ServerKey::TlsCryptV2ServerKey(TlsCryptV2ServerKey&& other) noexcept : key(other.key) {
        cleanse(other.key);
    }

    auto TlsCryptV2ServerKey::operator=(TlsCryptV2ServerKey&& other) noexcept -> TlsCryptV2ServerKey& {
        if (this != &other) {
            cleanse(key);
            key = other.key;
            cleanse(other.key);
        }
        return *this;
    }

    UnwrappedTlsCryptV2Key::~UnwrappedTlsCryptV2Key() {
        cleanse(client_key);
        cleanse(metadata);
    }

    UnwrappedTlsCryptV2Key::UnwrappedTlsCryptV2Key(UnwrappedTlsCryptV2Key&& other) noexcept
        : client_key(other.client_key), metadata(std::move(other.metadata)) {
        cleanse(other.client_key);
    }

    auto UnwrappedTlsCryptV2Key::operator=(UnwrappedTlsCryptV2Key&& other) noexcept -> UnwrappedTlsCryptV2Key& {
        if (this != &other) {
            cleanse(client_key);
            cleanse(metadata);
            client_key = other.client_key;
            metadata = std::move(other.metadata);
            cleanse(other.client_key);
        }
        return *this;
    }

    auto parse_tls_crypt_v2_client_key(std::string_view pem) -> std::expected<TlsCryptV2ClientKey, std::string> {
        auto raw = extract_pem_bytes(pem, kClientBegin, kClientEnd);
        if (!raw) return std::unexpected(raw.error());
        struct Wipe { std::vector<std::uint8_t>& v; ~Wipe() { cleanse(v); } } wipe{*raw};
        if (raw->size() < kTlsCryptV2ClientKeySize + kTlsCryptV2MinWkcSize)
            return std::unexpected("tls-crypt-v2 client key too short");
        std::size_t const wkc_len = raw->size() - kTlsCryptV2ClientKeySize;
        if (wkc_len > kTlsCryptV2MaxWkcSize)
            return std::unexpected("tls-crypt-v2 wrapped key exceeds 1024 bytes");
        auto net_len = read_be16(std::span(*raw).last(2));
        if (net_len != wkc_len)
            return std::unexpected("tls-crypt-v2 wrapped key length trailer mismatch");
        TlsCryptV2ClientKey out;
        std::copy_n(raw->begin(), kTlsCryptV2ClientKeySize, out.client_key.begin());
        out.wrapped_key.assign(raw->begin() + static_cast<std::ptrdiff_t>(kTlsCryptV2ClientKeySize), raw->end());
        return out;
    }

    auto parse_tls_crypt_v2_server_key(std::string_view pem) -> std::expected<TlsCryptV2ServerKey, std::string> {
        auto raw = extract_pem_bytes(pem, kServerBegin, kServerEnd);
        if (!raw) return std::unexpected(raw.error());
        struct Wipe { std::vector<std::uint8_t>& v; ~Wipe() { cleanse(v); } } wipe{*raw};
        if (raw->size() < kTlsCryptV2ServerKeySize || raw->size() > 256)
            return std::unexpected("invalid tls-crypt-v2 server key length");
        TlsCryptV2ServerKey out;
        std::copy_n(raw->begin(), kTlsCryptV2ServerKeySize, out.key.begin());
        return out;
    }

    auto format_tls_crypt_v2_client_key_pem(TlsCryptV2ClientKey const& key) -> std::string {
        std::vector<std::uint8_t> raw;
        raw.reserve(key.client_key.size() + key.wrapped_key.size());
        raw.insert(raw.end(), key.client_key.begin(), key.client_key.end());
        raw.insert(raw.end(), key.wrapped_key.begin(), key.wrapped_key.end());
        struct Wipe { std::vector<std::uint8_t>& v; ~Wipe() { cleanse(v); } } wipe{raw};
        return format_pem_block(kClientBegin, kClientEnd, raw);
    }

    auto format_tls_crypt_v2_server_key_pem(TlsCryptV2ServerKey const& key) -> std::string {
        return format_pem_block(kServerBegin, kServerEnd, key.key);
    }

    auto wrap_tls_crypt_v2_client_key(Services const& api,
        std::span<std::uint8_t const, kTlsCryptV2ServerKeySize> server_key,
        std::span<std::uint8_t const, kTlsCryptV2ClientKeySize> client_key,
        std::span<std::uint8_t const> metadata) -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::size_t const total_len = 32u + client_key.size() + metadata.size() + 2u;
        if (total_len > kTlsCryptV2MaxWkcSize)
            return std::unexpected("tls-crypt-v2 client key + metadata exceeds 1024-byte WKc limit");

        std::vector<std::uint8_t> plaintext;
        plaintext.reserve(client_key.size() + metadata.size());
        plaintext.insert(plaintext.end(), client_key.begin(), client_key.end());
        plaintext.insert(plaintext.end(), metadata.begin(), metadata.end());
        struct Wipe { std::vector<std::uint8_t>& v; ~Wipe() { cleanse(v); } } wipe{plaintext};

        std::array<std::uint8_t, 2> len_be{
            static_cast<std::uint8_t>((total_len >> 8) & 0xffu),
            static_cast<std::uint8_t>(total_len & 0xffu),
        };
        auto auth_key = server_key.subspan<64, 32>();
        auto enc_key = server_key.subspan<0, 32>();
        auto tag = tls_crypt_detail::hmac_compute(api, false, auth_key, len_be, plaintext);
        if (!tag || tag->size() != 32) return std::unexpected("tls-crypt-v2 WKc HMAC failed");

        std::vector<std::uint8_t> wkc(total_len);
        std::ranges::copy(*tag, wkc.begin());
        auto iv = std::span<std::uint8_t const, 16>(tag->data(), 16);
        auto ct = std::span<std::uint8_t>(wkc).subspan(32, plaintext.size());
        if (!tls_crypt_detail::aes256_ctr_xor(api, enc_key, iv, plaintext, ct))
            return std::unexpected("tls-crypt-v2 WKc AES-256-CTR encrypt failed");
        wkc[total_len - 2] = len_be[0];
        wkc[total_len - 1] = len_be[1];
        return wkc;
    }

    auto unwrap_tls_crypt_v2_client_key(Services const& api,
        std::span<std::uint8_t const, kTlsCryptV2ServerKeySize> server_key,
        std::span<std::uint8_t const> wrapped_key) -> std::expected<UnwrappedTlsCryptV2Key, std::string> {
        if (wrapped_key.size() < kTlsCryptV2MinWkcSize || wrapped_key.size() > kTlsCryptV2MaxWkcSize)
            return std::unexpected("invalid tls-crypt-v2 WKc length");
        auto len_bytes = wrapped_key.last(2);
        std::uint16_t const net_len = read_be16(len_bytes);
        if (net_len != wrapped_key.size())
            return std::unexpected("tls-crypt-v2 WKc embedded length mismatch");

        auto wire_tag = wrapped_key.first(32);
        auto ct = wrapped_key.subspan(32, wrapped_key.size() - 34);
        std::vector<std::uint8_t> plaintext(ct.size());
        struct Wipe { std::vector<std::uint8_t>& v; ~Wipe() { cleanse(v); } } wipe{plaintext};

        auto enc_key = server_key.subspan<0, 32>();
        auto auth_key = server_key.subspan<64, 32>();
        auto iv = std::span<std::uint8_t const, 16>(wire_tag.data(), 16);
        if (!tls_crypt_detail::aes256_ctr_xor(api, enc_key, iv, ct, plaintext))
            return std::unexpected("tls-crypt-v2 WKc AES-256-CTR decrypt failed");

        auto expected_tag = tls_crypt_detail::hmac_compute(api, false, auth_key, len_bytes, plaintext);
        if (!expected_tag || !equal(api, wire_tag, *expected_tag))
            return std::unexpected("tls-crypt-v2 WKc authentication failed");

        UnwrappedTlsCryptV2Key out;
        std::copy_n(plaintext.begin(), kTlsCryptV2ClientKeySize, out.client_key.begin());
        if (plaintext.size() > kTlsCryptV2ClientKeySize) {
            out.metadata.assign(plaintext.begin() + static_cast<std::ptrdiff_t>(kTlsCryptV2ClientKeySize), plaintext.end());
        }
        return out;
    }

    TlsCryptV2ClientCodec::~TlsCryptV2ClientCodec() {
        cleanse(wrapped_key_);
        active_ = false;
    }

    TlsCryptV2ClientCodec::TlsCryptV2ClientCodec(TlsCryptV2ClientCodec&& other) noexcept
        : api_(other.api_), inner_(std::move(other.inner_)), wrapped_key_(std::move(other.wrapped_key_)),
          active_(std::exchange(other.active_, false)) {}

    auto TlsCryptV2ClientCodec::operator=(TlsCryptV2ClientCodec&& other) noexcept -> TlsCryptV2ClientCodec& {
        if (this != &other) {
            api_ = other.api_;
            cleanse(wrapped_key_);
            inner_ = std::move(other.inner_);
            wrapped_key_ = std::move(other.wrapped_key_);
            active_ = std::exchange(other.active_, false);
        }
        return *this;
    }

    auto TlsCryptV2ClientCodec::init(TlsCryptV2ClientKey const& key) -> bool {
        if (key.wrapped_key.size() < kTlsCryptV2MinWkcSize || key.wrapped_key.size() > kTlsCryptV2MaxWkcSize)
            return false;
        if (read_be16(std::span(key.wrapped_key).last(2)) != key.wrapped_key.size())
            return false;
        cleanse(wrapped_key_);
        wrapped_key_ = key.wrapped_key;
        active_ = inner_.init(key.client_key, false);
        if (!active_) cleanse(wrapped_key_);
        return active_;
    }

    auto TlsCryptV2ClientCodec::init_from_pem(std::string_view pem) -> std::expected<void, std::string> {
        auto parsed = parse_tls_crypt_v2_client_key(pem);
        if (!parsed) return std::unexpected(parsed.error());
        if (!init(*parsed)) return std::unexpected("failed to initialize tls-crypt-v2 client codec");
        return {};
    }

    auto TlsCryptV2ClientCodec::wrap(std::span<std::uint8_t const> plain_control,
                                     std::uint32_t timestamp) -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!active_) return std::unexpected("tls-crypt-v2 client codec not initialized");
        if (plain_control.size() < 9) return std::unexpected("control packet too short for tls-crypt-v2");
        auto wrapped = inner_.wrap(plain_control, timestamp);
        if (!wrapped) return wrapped;
        auto op = static_cast<std::uint8_t>((plain_control[0] >> 3) & 0x1fu);
        if (op == static_cast<std::uint8_t>(Opcode::control_hard_reset_client_v3) ||
            op == static_cast<std::uint8_t>(Opcode::control_wkc_v1)) {
            wrapped->insert(wrapped->end(), wrapped_key_.begin(), wrapped_key_.end());
        }
        return wrapped;
    }

    auto TlsCryptV2ClientCodec::unwrap(std::span<std::uint8_t const> wire_packet)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!active_) return std::unexpected("tls-crypt-v2 client codec not initialized");
        return inner_.unwrap(wire_packet);
    }

    TlsCryptV2ServerCodec::~TlsCryptV2ServerCodec() {
        cleanse(server_key_);
        cleanse(client_metadata_);
        server_key_loaded_ = false;
    }

    TlsCryptV2ServerCodec::TlsCryptV2ServerCodec(TlsCryptV2ServerCodec&& other) noexcept
        : api_(other.api_), server_key_(other.server_key_), inner_(std::move(other.inner_)),
          client_metadata_(std::move(other.client_metadata_)),
          server_key_loaded_(std::exchange(other.server_key_loaded_, false)) {
        cleanse(other.server_key_);
    }

    auto TlsCryptV2ServerCodec::operator=(TlsCryptV2ServerCodec&& other) noexcept -> TlsCryptV2ServerCodec& {
        if (this != &other) {
            api_ = other.api_;
            cleanse(server_key_);
            cleanse(client_metadata_);
            server_key_ = other.server_key_;
            inner_ = std::move(other.inner_);
            client_metadata_ = std::move(other.client_metadata_);
            server_key_loaded_ = std::exchange(other.server_key_loaded_, false);
            cleanse(other.server_key_);
        }
        return *this;
    }

    auto TlsCryptV2ServerCodec::init(std::span<std::uint8_t const, kTlsCryptV2ServerKeySize> server_key) noexcept -> bool {
        std::ranges::copy(server_key, server_key_.begin());
        inner_ = TlsCryptCodec{*api_};
        cleanse(client_metadata_);
        client_metadata_.clear();
        server_key_loaded_ = true;
        return true;
    }

    auto TlsCryptV2ServerCodec::init_from_pem(std::string_view pem) -> std::expected<void, std::string> {
        auto parsed = parse_tls_crypt_v2_server_key(pem);
        if (!parsed) return std::unexpected(parsed.error());
        (void)init(parsed->key);
        return {};
    }

    auto TlsCryptV2ServerCodec::wrap(std::span<std::uint8_t const> plain_control,
                                     std::uint32_t timestamp) -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!server_key_loaded_ || !inner_.active())
            return std::unexpected("tls-crypt-v2 server client key not established");
        return inner_.wrap(plain_control, timestamp);
    }

    auto TlsCryptV2ServerCodec::unwrap(std::span<std::uint8_t const> wire_packet)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        if (!server_key_loaded_) return std::unexpected("tls-crypt-v2 server codec not initialized");
        if (wire_packet.size() < 9) return std::unexpected("tls-crypt-v2 packet too short");

        auto op = static_cast<std::uint8_t>((wire_packet[0] >> 3) & 0x1fu);
        if (op == static_cast<std::uint8_t>(Opcode::control_hard_reset_client_v3) ||
            op == static_cast<std::uint8_t>(Opcode::control_wkc_v1)) {
            if (wire_packet.size() < 9 + 2) return std::unexpected("truncated tls-crypt-v2 WKc trailer");
            std::uint16_t const wkc_len = read_be16(wire_packet.last(2));
            if (wkc_len < kTlsCryptV2MinWkcSize || wkc_len > kTlsCryptV2MaxWkcSize ||
                wkc_len > wire_packet.size() - 9) {
                return std::unexpected("invalid tls-crypt-v2 WKc trailer length");
            }
            auto body = wire_packet.first(wire_packet.size() - wkc_len);
            auto wkc = wire_packet.last(wkc_len);
            if (!inner_.active()) {
                auto unwrapped = unwrap_tls_crypt_v2_client_key(*api_, server_key_, wkc);
                if (!unwrapped) return std::unexpected(unwrapped.error());
                TlsCryptCodec candidate{*api_};
                if (!candidate.init(unwrapped->client_key, true))
                    return std::unexpected("failed to initialize derived tls-crypt-v2 key");
                auto plain = candidate.unwrap(body);
                if (!plain) return std::unexpected(plain.error());
                inner_ = std::move(candidate);
                client_metadata_ = std::move(unwrapped->metadata);
                return plain;
            }
            return inner_.unwrap(body);
        }

        if (!inner_.active())
            return std::unexpected("missing tls-crypt-v2 wrapped client key on initial packet");
        return inner_.unwrap(wire_packet);
    }
}
