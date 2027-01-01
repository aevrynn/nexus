module;
#include <nexus/protocol_keyed.h>
module plugin.ssh.keys;
import std;
import plugin.ssh.wire;

namespace ssh {
    namespace {
        using Parsed = std::expected<PrivateKey, std::string>;

        auto finish(nx_signing_v1 const& signer, nx_signing_key* key) -> Parsed {
            if (!key) return std::unexpected("invalid or unsupported private key");
            PrivateKey result{signer, {key, signer.destroy}, 0, {}};
            std::array<Byte, NX_RSA_MAX_BYTES> data, exponent;
            nx_buffer pub{data.data(), data.size(), 0, 0}, e{exponent.data(), exponent.size(), 0, 0};
            result.kind = signer.public_key(key, &pub, &e);
            if (!nx_buffer_valid(&pub) || !nx_buffer_valid(&e))
                return std::unexpected("invalid public key length");
            Bytes bytes{nx_buffer_data(&pub), pub.length};
            Writer blob(pub.length + e.length + 48);
            switch (result.kind) {
            case NX_KEY_ED25519:
                if (pub.length != 32 || e.length) return std::unexpected("invalid Ed25519 public key");
                blob.string("ssh-ed25519").string(bytes);
                break;
            case NX_KEY_P256:
                if (pub.length != 65 || e.length) return std::unexpected("invalid P-256 public key");
                blob.string("ecdsa-sha2-nistp256").string("nistp256").string(bytes);
                break;
            case NX_KEY_RSA:
                if (pub.length < 256 || !e.length) return std::unexpected("invalid RSA public key");
                blob.string("ssh-rsa").mpint({nx_buffer_data(&e), e.length}).mpint(bytes);
                break;
            default: return std::unexpected("unsupported private key algorithm");
            }
            result.pub_blob = std::move(blob.buf);
            return result;
        }

        auto decrypt(Services const& services, std::string_view cipher, Bytes options,
                     std::string_view passphrase, std::span<Byte> block) -> std::expected<void, std::string> {
            std::size_t length = 0;
            if (cipher == "aes256-ctr") length = 32;
            else if (cipher == "aes192-ctr") length = 24;
            else if (cipher == "aes128-ctr") length = 16;
            else return std::unexpected("unsupported OpenSSH key cipher");
            if (passphrase.empty()) return std::unexpected("encrypted OpenSSH private key requires passphrase");
            if (block.empty() || block.size() % 16)
                return std::unexpected("corrupt encrypted OpenSSH private key length");
            Reader reader{options};
            auto salt = reader.string();
            auto rounds = reader.u32();
            if (!salt || !rounds || !reader.empty() || salt->empty() || !*rounds)
                return std::unexpected("malformed OpenSSH bcrypt KDF options");
            std::array<Byte, 48> material;
            Wipe wipe{material};
            if (!bcrypt_pbkdf(services, bytes_of(passphrase), *salt, *rounds, std::span(material).first(length + 16)))
                return std::unexpected("OpenSSH bcrypt KDF failed");
            if (services.aes_ctr(material.data(), length, material.data() + length, view(block), block.data()))
                return std::unexpected("OpenSSH private key decryption failed");
            return {};
        }

        auto read_key(nx_signing_v1 const& signer, Reader& reader, std::string_view type) -> Parsed {
            if (type == "ssh-ed25519") {
                auto pk = reader.string(), sk = reader.string();
                if (!pk || !sk || pk->size() != 32 || sk->size() != 64 || !std::ranges::equal(*pk, sk->last(32)))
                    return std::unexpected("invalid OpenSSH Ed25519 private key");
                auto key = finish(signer, signer.from_raw(NX_KEY_ED25519, view(sk->first(32))));
                if (!key || key->kind != NX_KEY_ED25519 || !std::ranges::equal(*pk, Bytes(key->pub_blob).last(32)))
                    return std::unexpected("mismatched OpenSSH Ed25519 public key");
                return key;
            }
            if (type == "ecdsa-sha2-nistp256") {
                auto curve = reader.text();
                auto point = reader.string(), d = reader.mpint();
                if (curve != "nistp256" || !point || point->size() != 65 || !d || d->empty() || d->size() > 32)
                    return std::unexpected("invalid OpenSSH ECDSA P-256 private key");
                Fingerprint scalar{};
                Wipe wipe{scalar};
                std::ranges::copy(*d, scalar.end() - d->size());
                auto key = finish(signer, signer.from_raw(NX_KEY_P256, view(scalar)));
                if (!key || key->kind != NX_KEY_P256 || !std::ranges::equal(*point, Bytes(key->pub_blob).last(65)))
                    return std::unexpected("mismatched OpenSSH ECDSA public key");
                return key;
            }
            if (type == "ssh-rsa") {
                auto n = reader.mpint(), e = reader.mpint(), d = reader.mpint();
                auto iqmp = reader.mpint(), p = reader.mpint(), q = reader.mpint();
                if (!n || !e || !d || !iqmp || !p || !q) return std::unexpected("malformed OpenSSH RSA key");
                nx_rsa_parts parts{view(*n), view(*e), view(*d), view(*p), view(*q), view(*iqmp)};
                return finish(signer, signer.from_rsa(&parts));
            }
            return std::unexpected("unsupported OpenSSH private key type");
        }
    }

    auto PrivateKey::parse(Services const& services, std::string_view pem, std::string_view passphrase) -> Parsed {
        auto const& signer = *services.signing;
        constexpr std::string_view begin = "-----BEGIN OPENSSH PRIVATE KEY-----";
        constexpr std::string_view end = "-----END OPENSSH PRIVATE KEY-----";
        auto start = pem.find(begin);
        if (start == pem.npos)
            return finish(signer, signer.from_pem(view(bytes_of(pem)), view(bytes_of(passphrase))));
        pem.remove_prefix(start + begin.size());
        auto last = pem.find(end);
        if (last == pem.npos) return std::unexpected("incomplete OpenSSH private key");
        auto decoded = decode_base64(pem.substr(0, last));
        if (!decoded) return std::unexpected("invalid OpenSSH key encoding");
        Wipe wipe{*decoded};
        constexpr std::string_view magic{"openssh-key-v1\0", 15};
        Reader reader{*decoded};
        auto prefix = reader.bytes(magic.size());
        if (!prefix || !std::ranges::equal(*prefix, bytes_of(magic)))
            return std::unexpected("invalid OpenSSH private key header");
        auto cipher = reader.text(), kdf = reader.text();
        auto options = reader.string();
        auto count = reader.u32();
        auto pub = reader.string(), block = reader.string();
        if (!cipher || !kdf || !options || count != 1 || !pub || !block || !reader.empty())
            return std::unexpected("malformed OpenSSH private key");
        if (*cipher != "none") {
            if (*kdf != "bcrypt") return std::unexpected("unsupported OpenSSH key KDF");
            // The final string is the last field in the owned, wiped buffer.
            auto plain = std::span(*decoded).last(block->size());
            if (auto result = decrypt(services, *cipher, *options, passphrase, plain); !result)
                return std::unexpected(result.error());
        } else if (*kdf != "none" || !options->empty()) {
            return std::unexpected("inconsistent OpenSSH key KDF");
        }
        Reader body{*block};
        auto first = body.u32(), second = body.u32();
        auto type = body.text();
        if (!first || first != second || !type)
            return std::unexpected("incorrect passphrase or corrupt OpenSSH private key");
        auto key = read_key(signer, body, *type);
        if (!key) return key;
        if (!std::ranges::equal(key->pub_blob, *pub)) return std::unexpected("mismatched OpenSSH key pair");
        if (!body.text() || body.s.size() > 16) return std::unexpected("invalid OpenSSH private key trailer");
        for (std::size_t i = 0; i < body.s.size(); ++i)
            if (body.s[i] != i + 1) return std::unexpected("invalid OpenSSH private key padding");
        return key;
    }

    auto PrivateKey::sign(this PrivateKey const& self, Bytes message) -> std::expected<Buffer, std::string> {
        std::array<Byte, NX_RSA_MAX_BYTES> signature;
        nx_buffer out{signature.data(), signature.size(), 0, 0};
        auto hash = self.kind == NX_KEY_ED25519 ? 0u : NX_SHA256;
        if (self.signer.sign(self.key.get(), hash, view(message), &out) || !nx_buffer_valid(&out))
            return std::unexpected("SSH authentication signing failed");
        Bytes bytes{nx_buffer_data(&out), out.length};
        Writer wire(18 + self.algorithm().size() + out.length);
        wire.string(self.algorithm());
        if (self.kind == NX_KEY_P256) {
            if (bytes.size() != 64) return std::unexpected("invalid P-256 signature size");
            auto offset = wire.buf.size();
            wire.u32(0).mpint(bytes.first(32)).mpint(bytes.last(32));
            write_be32(std::span(wire.buf).subspan(offset, 4).first<4>(),
                       static_cast<std::uint32_t>(wire.buf.size() - offset - 4));
        } else wire.string(bytes);
        return std::move(wire.buf);
    }

    auto verify_host_key(Services const& services, Bytes host_key, std::span<Fingerprint const> pins,
                         Bytes exchange_hash, Bytes signature, std::string_view algorithm)
        -> std::expected<void, std::string> {
        Fingerprint fingerprint;
        if (pins.empty() || !sha256(services, host_key, fingerprint) ||
            !std::ranges::any_of(pins, [&](auto const& pin) {
                return services.equal(fingerprint.data(), pin.data(), pin.size()) == 1;
            })) return std::unexpected("SSH server host key does not match any host-key-sha256 pin");
        Reader sig{signature}, key{host_key};
        auto type = sig.text();
        auto data = sig.string();
        auto name = key.text();
        if (!type || !data || !name || !sig.empty() || *type != algorithm)
            return std::unexpected("malformed or unexpected SSH host signature");
        auto verify = [&](std::uint32_t kind, std::uint32_t hash, Bytes pub, Bytes exponent, Bytes value) {
            return services.signing->verify(kind, hash, view(pub), view(exponent), view(exchange_hash), view(value)) == 0;
        };
        if (*type == "ssh-ed25519" && *name == *type) {
            auto pub = key.string();
            if (pub && key.empty() && verify(NX_KEY_ED25519, 0, *pub, {}, *data)) return {};
        } else if (*type == "ecdsa-sha2-nistp256" && *name == *type) {
            auto curve = key.text();
            auto point = key.string();
            Reader inner{*data};
            auto r = inner.mpint(), s = inner.mpint();
            if (curve != "nistp256" || !point || !key.empty() || !r || !s || !inner.empty() ||
                r->empty() || r->size() > 32 || s->empty() || s->size() > 32)
                return std::unexpected("malformed ECDSA P-256 host key or signature");
            std::array<Byte, 64> raw{};
            std::ranges::copy(*r, raw.begin() + 32 - r->size());
            std::ranges::copy(*s, raw.end() - s->size());
            if (verify(NX_KEY_P256, NX_SHA256, *point, {}, raw)) return {};
        } else if ((*type == "rsa-sha2-512" || *type == "rsa-sha2-256") && *name == "ssh-rsa") {
            auto e = key.mpint(), n = key.mpint();
            auto hash = *type == "rsa-sha2-512" ? NX_SHA512 : NX_SHA256;
            if (e && n && key.empty() && verify(NX_KEY_RSA, hash, *n, *e, *data)) return {};
        }
        return std::unexpected("SSH host signature verification failed");
    }
}
