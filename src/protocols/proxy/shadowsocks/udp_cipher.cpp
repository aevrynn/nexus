module shadowsocks.udp_cipher;
import std;
import crypto;
import crypto.aead_context;
import shadowsocks.key;
import shadowsocks.identity;

namespace shadowsocks {
    namespace {
        constexpr std::size_t max_packet=65535;
        constexpr std::size_t stack_buf_size=2048;
        auto algorithm(std::size_t size) noexcept -> crypto::Aead {
            return size==16 ? crypto::Aead::aes_128_gcm : crypto::Aead::aes_256_gcm;
        }
        auto decrypt_error(crypto::Error error) noexcept -> UdpCipherError {
            return error==crypto::Error::authentication_failed ? UdpCipherError::authentication : UdpCipherError::crypto;
        }
        struct PlainGuard {
            std::uint8_t* ptr=nullptr;
            std::size_t len=0;
            ~PlainGuard() { if (ptr && len) crypto::cleanse({ptr,len}); }
        };
        auto seal_chacha_into(crypto::AeadContext const& ctx,std::span<std::uint8_t const> prefix,
            std::span<std::uint8_t const> body,std::span<std::uint8_t> output,std::size_t total) noexcept
            -> std::expected<std::size_t,UdpCipherError> {
            std::span<std::uint8_t,24> nonce{output.data(),24};
            if (!crypto::random_bytes(nonce)) return std::unexpected(UdpCipherError::crypto);
            auto sealed=ctx.seal_scatter_to(output.subspan(24,total-24),nonce,prefix,body);
            if (!sealed || *sealed!=total-24) {
                crypto::cleanse(output.first(total));
                return std::unexpected(UdpCipherError::crypto);
            }
            return total;
        }
        auto seal_aes_identities(std::span<std::uint8_t const> psk,std::span<std::uint8_t const,16> header,
            std::span<std::array<std::uint8_t,32> const> identities,std::uint8_t* out) noexcept -> std::optional<std::size_t> {
            std::size_t pos=16;
            for (std::size_t i=0;i<identities.size();++i) {
                auto next=i+1==identities.size() ? psk : std::span(identities[i+1]).first(psk.size());
                auto hash=identity_hash(next);
                for (std::size_t j=0;j<hash.size();++j) hash[j]^=header[j];
                auto block=transform_aes_block(std::span(identities[i]).first(psk.size()),hash,true);
                if (!block) return std::nullopt;
                std::memcpy(out+pos,block->data(),16);
                pos+=16;
            }
            return pos;
        }
        auto open_chacha_into(crypto::AeadContext const& ctx,std::span<std::uint8_t const> packet,
            std::span<std::uint8_t> body_output) noexcept -> std::expected<UdpOpened,UdpCipherError> {
            auto const plain_len=packet.size()-40;
            auto const body_len=packet.size()-56;
            if (body_output.size()<body_len) return std::unexpected(UdpCipherError::invalid_length);
            if (body_output.size()>=plain_len) {
                auto opened=ctx.open_to(body_output.first(plain_len),packet.first<24>(),packet.subspan<24>());
                if (!opened || *opened!=plain_len)
                    return std::unexpected(decrypt_error(opened ? crypto::Error::backend_failure : opened.error()));
                UdpOpened result{};
                std::memcpy(result.separate_header.data(),body_output.data(),16);
                if (body_len) std::memmove(body_output.data(),body_output.data()+16,body_len);
                crypto::cleanse(body_output.subspan(body_len,16));
                result.body_size=body_len;
                return result;
            }
            std::array<std::uint8_t,stack_buf_size> stack_plain;
            std::unique_ptr<std::uint8_t[]> heap_plain;
            std::uint8_t* plain=nullptr;
            if (plain_len<=stack_plain.size()) {
                plain=stack_plain.data();
            } else {
                heap_plain.reset(new (std::nothrow) std::uint8_t[plain_len]);
                if (!heap_plain) return std::unexpected(UdpCipherError::crypto);
                plain=heap_plain.get();
            }
            PlainGuard cleanse{plain,plain_len};
            auto opened=ctx.open_to(std::span<std::uint8_t>(plain,plain_len),packet.first<24>(),packet.subspan<24>());
            if (!opened || *opened!=plain_len)
                return std::unexpected(decrypt_error(opened ? crypto::Error::backend_failure : opened.error()));
            UdpOpened result{};
            std::memcpy(result.separate_header.data(),plain,16);
            if (body_len) std::memcpy(body_output.data(),plain+16,body_len);
            result.body_size=body_len;
            return result;
        }
        auto open_aes_body_with_ctx(crypto::AeadContext const& ctx,std::array<std::uint8_t,16> header,
            std::span<std::uint8_t const> ciphertext,std::span<std::uint8_t> body_output) noexcept
            -> std::expected<UdpOpened,UdpCipherError> {
            auto const body_len=ciphertext.size()-16;
            if (body_output.size()<body_len) return std::unexpected(UdpCipherError::invalid_length);
            auto view=std::span<std::uint8_t const,16>{header};
            auto opened=ctx.open_to(body_output.first(body_len),view.subspan<4,12>(),ciphertext);
            if (!opened || *opened!=body_len)
                return std::unexpected(decrypt_error(opened ? crypto::Error::backend_failure : opened.error()));
            return UdpOpened{header,body_len};
        }
    }

    UdpPskState::~UdpPskState() { clear(); }
    auto UdpPskState::clear() noexcept -> void {
        crypto::cleanse(psk_);
        psk_size_=0;
        method_=CipherMethod::aes;
        aes_header_.clear();
        chacha_aead_.clear();
        valid_=false;
    }
    auto UdpPskState::matches(std::span<std::uint8_t const> psk) const noexcept -> bool {
        return valid_ && crypto::constant_time_equal(psk,key());
    }
    auto UdpPskState::reset(std::span<std::uint8_t const> psk,CipherMethod method) noexcept
        -> std::expected<void,UdpCipherError> {
        if (psk.size()!=32 && (psk.size()!=16 || method!=CipherMethod::aes))
            return std::unexpected(UdpCipherError::invalid_key);
        if (method==CipherMethod::aes) {
            if (!aes_header_.reset(psk)) return std::unexpected(UdpCipherError::crypto);
            chacha_aead_.clear();
        } else {
            if (!chacha_aead_.reset(crypto::Aead::xchacha20_poly1305,psk))
                return std::unexpected(UdpCipherError::crypto);
            aes_header_.clear();
        }
        crypto::cleanse(psk_);
        std::memcpy(psk_.data(),psk.data(),psk.size());
        psk_size_=psk.size();
        method_=method;
        valid_=true;
        return {};
    }
    auto UdpPskState::encrypt_header(std::span<std::uint8_t const,16> in,std::span<std::uint8_t,16> out) const noexcept -> bool {
        return valid_ && method_==CipherMethod::aes && aes_header_.encrypt_block(in,out);
    }
    auto UdpPskState::decrypt_header(std::span<std::uint8_t const,16> in,std::span<std::uint8_t,16> out) const noexcept -> bool {
        return valid_ && method_==CipherMethod::aes && aes_header_.decrypt_block(in,out);
    }
    auto UdpPskState::init_session_aead(std::span<std::uint8_t const,8> session_id,
        crypto::AeadContext& out) const noexcept -> std::expected<void,UdpCipherError> {
        if (!valid_ || method_!=CipherMethod::aes) return std::unexpected(UdpCipherError::invalid_key);
        auto subkey=SessionKey::derive_udp(key(),session_id);
        if (!subkey) return std::unexpected(UdpCipherError::crypto);
        if (!out.reset(algorithm(psk_size_),subkey->view())) return std::unexpected(UdpCipherError::crypto);
        return {};
    }

    auto seal_udp_into(UdpPskState const& state,std::span<std::uint8_t const,16> header,
        std::span<std::uint8_t const> body,std::span<std::uint8_t> output,
        crypto::AeadContext const* session_aead,
        std::span<std::array<std::uint8_t,32> const> identities) noexcept
        -> std::expected<std::size_t,UdpCipherError> {
        return seal_udp_parts_into(state,header,body,output,session_aead,identities);
    }

    auto seal_udp_parts_into(UdpPskState const& state,std::span<std::uint8_t const> prefix,
        std::span<std::uint8_t const> payload,std::span<std::uint8_t> output,
        crypto::AeadContext const* session_aead,
        std::span<std::array<std::uint8_t,32> const> identities) noexcept
        -> std::expected<std::size_t,UdpCipherError> {
        if (!state.valid()) return std::unexpected(UdpCipherError::invalid_key);
        auto const method=state.method();
        if (identities.size()>8 || (!identities.empty() && method!=CipherMethod::aes))
            return std::unexpected(UdpCipherError::invalid_key);
        auto const overhead=udp_cipher_overhead(method)+16*identities.size();
        if (prefix.size()<16 || prefix.size()-16>max_packet-overhead ||
            payload.size()>max_packet-overhead-(prefix.size()-16))
            return std::unexpected(UdpCipherError::invalid_length);
        auto const framing=prefix.subspan<16>();
        auto const total=overhead+framing.size()+payload.size();
        if (output.size()<total) return std::unexpected(UdpCipherError::invalid_length);
        if (method==CipherMethod::chacha20)
            return seal_chacha_into(state.chacha_aead(),prefix,payload,output,total);
        auto const header=prefix.first<16>();
        auto const psk=state.key();
        if (identities.empty()) {
            if (!state.encrypt_header(header,output.first<16>())) return std::unexpected(UdpCipherError::crypto);
        } else {
            auto encrypted=transform_aes_block(std::span(identities.front()).first(psk.size()),header,true);
            if (!encrypted) return std::unexpected(UdpCipherError::crypto);
            std::memcpy(output.data(),encrypted->data(),16);
        }
        auto pos=seal_aes_identities(psk,header,identities,output.data());
        if (!pos) return std::unexpected(UdpCipherError::crypto);
        auto seal=[&](crypto::AeadContext const& ctx) -> std::expected<std::size_t,UdpCipherError> {
            auto dest=output.subspan(*pos,total-*pos);
            auto nonce=header.subspan<4,12>();
            auto sealed=framing.empty() ? ctx.seal_to(dest,nonce,payload)
                                        : ctx.seal_scatter_to(dest,nonce,framing,payload);
            if (!sealed || *sealed!=dest.size()) return std::unexpected(UdpCipherError::crypto);
            return total;
        };
        if (session_aead && session_aead->valid()) return seal(*session_aead);
        crypto::AeadContext ctx;
        if (auto init=state.init_session_aead(header.first<8>(),ctx); !init) return std::unexpected(init.error());
        return seal(ctx);
    }

    auto seal_udp_into(std::span<std::uint8_t const> psk,std::span<std::uint8_t const,16> header,
        std::span<std::uint8_t const> body,std::span<std::uint8_t> output,CipherMethod method,
        std::span<std::array<std::uint8_t,32> const> identities) noexcept
        -> std::expected<std::size_t,UdpCipherError> {
        if (psk.size()!=32 && (psk.size()!=16 || method!=CipherMethod::aes))
            return std::unexpected(UdpCipherError::invalid_key);
        if (identities.size()>8 || (!identities.empty() && method!=CipherMethod::aes))
            return std::unexpected(UdpCipherError::invalid_key);
        auto const overhead=udp_cipher_overhead(method)+16*identities.size();
        if (body.size()>max_packet-overhead) return std::unexpected(UdpCipherError::invalid_length);
        auto const total=overhead+body.size();
        if (output.size()<total) return std::unexpected(UdpCipherError::invalid_length);
        if (method==CipherMethod::chacha20) {
            crypto::AeadContext ctx;
            if (!ctx.reset(crypto::Aead::xchacha20_poly1305,psk)) return std::unexpected(UdpCipherError::crypto);
            return seal_chacha_into(ctx,header,body,output,total);
        }
        auto header_key=identities.empty() ? psk : std::span(identities.front()).first(psk.size());
        auto encrypted=transform_aes_block(header_key,header,true);
        auto key=SessionKey::derive_udp(psk,header.first<8>());
        if (!encrypted || !key) return std::unexpected(UdpCipherError::crypto);
        std::memcpy(output.data(),encrypted->data(),16);
        auto pos=seal_aes_identities(psk,header,identities,output.data());
        if (!pos) return std::unexpected(UdpCipherError::crypto);
        crypto::AeadContext ctx;
        if (!ctx.reset(algorithm(psk.size()),key->view())) return std::unexpected(UdpCipherError::crypto);
        auto sealed=ctx.seal_to(output.subspan(*pos,body.size()+16),header.subspan<4,12>(),body);
        if (!sealed || *sealed!=body.size()+16) return std::unexpected(UdpCipherError::crypto);
        return total;
    }

    auto open_udp_aes_body_into(UdpPskState const& state,std::array<std::uint8_t,16> header,
        std::span<std::uint8_t const> ciphertext,std::span<std::uint8_t> body_output,
        crypto::AeadContext const* session_aead) noexcept -> std::expected<UdpOpened,UdpCipherError> {
        if (!state.valid() || state.method()!=CipherMethod::aes)
            return std::unexpected(UdpCipherError::invalid_key);
        if (ciphertext.size()<16 || ciphertext.size()>max_packet-header.size())
            return std::unexpected(UdpCipherError::invalid_length);
        if (session_aead && session_aead->valid())
            return open_aes_body_with_ctx(*session_aead,header,ciphertext,body_output);
        crypto::AeadContext ctx;
        if (auto init=state.init_session_aead(std::span<std::uint8_t const,16>{header}.first<8>(),ctx); !init)
            return std::unexpected(init.error());
        return open_aes_body_with_ctx(ctx,header,ciphertext,body_output);
    }

    auto open_udp_aes_body_into(std::span<std::uint8_t const> psk,std::array<std::uint8_t,16> header,
        std::span<std::uint8_t const> ciphertext,std::span<std::uint8_t> body_output) noexcept
        -> std::expected<UdpOpened,UdpCipherError> {
        if (psk.size()!=16 && psk.size()!=32) return std::unexpected(UdpCipherError::invalid_key);
        if (ciphertext.size()<16 || ciphertext.size()>max_packet-header.size())
            return std::unexpected(UdpCipherError::invalid_length);
        auto view=std::span<std::uint8_t const,16>{header};
        auto key=SessionKey::derive_udp(psk,view.first<8>());
        if (!key) return std::unexpected(UdpCipherError::crypto);
        crypto::AeadContext ctx;
        if (!ctx.reset(algorithm(psk.size()),key->view())) return std::unexpected(UdpCipherError::crypto);
        return open_aes_body_with_ctx(ctx,header,ciphertext,body_output);
    }

    auto open_udp_into(UdpPskState const& state,std::span<std::uint8_t const> packet,
        std::span<std::uint8_t> body_output,crypto::AeadContext const* session_aead) noexcept
        -> std::expected<UdpOpened,UdpCipherError> {
        if (!state.valid()) return std::unexpected(UdpCipherError::invalid_key);
        auto const method=state.method();
        if (packet.size()<udp_cipher_overhead(method) || packet.size()>max_packet)
            return std::unexpected(UdpCipherError::invalid_length);
        if (method==CipherMethod::chacha20)
            return open_chacha_into(state.chacha_aead(),packet,body_output);
        std::array<std::uint8_t,16> header{};
        if (!state.decrypt_header(packet.first<16>(),header)) return std::unexpected(UdpCipherError::crypto);
        return open_udp_aes_body_into(state,header,packet.subspan(16),body_output,session_aead);
    }

    auto open_udp_into(std::span<std::uint8_t const> psk,std::span<std::uint8_t const> packet,
        std::span<std::uint8_t> body_output,CipherMethod method) noexcept
        -> std::expected<UdpOpened,UdpCipherError> {
        if (psk.size()!=32 && (psk.size()!=16 || method!=CipherMethod::aes))
            return std::unexpected(UdpCipherError::invalid_key);
        if (packet.size()<udp_cipher_overhead(method) || packet.size()>max_packet)
            return std::unexpected(UdpCipherError::invalid_length);
        if (method==CipherMethod::chacha20) {
            crypto::AeadContext ctx;
            if (!ctx.reset(crypto::Aead::xchacha20_poly1305,psk)) return std::unexpected(UdpCipherError::crypto);
            return open_chacha_into(ctx,packet,body_output);
        }
        auto header=transform_aes_block(psk,packet.first<16>(),false);
        if (!header) return std::unexpected(UdpCipherError::crypto);
        return open_udp_aes_body_into(psk,*header,packet.subspan(16),body_output);
    }
}
