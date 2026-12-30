export module shadowsocks.identity;
import std;
import crypto;
import blake3;
import shadowsocks.key;
import shadowsocks.codec;

export namespace shadowsocks {
    using IdentityBlock=std::array<std::uint8_t,16>;

    [[nodiscard]] auto identity_hash(std::span<std::uint8_t const> psk) noexcept -> IdentityBlock;
    // SIP023 places this encrypted block between the TCP salt and AEAD chunks.
    [[nodiscard]] auto tcp_identity(std::span<std::uint8_t const> identity_key,
        std::span<std::uint8_t const> salt,std::span<std::uint8_t const,16> block,bool encrypt) noexcept
        -> std::optional<IdentityBlock>;
    // TCP uses the request salt. UDP supplies the separate header as a mask.
    [[nodiscard]] auto write_identities(std::span<std::uint8_t const> psk,
        std::span<std::array<std::uint8_t,32> const> keys, std::span<std::uint8_t const> salt,
        std::uint8_t const* mask,std::span<std::uint8_t> out) -> bool;
    struct UdpIdentity {
        IdentityBlock header;
        IdentityBlock user_hash;
    };
    // The caller must authenticate the remaining ciphertext with the
    // selected user's key before changing any session state.
    [[nodiscard]] auto open_udp_identity(std::span<std::uint8_t const> identity_key,
        std::span<std::uint8_t const> packet) noexcept -> std::optional<UdpIdentity>;
}

namespace shadowsocks {
    namespace {
        struct Hasher {
            blake3::blake3_hasher value{};
            ~Hasher() { crypto::cleanse(std::span{reinterpret_cast<std::uint8_t*>(&value),sizeof(value)}); }
        };
    }

    auto identity_hash(std::span<std::uint8_t const> psk) noexcept -> IdentityBlock {
        Hasher hash;
        blake3::blake3_hasher_init(&hash.value);
        blake3::blake3_hasher_update(&hash.value,psk.data(),psk.size());
        IdentityBlock result;
        blake3::blake3_hasher_finalize(&hash.value,result.data(),result.size());
        return result;
    }

    auto tcp_identity(std::span<std::uint8_t const> identity_key,
        std::span<std::uint8_t const> salt,std::span<std::uint8_t const,16> block,bool encrypt) noexcept
        -> std::optional<IdentityBlock> {
        if ((identity_key.size()!=16 && identity_key.size()!=32) || salt.size()!=identity_key.size()) return {};
        constexpr std::string_view context="shadowsocks 2022 identity subkey";
        Hasher hash;
        blake3::blake3_hasher_init_derive_key_raw(&hash.value,context.data(),context.size());
        blake3::blake3_hasher_update(&hash.value,identity_key.data(),identity_key.size());
        blake3::blake3_hasher_update(&hash.value,salt.data(),salt.size());
        struct Secret {
            std::array<std::uint8_t,32> value{};
            ~Secret() { crypto::cleanse(value); }
        } key;
        auto subkey=std::span(key.value).first(identity_key.size());
        blake3::blake3_hasher_finalize(&hash.value,subkey.data(),subkey.size());
        return transform_aes_block(subkey,block,encrypt);
    }

    auto write_identities(std::span<std::uint8_t const> psk,
        std::span<std::array<std::uint8_t,32> const> keys, std::span<std::uint8_t const> salt,
        std::uint8_t const* mask,std::span<std::uint8_t> out) -> bool {
        if (keys.empty()) return true;
        auto const& api=session_codec();
        if (!api || (psk.size()!=16 && psk.size()!=32) || keys.size()>out.size()/16) return false;
        struct Chain {
            std::span<std::uint8_t const> psk,salt;
            std::span<std::array<std::uint8_t,32> const> keys;
        } chain{psk,salt,keys};
        return (*api)->channel->identities(keys.size(),mask,out.data(),out.size(),
            [](void* ctx,std::size_t i,std::uint8_t const* mask,std::uint8_t* dest) noexcept {
                auto& c=*static_cast<Chain*>(ctx);
                if (i>=c.keys.size()) return -1;
                auto key=std::span(c.keys[i]).first(c.psk.size());
                auto next=i+1==c.keys.size() ? c.psk : std::span(c.keys[i+1]).first(c.psk.size());
                auto hash=identity_hash(next);
                if (mask) for (std::size_t j=0;j<hash.size();++j) hash[j]^=mask[j];
                auto block=mask ? transform_aes_block(key,hash,true) : tcp_identity(key,c.salt,hash,true);
                if (!block) return -1;
                std::memcpy(dest,block->data(),block->size());
                return 0;
            },&chain)==0;
    }

    auto open_udp_identity(std::span<std::uint8_t const> identity_key,
        std::span<std::uint8_t const> packet) noexcept -> std::optional<UdpIdentity> {
        if (packet.size()<48) return {};
        auto header=transform_aes_block(identity_key,packet.first<16>(),false);
        auto hash=transform_aes_block(identity_key,packet.subspan<16,16>(),false);
        if (!header || !hash) return {};
        for (std::size_t index=0;index<hash->size();++index) (*hash)[index]^=(*header)[index];
        return UdpIdentity{*header,*hash};
    }
}
