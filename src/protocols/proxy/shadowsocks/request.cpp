module shadowsocks.request;
import std;
import shadowsocks.key;
import shadowsocks.chunk;
import shadowsocks.header;
import shadowsocks.replay;
import shadowsocks.identity;
import platform.wall_clock;
namespace shadowsocks {
    namespace {
        auto chunk_error(ChunkError error) -> RequestError {
            return error==ChunkError::authentication_failed ? RequestError::authentication : RequestError::crypto;
        }
    }
    auto encode_request(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> salt,
                        std::uint64_t timestamp, std::span<std::uint8_t const> address,
                        std::span<std::uint8_t const> padding, std::span<std::uint8_t const> payload,
                        std::span<std::array<std::uint8_t,32> const> identity_keys,CipherMethod method)
        -> std::expected<EncodedRequest,RequestError> {
        auto key=SessionKey::derive(psk,salt,method);
        if (!key || identity_keys.size()>8 || (!identity_keys.empty() && method!=CipherMethod::aes))
            return std::unexpected(RequestError::invalid_key_or_salt);
        if (address.empty() || address.size()>259 || padding.size()>900 ||
            payload.size()>65535-address.size()-2-padding.size())
            return std::unexpected(RequestError::invalid_header);
        auto variable_size=address.size()+2+padding.size()+payload.size();
        auto const position=salt.size()+identity_keys.size()*16;
        std::vector<std::uint8_t> wire(position+27+variable_size+16);
        std::copy(salt.begin(),salt.end(),wire.begin());
        if (!identity_keys.empty() && !write_identities(psk,identity_keys,salt,nullptr,
                std::span(wire).subspan(salt.size(),position-salt.size())))
            return std::unexpected(RequestError::crypto);
        auto cipher=ChunkCipher::create(std::move(*key),true);
        if (!cipher) return std::unexpected(RequestError::crypto);
        auto result=cipher->begin(std::span(wire).subspan(position),timestamp,{},address,padding,payload);
        if (!result) return std::unexpected(result.error()==ChunkError::invalid_header ?
                                            RequestError::invalid_header : chunk_error(result.error()));
        return EncodedRequest{std::move(wire),std::move(*cipher)};
    }
    namespace {
    auto decode_prefix(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> input,
                       std::uint64_t now, std::optional<std::chrono::steady_clock::time_point> monotonic_now, ReplayTable& replay,
                       bool has_identity=false,CipherMethod method=CipherMethod::aes)
        -> std::expected<RequestPrefix,RequestError> {
        if (psk.size()!=16 && psk.size()!=32) return std::unexpected(RequestError::invalid_key_or_salt);
        auto encrypted_offset=psk.size()+(has_identity ? 16 : 0);
        auto consumed=encrypted_offset+27;
        if (input.size()<consumed) return std::unexpected(RequestError::short_read);
        auto salt=input.first(psk.size());
        auto key=SessionKey::derive(psk,salt,method);
        if (!key) return std::unexpected(RequestError::invalid_key_or_salt);
        auto cipher=ChunkCipher::create(std::move(*key),false);
        if (!cipher) return std::unexpected(RequestError::crypto);
        struct Admission {
            ReplayTable& table;
            std::span<std::uint8_t const> salt;
            std::optional<std::chrono::steady_clock::time_point> monotonic;
            std::uint64_t wall;
            std::optional<ReplayError> failure;
            bool done=false;
        } admission{replay,salt,monotonic_now,now,{}};
        auto length=cipher->accept(input.subspan(encrypted_offset,27),now,{},[](void* ctx,std::uint64_t timestamp) noexcept {
            auto& a=*static_cast<Admission*>(ctx);
            if (std::exchange(a.done,true)) return -1;
            try {
                auto result=a.monotonic ? a.table.admit(a.salt,*a.monotonic,a.wall) : a.table.admit_current(a.salt,timestamp);
                if (result) return 0;
                a.failure=result.error();
            } catch (...) { a.failure=ReplayError::full; }
            return -1;
        },&admission);
        if (admission.failure) {
            switch (*admission.failure) {
                case ReplayError::duplicate: return std::unexpected(RequestError::replay);
                case ReplayError::full: return std::unexpected(RequestError::capacity);
                case ReplayError::time_reversed: return std::unexpected(RequestError::clock);
                case ReplayError::invalid_salt: return std::unexpected(RequestError::invalid_key_or_salt);
                case ReplayError::invalid_timestamp: return std::unexpected(RequestError::invalid_header);
            }
        }
        if (!length) return std::unexpected(length.error()==ChunkError::invalid_header ?
                                            RequestError::invalid_header : chunk_error(length.error()));
        if (!admission.done) return std::unexpected(RequestError::invalid_header);
        return RequestPrefix{std::move(*cipher),KeyBytes(salt.begin(),salt.end()),*length,consumed};
    }
    }
    auto decode_request_prefix(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> input,
                               std::uint64_t now, std::chrono::steady_clock::time_point monotonic_now, ReplayTable& replay)
        -> std::expected<RequestPrefix,RequestError> {
        return decode_prefix(psk,input,now,monotonic_now,replay);
    }
    auto decode_request_prefix_current(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> input, ReplayTable& replay,
                                       bool has_identity,CipherMethod method)
        -> std::expected<RequestPrefix,RequestError> {
        auto wall=platform::calibrated_wall_seconds();
        if (wall<0) return std::unexpected(RequestError::clock);
        return decode_prefix(psk,input,static_cast<std::uint64_t>(wall),std::nullopt,replay,has_identity,method);
    }
    auto decode_request_header(RequestPrefix prefix, std::span<std::uint8_t const> ciphertext)
        -> std::expected<DecodedRequest,RequestError> {
        if (ciphertext.size()!=prefix.header_length+16) return std::unexpected(RequestError::short_read);
        auto plaintext=prefix.cipher.process(ciphertext);
        if (!plaintext) return std::unexpected(chunk_error(plaintext.error()));
        auto header=parse_request_header(*plaintext);
        if (!header) return std::unexpected(RequestError::invalid_header);
        return DecodedRequest{std::move(prefix.cipher),std::move(prefix.salt),std::move(*header)};
    }
}
