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
        auto variable=make_request_header(address,padding,payload);
        if (!variable) return std::unexpected(RequestError::invalid_header);
        std::array<std::uint8_t,11> header_bytes;
        auto fixed=write_fixed_header(header_bytes,false,timestamp,static_cast<std::uint16_t>(variable->size()));
        auto cipher=ChunkCipher::create(std::move(*key),true);
        if (!fixed || !cipher) return std::unexpected(RequestError::crypto);
        auto const first_size=fixed->size()+16;
        auto const second_size=variable->size()+16;
        auto const identity_size=identity_keys.size()*16;
        std::vector<std::uint8_t> wire(salt.size()+identity_size+first_size+second_size);
        std::copy(salt.begin(),salt.end(),wire.begin());
        auto position=salt.size();
        for (std::size_t index=0;index<identity_keys.size();++index) {
            auto current=std::span(identity_keys[index]).first(psk.size());
            auto next=index+1<identity_keys.size() ? std::span(identity_keys[index+1]).first(psk.size()) : psk;
            auto header=tcp_identity(current,salt,identity_hash(next),true);
            if (!header) return std::unexpected(RequestError::crypto);
            std::copy(header->begin(),header->end(),wire.begin()+position);
            position+=header->size();
        }
        auto first=cipher->process_to(*fixed,std::span(wire).subspan(position,first_size));
        if (!first) return std::unexpected(chunk_error(first.error()));
        auto second=cipher->process_to(*variable,std::span(wire).subspan(position+first_size,second_size));
        if (!second) return std::unexpected(chunk_error(second.error()));
        if (*first!=first_size || *second!=second_size) return std::unexpected(RequestError::crypto);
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
        std::array<std::uint8_t,11> plaintext;
        auto written=cipher->process_to(input.subspan(encrypted_offset,27),plaintext);
        if (!written) return std::unexpected(chunk_error(written.error()));
        auto fixed=parse_fixed_header(std::span(plaintext).first(*written),false,now);
        if (!fixed) return std::unexpected(RequestError::invalid_header);
        auto admitted=monotonic_now ? replay.admit(salt,*monotonic_now,now) : replay.admit_current(salt,fixed->timestamp);
        if (!admitted) {
            switch (admitted.error()) {
                case ReplayError::duplicate: return std::unexpected(RequestError::replay);
                case ReplayError::full: return std::unexpected(RequestError::capacity);
                case ReplayError::time_reversed: return std::unexpected(RequestError::clock);
                case ReplayError::invalid_salt: return std::unexpected(RequestError::invalid_key_or_salt);
                case ReplayError::invalid_timestamp: return std::unexpected(RequestError::invalid_header);
            }
        }
        return RequestPrefix{std::move(*cipher),std::vector<std::uint8_t>(salt.begin(),salt.end()),fixed->length,consumed};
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
