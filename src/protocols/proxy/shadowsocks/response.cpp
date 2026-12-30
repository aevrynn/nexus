module shadowsocks.response;
import std;
import shadowsocks.key;
import shadowsocks.chunk;
import shadowsocks.header;
namespace shadowsocks {
    namespace {
        auto chunk_error(ChunkError error) -> ResponseError {
            return error==ChunkError::authentication_failed ? ResponseError::authentication : ResponseError::crypto;
        }
    }
    auto encode_response(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> salt,
                         std::span<std::uint8_t const> request_salt, std::uint64_t timestamp,
                         std::span<std::uint8_t const> payload,CipherMethod method) -> std::expected<EncodedResponse,ResponseError> {
        if ((psk.size()!=16 && psk.size()!=32) || salt.size()!=psk.size() || request_salt.size()!=psk.size())
            return std::unexpected(ResponseError::invalid_key_or_salt);
        if (payload.empty() || payload.size()>65535) return std::unexpected(ResponseError::invalid_payload);
        auto key=SessionKey::derive(psk,salt,method);
        if (!key) return std::unexpected(ResponseError::invalid_key_or_salt);
        std::array<std::uint8_t,43> header_bytes;
        auto fixed=write_fixed_header(header_bytes,true,timestamp,static_cast<std::uint16_t>(payload.size()),request_salt);
        auto cipher=ChunkCipher::create(std::move(*key),true);
        if (!fixed || !cipher) return std::unexpected(ResponseError::crypto);
        auto const first_size=fixed->size()+16;
        auto const second_size=payload.size()+16;
        std::vector<std::uint8_t> wire(salt.size()+first_size+second_size);
        std::copy(salt.begin(),salt.end(),wire.begin());
        auto const first_offset=salt.size();
        auto first=cipher->process_to(*fixed,std::span(wire).subspan(first_offset,first_size));
        if (!first) return std::unexpected(chunk_error(first.error()));
        auto second=cipher->process_to(payload,std::span(wire).subspan(first_offset+first_size,second_size));
        if (!second) return std::unexpected(chunk_error(second.error()));
        if (*first!=first_size || *second!=second_size) return std::unexpected(ResponseError::crypto);
        return EncodedResponse{std::move(wire),std::move(*cipher)};
    }
    auto decode_response_prefix(std::span<std::uint8_t const> psk, std::span<std::uint8_t const> request_salt,
                                std::span<std::uint8_t const> input, std::uint64_t now,CipherMethod method)
        -> std::expected<ResponsePrefix,ResponseError> {
        if ((psk.size()!=16 && psk.size()!=32) || request_salt.size()!=psk.size())
            return std::unexpected(ResponseError::invalid_key_or_salt);
        auto consumed=2*psk.size()+27;
        if (input.size()<consumed) return std::unexpected(ResponseError::short_read);
        auto key=SessionKey::derive(psk,input.first(psk.size()),method);
        if (!key) return std::unexpected(ResponseError::invalid_key_or_salt);
        auto cipher=ChunkCipher::create(std::move(*key),false);
        if (!cipher) return std::unexpected(ResponseError::crypto);
        std::array<std::uint8_t,43> plaintext;
        auto written=cipher->process_to(input.subspan(psk.size(),psk.size()+27),plaintext);
        if (!written) return std::unexpected(chunk_error(written.error()));
        auto fixed=parse_fixed_header(std::span(plaintext).first(*written),true,now,request_salt);
        if (!fixed) return std::unexpected(ResponseError::invalid_header);
        return ResponsePrefix{std::move(*cipher),fixed->length,consumed};
    }
    auto decode_response_payload(ResponsePrefix prefix, std::span<std::uint8_t const> ciphertext)
        -> std::expected<DecodedResponse,ResponseError> {
        if (ciphertext.size()!=prefix.payload_length+16) return std::unexpected(ResponseError::short_read);
        auto payload=prefix.cipher.process(ciphertext);
        if (!payload) return std::unexpected(chunk_error(payload.error()));
        return DecodedResponse{std::move(prefix.cipher),std::move(*payload)};
    }
}
