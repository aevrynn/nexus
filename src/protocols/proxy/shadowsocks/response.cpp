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
        auto cipher=ChunkCipher::create(std::move(*key),true);
        if (!cipher) return std::unexpected(ResponseError::crypto);
        std::vector<std::uint8_t> wire(2*salt.size()+27+payload.size()+16);
        std::copy(salt.begin(),salt.end(),wire.begin());
        auto result=cipher->begin(std::span(wire).subspan(salt.size()),timestamp,request_salt,{},{},payload);
        if (!result) return std::unexpected(chunk_error(result.error()));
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
        auto length=cipher->accept(input.subspan(psk.size(),psk.size()+27),now,request_salt,nullptr,nullptr);
        if (!length) return std::unexpected(length.error()==ChunkError::invalid_header ?
                                            ResponseError::invalid_header : chunk_error(length.error()));
        return ResponsePrefix{std::move(*cipher),*length,consumed};
    }
    auto decode_response_payload(ResponsePrefix prefix, std::span<std::uint8_t const> ciphertext)
        -> std::expected<DecodedResponse,ResponseError> {
        if (ciphertext.size()!=prefix.payload_length+16) return std::unexpected(ResponseError::short_read);
        auto payload=prefix.cipher.process(ciphertext);
        if (!payload) return std::unexpected(chunk_error(payload.error()));
        return DecodedResponse{std::move(prefix.cipher),std::move(*payload)};
    }
}
