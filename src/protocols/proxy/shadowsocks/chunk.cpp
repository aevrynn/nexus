module shadowsocks.chunk;
import std;
import crypto;
import crypto.aead_context;
import shadowsocks.codec;
namespace shadowsocks {
    namespace {
        template<bool seal>
        auto apply(void* context, std::uint8_t const* nonce, std::uint8_t const* in, std::size_t length,
                   std::uint8_t* out, std::size_t size) noexcept -> int {
            auto& key=*static_cast<crypto::AeadContext*>(context);
            auto result=seal ? key.seal_to({out,size},{nonce,12},{in,length})
                             : key.open_to({out,size},{nonce,12},{in,length});
            if (!result) return result.error()==crypto::Error::authentication_failed ? auth_failed : backend_failed;
            return *result==size ? 0 : backend_failed;
        }
        auto error(int rc) noexcept -> ChunkError {
            switch (rc) {
                case bad_length: return ChunkError::invalid_length;
                case auth_failed: return ChunkError::authentication_failed;
                case channel_closed: return ChunkError::closed;
                case replay_rejected: return ChunkError::replay;
                case bad_address: case bad_padding: case bad_time: case bad_type: case bad_binding: return ChunkError::invalid_header;
                default: return ChunkError::backend_failure;
            }
        }
    }
    ChunkCipher::ChunkCipher(std::unique_ptr<crypto::AeadContext> aead, Channel const* api, CipherMethod method) noexcept
        : aead_(std::move(aead)), api_(api), method_(method) {}
    ChunkCipher::~ChunkCipher() = default;
    ChunkCipher::ChunkCipher(ChunkCipher&& other) noexcept
        : aead_(std::move(other.aead_)), api_(other.api_), state_(std::exchange(other.state_,{})), method_(other.method_) {}
    auto ChunkCipher::operator=(ChunkCipher&& other) noexcept -> ChunkCipher& {
        if (this!=&other) {
            aead_=std::move(other.aead_);
            api_=other.api_;
            state_=std::exchange(other.state_,{});
            method_=other.method_;
        }
        return *this;
    }
    auto ChunkCipher::create(SessionKey&& key, bool encrypt) -> std::expected<ChunkCipher,ChunkError> {
        if (key.view().size()!=16 && key.view().size()!=32) return std::unexpected(ChunkError::invalid_key);
        auto const& codec=session_codec();
        if (!codec) return std::unexpected(ChunkError::backend_failure);
        auto algorithm=key.method()==CipherMethod::chacha20 ? crypto::Aead::chacha20_poly1305 :
            key.view().size()==16 ? crypto::Aead::aes_128_gcm : crypto::Aead::aes_256_gcm;
        ChunkCipher cipher(std::make_unique<crypto::AeadContext>(),(*codec)->channel,key.method());
        auto ok=cipher.aead_->reset(algorithm,key.view());
        key=SessionKey{};
        if (!ok) return std::unexpected(ok.error()==crypto::Error::invalid_key ? ChunkError::invalid_key : ChunkError::backend_failure);
        cipher.state_.version=channel_abi;
        cipher.state_.size=sizeof(ChannelState);
        if (cipher.api_->start(&cipher.state_,cipher.aead_.get(),encrypt ? apply<true> : apply<false>,encrypt))
            return std::unexpected(ChunkError::backend_failure);
        return cipher;
    }
    auto ChunkCipher::begin(std::span<std::uint8_t> output, std::uint64_t time,
        std::span<std::uint8_t const> binding, std::span<std::uint8_t const> address,
        std::span<std::uint8_t const> padding, std::span<std::uint8_t const> payload)
        -> std::expected<void,ChunkError> {
        auto rc=api_->begin(&state_,output.data(),output.size(),time,binding.data(),binding.size(),
                            address.data(),address.size(),padding.data(),padding.size(),payload.data(),payload.size());
        if (rc) return std::unexpected(error(rc));
        return {};
    }
    auto ChunkCipher::accept(std::span<std::uint8_t const> input, std::uint64_t now,
        std::span<std::uint8_t const> binding, ReplayAdmit admit, void* context)
        -> std::expected<std::uint16_t,ChunkError> {
        std::array<std::uint8_t,32> echoed{};
        std::uint16_t length=0;
        if (binding.size()>echoed.size()) return std::unexpected(ChunkError::invalid_header);
        auto rc=api_->accept(&state_,input.data(),input.size(),!binding.empty(),now,binding.size(),
                             echoed.data(),&length,admit,context);
        if (rc) return std::unexpected(error(rc));
        if (!binding.empty() && !crypto::constant_time_equal(binding,std::span(echoed).first(binding.size()))) {
            state_.active=0;
            return std::unexpected(ChunkError::invalid_header);
        }
        return length;
    }
    auto ChunkCipher::frame(std::span<std::uint8_t const> payload,std::span<std::uint8_t> output)
        -> std::expected<std::size_t,ChunkError> {
        auto rc=api_->frame(&state_,payload.data(),payload.size(),output.data(),output.size());
        if (rc) return std::unexpected(error(rc));
        return payload.size()+34;
    }
    auto ChunkCipher::process_to(std::span<std::uint8_t const> input, std::span<std::uint8_t> output)
        -> std::expected<std::size_t,ChunkError> {
        auto rc=api_->chunk(&state_,input.data(),input.size(),output.data(),output.size());
        if (rc) return std::unexpected(error(rc));
        return state_.sealing ? input.size()+16 : input.size()-16;
    }
    auto ChunkCipher::process(std::span<std::uint8_t const> input) -> std::expected<std::vector<std::uint8_t>,ChunkError> {
        if (!state_.active) return std::unexpected(ChunkError::closed);
        if (state_.sealing ? input.size()>65535 : input.size()<16 || input.size()>65535+16) {
            state_.active=0;
            return std::unexpected(ChunkError::invalid_length);
        }
        std::vector<std::uint8_t> output(state_.sealing ? input.size()+16 : input.size()-16);
        auto written=process_to(input,output);
        if (!written) return std::unexpected(written.error());
        return output;
    }
}
