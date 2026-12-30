module shadowsocks.udp_packet;
import std;
import crypto;
import crypto.aead_context;
import shadowsocks.codec;
import shadowsocks.key;
import shadowsocks.udp_cipher;

namespace shadowsocks {
    auto UdpPacketView::own() const -> UdpPacket {
        return {session_id,packet_id,timestamp,client_session,
            {address.begin(),address.end()},{payload.begin(),payload.end()}};
    }
    UdpPacketBuffer::~UdpPacketBuffer() {
        if (used_) crypto::cleanse({data(),used_});
    }
    auto UdpPacketBuffer::prepare(std::size_t size) -> std::span<std::uint8_t> {
        if (size>capacity_) {
            // Reserve at most a datagram of speculative capacity. A larger
            // explicit request is still honored without rounding overflow.
            auto capacity=size<=65536 ? std::bit_ceil(size) : size;
            auto next=std::make_unique_for_overwrite<std::uint8_t[]>(capacity);
            if (used_) crypto::cleanse({data(),used_});
            heap_=std::move(next);
            capacity_=capacity;
        }
        used_=std::max(used_,size);
        return {data(),size};
    }
    namespace {
        auto packet_error(int rc) noexcept -> UdpPacketError {
            switch (rc) {
                case bad_type: return UdpPacketError::invalid_type;
                case bad_time: return UdpPacketError::invalid_timestamp;
                case bad_binding: return UdpPacketError::invalid_session;
                case collision: return UdpPacketError::session_collision;
                case bad_address: return UdpPacketError::invalid_address;
                default: return UdpPacketError::invalid_length;
            }
        }
        auto map(UdpCipherError error) -> UdpPacketError {
            switch (error) {
                case UdpCipherError::invalid_key: return UdpPacketError::invalid_key;
                case UdpCipherError::invalid_length: return UdpPacketError::invalid_length;
                case UdpCipherError::authentication: return UdpPacketError::authentication;
                case UdpCipherError::crypto: return UdpPacketError::crypto;
            }
            return UdpPacketError::crypto;
        }
        struct PreparedEncode {
            std::size_t body_size=0;
            std::size_t total_size=0;
        };
        auto validate_encode(UdpDirection direction,UdpPacketView const& packet,
            std::span<std::uint8_t const> padding,CipherMethod method,
            std::span<std::array<std::uint8_t,32> const> identities) -> std::expected<PreparedEncode,UdpPacketError> {
            if (packet.address.empty() || packet.address.size()>259) return std::unexpected(UdpPacketError::invalid_address);
            auto const server=direction==UdpDirection::server;
            if ((!server && packet.client_session) || (server && (!packet.client_session || *packet.client_session==packet.session_id)))
                return std::unexpected(UdpPacketError::invalid_session);
            if (identities.size()>8 || (!identities.empty() && (server || method!=CipherMethod::aes)))
                return std::unexpected(UdpPacketError::invalid_key);
            auto const fixed=std::size_t{11}+(server ? 8 : 0);
            auto const overhead=udp_cipher_overhead(method)+16*identities.size();
            auto const maximum=65535-overhead;
            if (padding.size()>65535 || fixed+padding.size()+packet.address.size()>maximum ||
                packet.payload.size()>maximum-fixed-padding.size()-packet.address.size())
                return std::unexpected(UdpPacketError::invalid_length);
            auto const body_size=fixed+padding.size()+packet.address.size()+packet.payload.size();
            return PreparedEncode{body_size,overhead+body_size};
        }
        auto fill_encode_prefix(UdpPacketView const& packet,std::span<std::uint8_t const> padding,
            std::span<std::uint8_t> prefix) -> std::expected<void,UdpPacketError> {
            auto const& api=session_codec();
            if (!api) return std::unexpected(UdpPacketError::crypto);
            auto rc=(*api)->write_packet(prefix.data(),prefix.data()+16,prefix.size()-16,
                packet.session_id.data(),packet.packet_id,packet.timestamp,
                packet.client_session ? packet.client_session->data() : nullptr,
                packet.address.data(),packet.address.size(),padding.data(),padding.size());
            if (rc) return std::unexpected(packet_error(rc));
            return {};
        }
        auto encode_prepared(UdpPskState const& state,UdpPacketView const& packet,
            std::span<std::uint8_t const> padding,PreparedEncode prep,std::span<std::uint8_t> output,
            crypto::AeadContext const* session_aead,std::span<std::array<std::uint8_t,32> const> identities)
            -> std::expected<std::size_t,UdpPacketError> {
            // The span API also permits callers to reuse the payload's storage
            // for output. Stage it only on overlap, before writing any header.
            auto payload=packet.payload;
            auto const less=std::less<std::uint8_t const*>{};
            bool const overlap=!payload.empty() && less(output.data(),payload.data()+payload.size()) &&
                less(payload.data(),output.data()+prep.total_size);
            auto const header_size=16+prep.body_size-payload.size();
            auto const staged_size=overlap ? 16+prep.body_size : header_size;
            UdpPacketBuffer scratch;
            auto prefix=scratch.prepare(staged_size);
            auto* data=prefix.data();
            auto filled=fill_encode_prefix(packet,padding,prefix.first(header_size));
            if (!filled) return std::unexpected(filled.error());
            if (overlap) {
                std::memcpy(data+header_size,payload.data(),payload.size());
                payload={};
            }
            auto sealed=seal_udp_parts_into(state,prefix,payload,output.first(prep.total_size),session_aead,identities);
            if (!sealed) return std::unexpected(map(sealed.error()));
            return *sealed;
        }
        auto decode_plaintext(std::array<std::uint8_t,16> const& separate_header,std::span<std::uint8_t const> body,
                              UdpDirection direction,std::uint64_t now,std::optional<std::array<std::uint8_t,8>> expected_client)
            -> std::expected<UdpPacketView,UdpPacketError> {
            auto const server=direction==UdpDirection::server;
            if (server!=expected_client.has_value()) return std::unexpected(UdpPacketError::invalid_session);
            auto const& api=session_codec();
            if (!api) return std::unexpected(UdpPacketError::crypto);
            SessionFields fields{};
            auto rc=(*api)->read_packet(separate_header.data(),body.data(),body.size(),now,
                expected_client ? expected_client->data() : nullptr,&fields);
            if (rc) return std::unexpected(packet_error(rc));
            if (!fields.address_size || fields.address_size>259 || fields.address_offset>body.size() ||
                fields.address_size>body.size()-fields.address_offset ||
                fields.payload_offset!=fields.address_offset+fields.address_size)
                return std::unexpected(UdpPacketError::invalid_length);
            UdpPacketView result;
            std::copy_n(separate_header.begin(),8,result.session_id.begin());
            result.packet_id=fields.packet_id;
            result.timestamp=fields.timestamp;
            result.client_session=expected_client;
            result.address=body.subspan(fields.address_offset,fields.address_size);
            result.payload=body.subspan(fields.payload_offset);
            return result;
        }
    }

    auto encode_udp_packet_into(UdpPskState const& state,UdpDirection direction,UdpPacketView const& packet,
        std::span<std::uint8_t const> padding,std::span<std::uint8_t> output,
        crypto::AeadContext const* session_aead,std::span<std::array<std::uint8_t,32> const> identities)
        -> std::expected<std::size_t,UdpPacketError> {
        if (!state.valid()) return std::unexpected(UdpPacketError::invalid_key);
        auto prep=validate_encode(direction,packet,padding,state.method(),identities);
        if (!prep) return std::unexpected(prep.error());
        if (output.size()<prep->total_size) return std::unexpected(UdpPacketError::invalid_length);
        return encode_prepared(state,packet,padding,*prep,output,session_aead,identities);
    }

    auto encode_udp_packet_view(UdpPskState const& state,UdpDirection direction,UdpPacketView const& packet,
        std::span<std::uint8_t const> padding,crypto::AeadContext const* session_aead,
        std::span<std::array<std::uint8_t,32> const> identities,std::vector<std::uint8_t> storage)
        -> std::expected<std::vector<std::uint8_t>,UdpPacketError> {
        if (!state.valid()) return std::unexpected(UdpPacketError::invalid_key);
        auto prep=validate_encode(direction,packet,padding,state.method(),identities);
        if (!prep) return std::unexpected(prep.error());
        storage.resize(prep->total_size);
        auto sealed=encode_prepared(state,packet,padding,*prep,storage,session_aead,identities);
        if (!sealed) return std::unexpected(sealed.error());
        return storage;
    }

    auto encode_udp_packet_view(std::span<std::uint8_t const> psk,UdpDirection direction,UdpPacketView const& packet,
                                std::span<std::uint8_t const> padding,CipherMethod method,
                                std::span<std::array<std::uint8_t,32> const> identities) -> std::expected<std::vector<std::uint8_t>,UdpPacketError> {
        UdpPskState state;
        if (auto ready=state.reset(psk,method); !ready) return std::unexpected(map(ready.error()));
        return encode_udp_packet_view(state,direction,packet,padding,nullptr,identities);
    }

    auto encode_udp_packet(std::span<std::uint8_t const> psk,UdpDirection direction,UdpPacket const& packet,
                           std::span<std::uint8_t const> padding,CipherMethod method,
                           std::span<std::array<std::uint8_t,32> const> identities) -> std::expected<std::vector<std::uint8_t>,UdpPacketError> {
        return encode_udp_packet_view(psk,direction,
            UdpPacketView{packet.session_id,packet.packet_id,packet.timestamp,packet.client_session,packet.address,packet.payload},
            padding,method,identities);
    }

    auto decode_udp_packet_view(UdpPacketBuffer& buffer,UdpPskState const& state,UdpDirection direction,std::span<std::uint8_t const> packet,
        std::uint64_t now,std::optional<std::array<std::uint8_t,8>> expected_client,
        crypto::AeadContext const* session_aead) -> std::expected<UdpPacketView,UdpPacketError> {
        if ((direction==UdpDirection::server)!=expected_client.has_value())
            return std::unexpected(UdpPacketError::invalid_session);
        if (!state.valid()) return std::unexpected(UdpPacketError::invalid_key);
        auto const method=state.method();
        if (packet.size()<udp_cipher_overhead(method) || packet.size()>65535)
            return std::unexpected(UdpPacketError::invalid_length);
        auto const scratch_len=method==CipherMethod::chacha20 ? (packet.size()-40) : (packet.size()-32);
        auto body=buffer.prepare(scratch_len);
        auto opened=open_udp_into(state,packet,body,session_aead);
        if (!opened) return std::unexpected(map(opened.error()));
        return decode_plaintext(opened->separate_header,opened->body,direction,now,expected_client);
    }

    auto decode_udp_aes_body_view(UdpPacketBuffer& buffer,UdpPskState const& state,std::array<std::uint8_t,16> header,
        std::span<std::uint8_t const> ciphertext,UdpDirection direction,std::uint64_t now,
        std::optional<std::array<std::uint8_t,8>> expected_client,crypto::AeadContext const* session_aead)
        -> std::expected<UdpPacketView,UdpPacketError> {
        if ((direction==UdpDirection::server)!=expected_client.has_value())
            return std::unexpected(UdpPacketError::invalid_session);
        if (!state.valid() || state.method()!=CipherMethod::aes)
            return std::unexpected(UdpPacketError::invalid_key);
        if (ciphertext.size()<16 || ciphertext.size()>65535-header.size())
            return std::unexpected(UdpPacketError::invalid_length);
        auto const body_len=ciphertext.size()-16;
        auto body=buffer.prepare(body_len);
        auto opened=open_udp_aes_body_into(state,header,ciphertext,body,session_aead);
        if (!opened) return std::unexpected(map(opened.error()));
        return decode_plaintext(opened->separate_header,opened->body,direction,now,expected_client);
    }

    auto decode_udp_packet(UdpPskState const& state,UdpDirection direction,std::span<std::uint8_t const> packet,
        std::uint64_t now,std::optional<std::array<std::uint8_t,8>> expected_client,
        crypto::AeadContext const* session_aead) -> std::expected<UdpPacket,UdpPacketError> {
        UdpPacketBuffer scratch;
        return decode_udp_packet_view(scratch,state,direction,packet,now,expected_client,session_aead)
            .transform(&UdpPacketView::own);
    }

    auto decode_udp_packet(std::span<std::uint8_t const> psk,UdpDirection direction,std::span<std::uint8_t const> packet,
                           std::uint64_t now,std::optional<std::array<std::uint8_t,8>> expected_client,CipherMethod method)
        -> std::expected<UdpPacket,UdpPacketError> {
        UdpPacketBuffer buffer;
        return decode_udp_packet_view(buffer,psk,direction,packet,now,expected_client,method).transform(&UdpPacketView::own);
    }

    auto decode_udp_packet_view(UdpPacketBuffer& buffer,std::span<std::uint8_t const> psk,UdpDirection direction,std::span<std::uint8_t const> packet,
                           std::uint64_t now,std::optional<std::array<std::uint8_t,8>> expected_client,CipherMethod method)
        -> std::expected<UdpPacketView,UdpPacketError> {
        if ((direction==UdpDirection::server)!=expected_client.has_value())
            return std::unexpected(UdpPacketError::invalid_session);
        if (psk.size()!=32 && (psk.size()!=16 || method!=CipherMethod::aes))
            return std::unexpected(UdpPacketError::invalid_key);
        if (packet.size()<udp_cipher_overhead(method) || packet.size()>65535)
            return std::unexpected(UdpPacketError::invalid_length);
        auto const scratch_len=method==CipherMethod::chacha20 ? (packet.size()-40) : (packet.size()-32);
        auto body=buffer.prepare(scratch_len);
        auto opened=open_udp_into(psk,packet,body,method);
        if (!opened) return std::unexpected(map(opened.error()));
        return decode_plaintext(opened->separate_header,opened->body,direction,now,expected_client);
    }

    auto decode_udp_identity_view(UdpPacketBuffer& buffer,std::span<std::uint8_t const> psk,std::array<std::uint8_t,16> header,
        std::span<std::uint8_t const> ciphertext,std::uint64_t now) -> std::expected<UdpPacketView,UdpPacketError> {
        if (psk.size()!=16 && psk.size()!=32) return std::unexpected(UdpPacketError::invalid_key);
        if (ciphertext.size()<16 || ciphertext.size()>65535-header.size())
            return std::unexpected(UdpPacketError::invalid_length);
        auto const body_len=ciphertext.size()-16;
        auto body=buffer.prepare(body_len);
        auto opened=open_udp_aes_body_into(psk,header,ciphertext,body);
        if (!opened) return std::unexpected(map(opened.error()));
        return decode_plaintext(opened->separate_header,opened->body,UdpDirection::client,now,{});
    }
}
