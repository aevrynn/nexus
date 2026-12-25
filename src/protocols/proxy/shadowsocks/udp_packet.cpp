module shadowsocks.udp_packet;
import std;
import crypto;
import crypto.aead_context;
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
        if (size>local_.size() && size>used_) {
            auto next=std::make_unique_for_overwrite<std::uint8_t[]>(size);
            if (used_) crypto::cleanse({data(),used_});
            heap_=std::move(next);
        }
        used_=std::max(used_,size);
        return {data(),size};
    }
    namespace {
        auto length(std::span<std::uint8_t const> address) -> std::optional<std::size_t> {
            if (address.empty()) return {};
            std::size_t size=0;
            switch (address[0]) {
                case 1: size=7; break;
                case 4: size=19; break;
                case 3:
                    if (address.size()<2 || !address[1]) return {};
                    size=static_cast<std::size_t>(address[1])+4; break;
                default: return {};
            }
            return address.size()>=size ? std::optional{size} : std::nullopt;
        }
        auto store_u64(std::uint8_t* out,std::uint64_t value) noexcept -> void {
            for (std::size_t i=0;i<8;++i) out[i]=static_cast<std::uint8_t>(value>>(56-8*i));
        }
        auto read_u64(std::span<std::uint8_t const,8> bytes) -> std::uint64_t {
            std::uint64_t value=0;
            for (auto byte:bytes) value=(value<<8)|byte;
            return value;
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
            auto address=length(packet.address);
            if (!address || *address!=packet.address.size()) return std::unexpected(UdpPacketError::invalid_address);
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
        auto fill_encode_prefix(UdpDirection direction,UdpPacketView const& packet,
            std::span<std::uint8_t const> padding,std::uint8_t* body,std::span<std::uint8_t,16> header) noexcept -> void {
            auto const server=direction==UdpDirection::server;
            std::size_t pos=0;
            body[pos++]=server ? 1 : 0;
            store_u64(body+pos,packet.timestamp); pos+=8;
            if (server) { std::memcpy(body+pos,packet.client_session->data(),8); pos+=8; }
            body[pos++]=static_cast<std::uint8_t>(padding.size()>>8);
            body[pos++]=static_cast<std::uint8_t>(padding.size());
            if (!padding.empty()) { std::memcpy(body+pos,padding.data(),padding.size()); pos+=padding.size(); }
            std::memcpy(body+pos,packet.address.data(),packet.address.size());
            std::memcpy(header.data(),packet.session_id.data(),8);
            store_u64(header.data()+8,packet.packet_id);
        }
        auto encode_prepared(UdpPskState const& state,UdpDirection direction,UdpPacketView const& packet,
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
            fill_encode_prefix(direction,packet,padding,data+16,prefix.first<16>());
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
            auto const fixed=std::size_t{11}+(server ? 8 : 0);
            if (body.size()<fixed) return std::unexpected(UdpPacketError::invalid_length);
            if (body[0]!=(server ? 1 : 0)) return std::unexpected(UdpPacketError::invalid_type);
            auto const timestamp=read_u64(std::span<std::uint8_t const,8>{body.data()+1,8});
            if ((timestamp>now ? timestamp-now : now-timestamp)>30) return std::unexpected(UdpPacketError::invalid_timestamp);
            UdpPacketView result;
            std::ranges::copy(std::span{separate_header}.first<8>(),result.session_id.begin());
            result.packet_id=read_u64(std::span<std::uint8_t const,8>{separate_header.data()+8,8});
            result.timestamp=timestamp;
            if (server) {
                std::array<std::uint8_t,8> client{}; std::ranges::copy(body.subspan(9,8),client.begin());
                if (client!=*expected_client) return std::unexpected(UdpPacketError::invalid_session);
                if (client==result.session_id) return std::unexpected(UdpPacketError::session_collision);
                result.client_session=client;
            }
            auto const padding_offset=std::size_t{9}+(server ? 8 : 0);
            auto const padding=(static_cast<std::size_t>(body[padding_offset])<<8)|body[padding_offset+1];
            if (padding>body.size()-fixed) return std::unexpected(UdpPacketError::invalid_length);
            auto const remaining=body.subspan(fixed+padding);
            auto const address=length(remaining);
            if (!address) return std::unexpected(UdpPacketError::invalid_address);
            result.address=remaining.first(*address);
            result.payload=remaining.subspan(*address);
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
        return encode_prepared(state,direction,packet,padding,*prep,output,session_aead,identities);
    }

    auto encode_udp_packet_view(UdpPskState const& state,UdpDirection direction,UdpPacketView const& packet,
        std::span<std::uint8_t const> padding,crypto::AeadContext const* session_aead,
        std::span<std::array<std::uint8_t,32> const> identities,std::vector<std::uint8_t> storage)
        -> std::expected<std::vector<std::uint8_t>,UdpPacketError> {
        if (!state.valid()) return std::unexpected(UdpPacketError::invalid_key);
        auto prep=validate_encode(direction,packet,padding,state.method(),identities);
        if (!prep) return std::unexpected(prep.error());
        storage.resize(prep->total_size);
        auto sealed=encode_prepared(state,direction,packet,padding,*prep,storage,session_aead,identities);
        if (!sealed) return std::unexpected(sealed.error());
        return storage;
    }

    auto encode_udp_packet_view(std::span<std::uint8_t const> psk,UdpDirection direction,UdpPacketView const& packet,
                                std::span<std::uint8_t const> padding,CipherMethod method,
                                std::span<std::array<std::uint8_t,32> const> identities) -> std::expected<std::vector<std::uint8_t>,UdpPacketError> {
        auto prep=validate_encode(direction,packet,padding,method,identities);
        if (!prep) return std::unexpected(prep.error());
        if (psk.size()!=32 && (psk.size()!=16 || method!=CipherMethod::aes))
            return std::unexpected(UdpPacketError::invalid_key);
        UdpPacketBuffer scratch;
        auto* body=scratch.prepare(prep->body_size).data();
        std::array<std::uint8_t,16> header{};
        fill_encode_prefix(direction,packet,padding,body,header);
        if (!packet.payload.empty())
            std::memcpy(body+prep->body_size-packet.payload.size(),packet.payload.data(),packet.payload.size());
        std::vector<std::uint8_t> out(prep->total_size);
        auto sealed=seal_udp_into(psk,header,std::span<std::uint8_t const>(body,prep->body_size),out,method,identities);
        if (!sealed) return std::unexpected(map(sealed.error()));
        return out;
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
