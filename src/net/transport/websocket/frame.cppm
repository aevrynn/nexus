export module websocket.frame;
import std;

export namespace websocket::detail {
    struct Frame {
        unsigned opcode;
        std::uint64_t length;
        std::array<std::uint8_t,4> mask{};
        bool final;
    };

    inline auto close_payload_valid(std::span<std::uint8_t const> bytes) noexcept -> bool {
        if (bytes.empty()) return true;
        if (bytes.size()==1) return false;
        auto status=(unsigned(bytes[0])<<8)|bytes[1];
        if (!(status>=3000 && status<5000) &&
            (status<1000 || status>1014 || status==1004 || status==1005 || status==1006)) return false;
        bytes=bytes.subspan(2);
        while (!bytes.empty()) {
            auto initial=bytes.front();
            if (initial<0x80) {bytes=bytes.subspan(1);continue;}
            auto size=initial>=0xc2 && initial<0xe0 ? 2u :
                initial>=0xe0 && initial<0xf0 ? 3u : initial>=0xf0 && initial<=0xf4 ? 4u : 0u;
            if (!size || size>bytes.size()) return false;
            auto tail=bytes.subspan(1,size-1);
            if ((initial==0xe0 && tail.front()<0xa0) || (initial==0xed && tail.front()>=0xa0) ||
                (initial==0xf0 && tail.front()<0x90) || (initial==0xf4 && tail.front()>=0x90) ||
                !std::ranges::all_of(tail,[](auto byte) {return (byte&0xc0)==0x80;})) return false;
            bytes=bytes.subspan(size);
        }
        return true;
    }

    // The destination can be the input itself or a disjoint frame buffer.
    inline auto xor_mask(std::uint8_t* dst,std::span<std::uint8_t const> bytes,
        std::array<std::uint8_t,4> mask,std::uint64_t offset=0) noexcept -> void {
        if (bytes.empty()) return;
        std::size_t const n=bytes.size();
        auto const rot=static_cast<std::size_t>(offset&3u);
        std::array<std::uint8_t,8> pat{};
        for (std::size_t i=0;i<8;++i) pat[i]=mask[(rot+i)&3u];
        std::uint64_t m64=0;
        std::memcpy(&m64,pat.data(),8);
        std::size_t i=0;
        for (;i+8<=n;i+=8) {
            std::uint64_t w=0;
            std::memcpy(&w,bytes.data()+i,8);
            w^=m64;
            std::memcpy(dst+i,&w,8);
        }
        for (;i<n;++i) dst[i]=bytes[i]^pat[i&7u];
    }

    [[nodiscard]] inline constexpr auto header_size(std::size_t length) noexcept -> std::size_t {
        return length < 126 ? 2 : length <= 65535 ? 4 : 10;
    }

    // The caller owns the message and reserves header_size(length) bytes,
    // plus four mask bytes for client output.
    inline auto write_header(std::uint8_t* out, unsigned opcode, std::size_t length, bool client) noexcept -> void {
        out[0] = static_cast<std::uint8_t>(0x80 | opcode);
        auto mask = client ? 0x80u : 0u;
        if (length < 126) out[1] = static_cast<std::uint8_t>(mask | length);
        else if (length <= 65535) {
            out[1] = static_cast<std::uint8_t>(mask | 126);
            out[2] = static_cast<std::uint8_t>(length >> 8);
            out[3] = static_cast<std::uint8_t>(length);
        } else {
            out[1] = static_cast<std::uint8_t>(mask | 127);
            auto n = static_cast<std::uint64_t>(length);
            for (int i = 9; i > 1; --i) {
                out[i] = static_cast<std::uint8_t>(n);
                n >>= 8;
            }
        }
    }
}
