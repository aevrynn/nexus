import std;
import net.record_reader;

namespace {
    using Byte=std::uint8_t;
    using Input=std::span<Byte const>;
    struct Probe {
        std::size_t headers=0, bodies=0;
        Byte* last=nullptr;
    };
    struct Codec {
        static constexpr std::size_t header_bytes=1, max_body=9, max_plain=8;
        static int header(void* ctx, Byte const* in, std::size_t* body, std::size_t* plain) {
            ++static_cast<Probe*>(ctx)->headers;
            *plain=in[0];
            *body=*plain+1;
            return 0;
        }
        static int decode(void* ctx, Byte const* in, std::size_t n, Byte* out, std::size_t size) {
            auto& probe=*static_cast<Probe*>(ctx);
            ++probe.bodies;
            probe.last=out;
            if (n!=size+1 || in[0]!=42) return -7;
            std::copy_n(in+1,size,out);
            return 0;
        }
    };
}

int main() {
    constexpr Codec codec{};
    Probe probe;
    std::array<Byte,4> out{};
    // Empty record, two complete records and a bad tag in the same socket read.
    constexpr Byte wire[]={0,42, 2,42,1,2, 3,42,3,4,5, 1,0,9};
    Input pending=wire;
    net::RecordDrain stream({6,7});
    if (stream.drain(codec,&probe,pending,out)!=2 || out[0]!=6 || out[1]!=7 || probe.headers) return 1;
    if (stream.drain(codec,&probe,pending,out)!=2 || out[0]!=1 || out[1]!=2 ||
        pending.data()!=wire+7 || probe.headers!=3 || probe.bodies!=2) return 2;
    if (stream.drain(codec,&probe,pending,out)!=3 || out[0]!=3 || out[2]!=5 ||
        probe.headers!=4 || probe.bodies!=4) return 3;
    if (stream.drain(codec,&probe,pending,out)!=std::unexpected(-7) || stream.finish()) return 4;

    constexpr Byte large[]={6,42,1,2,3,4,5,6, 2,42,7,8};
    for (std::size_t split=1; split<8; ++split) {
        net::RecordDrain drain;
        pending=Input(large).first(split);
        if (drain.drain(codec,&probe,pending,out)!=0 || !pending.empty()) return 5;
        pending=Input(large).subspan(split);
        if (drain.drain(codec,&probe,pending,out)!=4 || out[3]!=4 || pending.size()!=4) return 6;
        if (drain.drain(codec,&probe,pending,out)!=2 || out[0]!=5 || out[1]!=6 || pending.size()!=4) return 7;
        if (drain.drain(codec,&probe,pending,out)!=2 || out[1]!=8 || probe.last!=out.data() ||
            !pending.empty() || !drain.finish()) return 8;
    }
    net::RecordDrain truncated;
    pending=Input(large).first(7);
    if (truncated.drain(codec,&probe,pending,out)!=0 || truncated.finish()) return 9;
    net::RecordDrain oversized;
    constexpr Byte invalid[]={9};
    pending=invalid;
    if (oversized.drain(codec,&probe,pending,out) || oversized.finish()) return 10;
}
