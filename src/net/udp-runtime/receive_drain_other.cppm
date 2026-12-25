// Ready-only burst drain for non-Linux POSIX sockets. Windows uses async recv_from.
export module ss_udp.receive_drain;
import std;
import platform.socket_fast_io;
import shadowsocks.udp_dispatch;

export namespace shadowsocks::detail {
    class ReadyDatagramDrainer {
    public:
        template<class OnDatagram>
        [[nodiscard]] auto drain(std::uintptr_t handle,UdpRelay::ReceiveBuffer& buffer,
            std::stop_source const& cancellation,OnDatagram&& on_datagram) -> bool {
            for (unsigned burst=0;burst<16 && !cancellation.stop_requested();++burst) {
                auto res=platform::try_recvfrom_nonblock(handle,std::as_writable_bytes(std::span(buffer)));
                if (res.status==platform::FastIoStatus::would_block) break;
                if (res.status!=platform::FastIoStatus::ok) return false;
                auto const& peer=res.source;
                if (res.truncated || res.bytes>buffer.size() || (peer.family!=4 && peer.family!=6)) continue;
                on_datagram(std::span<std::uint8_t const>(buffer).first(res.bytes),
                    UdpPeer{peer.family,peer.address,peer.port});
            }
            return true;
        }
    };
}
