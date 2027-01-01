// Ready-only burst drain for non-Linux POSIX sockets. Windows uses async recv_from.
export module net.udp_runtime.receive_drain;
import std;
import platform.byte_pool;
import platform.socket_fast_io;
import net.udp_flow_dispatch;

export namespace net::udp_flow::detail {
    struct ReadyDatagramDrainer {
        template<class OnDatagram>
        [[nodiscard]] static auto drain(std::uintptr_t handle,
            std::stop_source const& cancellation,OnDatagram&& on_datagram) -> bool {
            if (cancellation.stop_requested()) return true;
            constexpr auto capacity=std::tuple_size_v<UdpRelay::ReceiveBuffer>;
            platform::ThreadLocalBytePool<capacity,1> storage;
            if (!storage.acquire()) return false;
            auto buffer=std::span(storage.get(),capacity);
            for (unsigned burst=0;burst<16 && !cancellation.stop_requested();++burst) {
                auto res=platform::try_recvfrom_nonblock(handle,std::as_writable_bytes(buffer));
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
