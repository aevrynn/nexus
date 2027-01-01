// Linux recvmmsg batch drain helper for native UDP listener receive.
export module net.udp_runtime.receive_drain;
import std;
import platform.byte_pool;
import platform.socket_fast_io;
import platform.udp_batch;
import net.udp_flow_dispatch;

export namespace net::udp_flow::detail {
    struct ReadyDatagramDrainer {
        template<class OnDatagram>
        [[nodiscard]] static auto drain(std::uintptr_t handle,
            std::stop_source const& cancellation,OnDatagram&& on_datagram) -> bool {
            if (cancellation.stop_requested()) return true;
            constexpr auto capacity=std::tuple_size_v<UdpRelay::ReceiveBuffer>;
            // Synchronous callbacks only. A nested dispatch gets a separate
            // lease, and an idle socket never pins a batch across a wait.
            constexpr std::size_t batch=8;
            platform::ThreadLocalBytePool<capacity*batch,1> storage;
            platform::ThreadLocalBytePool<capacity,1> fallback;
            std::array<platform::UdpRecvSlot,batch> batch_slots;
            auto slots=std::span<platform::UdpRecvSlot>(batch_slots);
            if (storage.acquire()) {
                for (std::size_t i=0;i<slots.size();++i) {
                    slots[i].data=storage.get()+i*capacity;
                    slots[i].capacity=capacity;
                }
            } else {
                if (!fallback.acquire()) return false;
                slots=slots.first(1);
                slots.front().data=fallback.get();
                slots.front().capacity=capacity;
            }
            int const fd=static_cast<int>(handle);
            for (unsigned round=0;round<4 && !cancellation.stop_requested();++round) {
                auto got=platform::recv_udp_batch(fd,slots);
                if (!got) return false;
                for (std::size_t i=0;i<*got && !cancellation.stop_requested();++i) {
                    auto const& slot=slots[i];
                    if (slot.truncated || slot.received>slot.capacity) continue;
                    auto peer=platform::decode_sockaddr_peer(&slot.peer,slot.peer_len);
                    if (!peer) continue;
                    on_datagram(std::span<std::uint8_t const>(slot.data,slot.received),
                        UdpPeer{peer->family,peer->address,peer->port});
                }
                if (*got<slots.size()) break;
            }
            return true;
        }
    };
}
