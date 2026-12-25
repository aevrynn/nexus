// Linux recvmmsg batch drain helper for Shadowsocks UDP listener receive.
export module ss_udp.receive_drain;
import std;
import platform.socket_fast_io;
import platform.udp_batch;
import shadowsocks.udp_dispatch;

export namespace shadowsocks::detail {
    class ReadyDatagramDrainer {
        static constexpr std::size_t kBatch=8;
        struct Batch {
            std::array<platform::UdpRecvSlot,kBatch> slots{};
            std::array<UdpRelay::ReceiveBuffer,kBatch-1> extra;

            Batch() noexcept {
                for (std::size_t i=1;i<slots.size();++i) {
                    slots[i].data=extra[i-1].data();
                    slots[i].capacity=extra[i-1].size();
                }
            }
        };
        std::unique_ptr<Batch> batch_;
    public:
        template<class OnDatagram>
        [[nodiscard]] auto drain(std::uintptr_t handle,UdpRelay::ReceiveBuffer& buffer,
            std::stop_source const& cancellation,OnDatagram&& on_datagram) -> bool {
            // Keep the receive task's buffer as slot zero. Only kernel-written
            // bytes are visible, so the extra slots need no zero fill.
            if (!batch_) batch_.reset(new (std::nothrow) Batch);
            platform::UdpRecvSlot single;
            auto slots=batch_ ? std::span<platform::UdpRecvSlot>(batch_->slots) : std::span(&single,1);
            slots.front().data=buffer.data();
            slots.front().capacity=buffer.size();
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
