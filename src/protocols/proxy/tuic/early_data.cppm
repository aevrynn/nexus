// TUIC v5 0-RTT early data state & rejection recovery helpers.
export module tuic.early_data;
import std;
import ngtcp2;
import containers.inplace_vector;
import containers.ring_queue;

export namespace tuic::detail {
    template<std::size_t Capacity>
    class PacketQueue {
        using Packet = std::vector<std::uint8_t>;
        std::unique_ptr<Packet[]> slots_;
        containers::RingQueue<Capacity> ring_;

        auto prepare() -> void {
            if (ring_.full()) throw std::length_error("TUIC packet queue full");
            if (!slots_) slots_ = std::make_unique<Packet[]>(Capacity);
        }
    public:
        auto empty() const noexcept -> bool { return ring_.empty(); }
        auto size() const noexcept -> std::size_t { return ring_.size(); }
        auto clear() noexcept -> void {
            slots_.reset();
            ring_.reset();
        }
        auto front() noexcept -> Packet& { return slots_[ring_.front()]; }
        auto pop_front() noexcept -> void {
            front().clear();
            ring_.consume();
        }
        auto push_front(Packet packet) -> void {
            prepare();
            slots_[ring_.prepend()] = std::move(packet);
        }
        auto append_fragment(auto const& fragment) -> void {
            prepare();
            fragment.assign(slots_[ring_.tail()]);
            ring_.commit();
        }
        template<class It>
        auto emplace_back(It first, It last) -> void {
            prepare();
            slots_[ring_.tail()].assign(first, last);
            ring_.commit();
        }
    };

    enum class EarlyPhase : std::uint8_t { inactive, available, accepted, rejected };

    struct EarlyDataState {
        static constexpr std::size_t max_replay_datagrams = 64;
        static constexpr std::size_t max_early_uni_packets = 4;
        EarlyPhase phase = EarlyPhase::inactive;
        bool offered = false;
        bool accepted = false;
        bool rejected = false;
        bool server_early_accepted = false;
        // Replay storage has a protocol-defined cap and only uses stack-like
        // push/pop operations. Keep the vector objects inline with the state.
        containers::inplace_vector<std::vector<std::uint8_t>, max_replay_datagrams> client_sent_datagrams;
        PacketQueue<max_early_uni_packets> server_early_uni_packets;

        [[nodiscard]] auto client_can_send() const noexcept -> bool {
            return phase == EarlyPhase::available;
        }
        auto allow_client() noexcept -> void {
            phase = EarlyPhase::available;
            offered = true;
        }
        auto accept_client() noexcept -> void {
            phase = EarlyPhase::accepted;
            accepted = true;
            client_sent_datagrams.clear();
        }
        auto accept_server() noexcept -> void {
            server_early_accepted = true;
        }
        auto record_client_datagram(std::vector<std::uint8_t> dgram) -> void {
            if (phase == EarlyPhase::available && client_sent_datagrams.size() < max_replay_datagrams)
                client_sent_datagrams.push_back(std::move(dgram));
        }
        auto buffer_server_uni_packet(std::span<std::uint8_t const> wire) -> bool {
            if (server_early_uni_packets.size() >= max_early_uni_packets || wire.size() > 1500) return false;
            server_early_uni_packets.emplace_back(wire.begin(), wire.end());
            return true;
        }
        template<class StreamsArray, class DatagramQueue>
        auto reject_client(ngtcp2::ngtcp2_conn* native, StreamsArray& streams, DatagramQueue& pending_datagrams) -> void {
            phase = EarlyPhase::rejected;
            rejected = true;
            for (auto& slot : streams) {
                if (!slot || !slot->local) continue;
                if (native && slot->id >= 0) (void)ngtcp2::ngtcp2_conn_set_stream_user_data(native, slot->id, nullptr);
                if (slot->released) { slot.reset(); continue; }
                slot->id = -1;
                slot->tx.rewind_for_replay();
                slot->fin_queued = false;
                slot->needs_reopen = true;
            }
            while (!client_sent_datagrams.empty()) {
                if (pending_datagrams.size() < max_replay_datagrams)
                    pending_datagrams.push_front(std::move(client_sent_datagrams.back()));
                client_sent_datagrams.pop_back();
            }
        }
        template<class StreamsArray>
        auto reopen_rejected_streams(ngtcp2::ngtcp2_conn* native, StreamsArray& streams) -> int {
            for (auto& slot : streams) {
                if (!slot || slot->released || !slot->needs_reopen) continue;
                std::int64_t new_id = -1;
                int err = slot->uni
                    ? ngtcp2::ngtcp2_conn_open_uni_stream(native, &new_id, slot.get())
                    : ngtcp2::ngtcp2_conn_open_bidi_stream(native, &new_id, slot.get());
                if (err) return err;
                slot->id = new_id;
                slot->needs_reopen = false;
            }
            return 0;
        }
    };
}
