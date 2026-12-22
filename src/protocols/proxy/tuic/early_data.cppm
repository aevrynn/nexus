// TUIC v5 0-RTT early data state & rejection recovery helpers.
export module tuic.early_data;
import std;
import ngtcp2;
import containers.inplace_vector;

export namespace tuic::detail {
    template<std::size_t Capacity>
    class PacketQueue {
        static_assert(Capacity > 0);
        std::vector<std::vector<std::uint8_t>> slots_;
        std::size_t head_ = 0, size_ = 0;

        auto prepare() -> void {
            if (slots_.empty()) slots_.resize(Capacity);
        }
    public:
        auto empty() const noexcept -> bool { return size_ == 0; }
        auto size() const noexcept -> std::size_t { return size_; }
        auto clear() noexcept -> void {
            if (!slots_.empty()) for (auto& slot : slots_) slot.clear();
            head_ = size_ = 0;
        }
        auto front() noexcept -> std::vector<std::uint8_t>& { return slots_[head_]; }
        auto front() const noexcept -> std::vector<std::uint8_t> const& { return slots_[head_]; }
        auto pop_front() noexcept -> void {
            slots_[head_].clear();
            head_ = (head_ + 1) % Capacity;
            --size_;
        }
        auto push_front(std::vector<std::uint8_t> packet) -> void {
            prepare();
            if (size_ == Capacity) throw std::bad_alloc();
            head_ = (head_ + Capacity - 1) % Capacity;
            slots_[head_] = std::move(packet);
            ++size_;
        }
        auto push_back(std::vector<std::uint8_t> packet) -> void {
            prepare();
            if (size_ == Capacity) throw std::bad_alloc();
            auto const index = (head_ + size_) % Capacity;
            slots_[index] = std::move(packet);
            ++size_;
        }
        template<class It>
        auto emplace_back(It first, It last) -> void {
            push_back(std::vector<std::uint8_t>(first, last));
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
        std::deque<std::vector<std::uint8_t>> server_early_uni_packets;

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
