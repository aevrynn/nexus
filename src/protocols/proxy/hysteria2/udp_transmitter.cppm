export module hysteria2.udp_transmitter;
import std;
import hysteria2.udp;
import hysteria2.wire;

export namespace hysteria2 {
    enum class UdpSendError { busy,invalid,too_large,exhausted,canceled,state };
    struct UdpSendTicket { std::uint64_t generation=0; auto operator==(UdpSendTicket const&) const noexcept -> bool=default; };
    struct UdpWriteView { std::span<std::uint8_t const> header,payload; };
    // Single borrowed datagram, fragmented without payload copies. The caller
    // retains payload through done(ticket). QUIC copies each accepted
    // DATAGRAM into the driver's sealed output packet, so successful native
    // acceptance alone releases a fragment. Socket completion is separate.
    class UdpTransmitter {
        std::array<std::uint8_t,8+8+max_address_bytes> header_{};
        std::span<std::uint8_t const> remaining_;
        std::size_t fragment_size_=0,header_size_=0;
        std::uint64_t generation_=0;
        bool canceled_=false;
    public:
        UdpTransmitter()=default;
        UdpTransmitter(UdpTransmitter const&)=delete;
        auto operator=(UdpTransmitter const&) -> UdpTransmitter& = delete;
        auto submit(std::uint32_t session,std::uint16_t packet,std::string_view address,std::span<std::uint8_t const> bytes,std::size_t budget) noexcept
            -> std::expected<UdpSendTicket,UdpSendError> {
            if (busy()) return std::unexpected(UdpSendError::busy);
            if (generation_==std::numeric_limits<std::uint64_t>::max()) return std::unexpected(UdpSendError::exhausted);
            auto plan=FragmentPlan::create(session,packet,address,bytes,budget);
            if (!plan) return std::unexpected(plan.error()==UdpError::invalid_address ? UdpSendError::invalid : UdpSendError::too_large);
            // Only the fragment index changes. Encode the address once,
            // including when congestion delays acceptance of a fragment.
            auto const first=*plan->fragment(0);
            auto const size=write_udp_header(header_,first);
            if (!size) return std::unexpected(UdpSendError::invalid);
            header_size_=*size;
            remaining_=bytes;
            fragment_size_=first.payload.size();
            canceled_=false;
            return UdpSendTicket{++generation_};
        }
        auto pending() noexcept -> std::optional<UdpWriteView> {
            if (!busy()) return {};
            return UdpWriteView{std::span(header_).first(header_size_),remaining_.first(std::min(fragment_size_,remaining_.size()))};
        }
        auto accepted() noexcept -> bool {
            if (!busy()) return false;
            if (remaining_.size()<=fragment_size_) {
                remaining_={};
                header_size_=0;
            } else {
                remaining_=remaining_.subspan(fragment_size_);
                ++header_[6];
            }
            return true;
        }
        auto done(UdpSendTicket ticket) const noexcept -> std::expected<bool,UdpSendError> {
            if (!ticket.generation || ticket.generation!=generation_) return std::unexpected(UdpSendError::state);
            if (canceled_) return std::unexpected(UdpSendError::canceled);
            return !busy();
        }
        auto cancel() noexcept -> void { remaining_={};header_size_=0;canceled_=true; }
        auto busy() const noexcept -> bool { return header_size_!=0; }
    };
}
