export module net.datagram_frame;
import std;

export namespace net {
    enum class ProxyAddressFamily { ipv4, ipv6, domain };
    struct ProxyAddress {
        ProxyAddressFamily family=ProxyAddressFamily::ipv4;
        std::array<std::uint8_t,255> bytes{};
        std::uint8_t length=0;
        std::uint16_t port=0;
        auto operator==(ProxyAddress const&) const -> bool = default;
    };
    enum class DatagramStatus { incomplete, accepted, invalid_address, too_large, closed, invalid_frame };
    enum class AddressWire { socks, uot, packetaddr };
    struct AddressResult { DatagramStatus status=DatagramStatus::incomplete; std::size_t consumed=0; ProxyAddress address{}; };
    auto valid_proxy_address(ProxyAddress const& address) noexcept -> bool;
    auto address_tags(AddressWire wire) noexcept -> std::array<std::uint8_t,3>;
    auto write_proxy_address(std::uint8_t* output,ProxyAddress const& address,AddressWire wire) noexcept -> std::size_t;
    auto append_proxy_address(std::vector<std::uint8_t>& output,ProxyAddress const& address,AddressWire wire) -> bool;
    auto parse_proxy_address(std::span<std::uint8_t const> input,AddressWire wire) noexcept -> AddressResult;
    struct DatagramFraming {
        AddressWire address=AddressWire::uot;
        bool connected=false,crlf=false;
        auto operator==(DatagramFraming const&) const -> bool = default;
    };
    enum class PacketTransportKind { none,framed,xudp };
    struct PacketTransport {
        PacketTransportKind kind=PacketTransportKind::none;
        DatagramFraming framing{};
        bool needs_uot_request=false;
    };
    struct DatagramResult {
        DatagramStatus status=DatagramStatus::incomplete;
        std::size_t consumed=0;
        ProxyAddress destination{};
        std::span<std::uint8_t const> payload{};
    };
    struct DatagramFeed { DatagramStatus status=DatagramStatus::incomplete; std::size_t consumed=0; };
    // Write directly to the reader when a complete unconnected UoT frame
    // fits. Otherwise retain just this frame until the reader drains it.
    class DatagramOutputFrame {
        std::vector<std::uint8_t> tail_;
        std::size_t offset_ = 0;
    public:
        auto pending() const noexcept -> bool { return offset_ < tail_.size(); }
        auto drain(std::span<std::uint8_t> dst) noexcept -> std::size_t;
        auto deliver(ProxyAddress const& address, std::span<std::uint8_t const> payload,
                     std::span<std::uint8_t> dst) -> std::expected<std::size_t, DatagramStatus>;
    };
    auto encode_datagram_into(std::vector<std::uint8_t>& output,DatagramFraming framing,ProxyAddress const& address,
        std::span<std::uint8_t const> payload) -> std::expected<void,DatagramStatus>;
    auto encode_datagram(DatagramFraming framing,ProxyAddress const& address,std::span<std::uint8_t const> payload)
        -> std::expected<std::vector<std::uint8_t>,DatagramStatus>;
    auto parse_datagram(DatagramFraming framing,ProxyAddress const& destination,std::span<std::uint8_t const> input) noexcept -> DatagramResult;
    // One retained datagram. Stop exactly at its boundary so the owner can
    // hold the borrowed packet under downstream backpressure.
    class DatagramDecoder {
        DatagramFraming framing_;
        ProxyAddress destination_;
        std::size_t max_payload_,header_size_=0,frame_size_=0;
        std::unique_ptr<std::uint8_t[]> input_;
        std::size_t input_size_=0,input_cap_=0;
        DatagramStatus failure_=DatagramStatus::incomplete;
        bool ready_=false,closed_=false;
        auto decode(std::span<std::uint8_t const> bytes,bool retain) -> DatagramResult;
        auto append_input(std::uint8_t const* src,std::size_t count) -> void;
        auto input_view() const noexcept -> std::span<std::uint8_t const> {
            return {input_.get(),input_size_};
        }
    public:
        explicit DatagramDecoder(DatagramFraming framing,ProxyAddress destination={},std::size_t max_payload=65535) noexcept
            : framing_(framing),destination_(destination),max_payload_(std::min(max_payload,std::size_t{65535})) {}
        DatagramDecoder(DatagramDecoder const&)=delete;
        auto operator=(DatagramDecoder const&) -> DatagramDecoder& = delete;
        // Consume at most one frame. For a complete frame, payload borrows
        // bytes directly. A split payload borrows the decoder's storage.
        // Finish using either before changing the input or decoder again.
        auto next(std::span<std::uint8_t const> bytes) -> DatagramResult;
        // Retaining API for a caller that needs to overwrite its input
        // before accepting the packet or explicitly releasing backpressure.
        auto feed(std::span<std::uint8_t const> bytes) -> DatagramFeed;
        auto packet() const noexcept -> std::optional<DatagramResult>;
        auto consume() noexcept -> bool;
        auto at_boundary() const noexcept -> bool { return !closed_ && failure_==DatagramStatus::incomplete && !ready_ && input_size_==0; }
        auto close() noexcept -> void;
    };
}
