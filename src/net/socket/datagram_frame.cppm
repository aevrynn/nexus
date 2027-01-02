module;
#include "../../../include/nexus/protocol_packet_stream.h"
export module net.datagram_frame;
import std;
import capy;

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
    enum class PacketTransportKind { none, framed, channel, native };
    using PacketPrefaceTable = nx_packet_preface_v1;
    struct DatagramResult {
        DatagramStatus status=DatagramStatus::incomplete;
        std::size_t consumed=0;
        ProxyAddress destination{};
        std::span<std::uint8_t const> payload{};
    };
    struct DatagramFeed { DatagramStatus status=DatagramStatus::incomplete; std::size_t consumed=0; };

    struct PacketPreface {
        static constexpr auto capacity = NX_PACKET_PREFACE_CAPACITY;
        std::array<std::uint8_t, capacity> bytes;
        std::size_t size = 0;
        ProxyAddress address;
        bool connected = false;
        auto write(PacketPrefaceTable const&, ProxyAddress const&, bool connected) noexcept -> std::span<std::uint8_t const>;
        auto read(PacketPrefaceTable const&, std::span<std::uint8_t const>&) noexcept -> DatagramStatus;
    };
    struct AddressView {
        ProxyAddressFamily family;
        std::span<std::uint8_t const> bytes;
        std::uint16_t port;

        inline auto matches(ProxyAddress const& a) const noexcept -> bool {
            return !bytes.empty() && family == a.family && port == a.port && bytes.size() == a.length &&
                   std::memcmp(bytes.data(), a.bytes.data(), a.length) == 0;
        }
        // Only retained destinations need owned address storage.
        [[nodiscard]] inline auto store(ProxyAddress& a) const noexcept -> bool {
            if (bytes.empty() || bytes.size() > a.bytes.size()) return false;
            a.family = family;
            a.port = port;
            a.length = static_cast<std::uint8_t>(bytes.size());
            std::memcpy(a.bytes.data(), bytes.data(), bytes.size());
            return true;
        }
    };
    inline auto address_view(ProxyAddress const& a) noexcept -> AddressView {
        return {a.family, {a.bytes.data(), a.length}, a.port};
    }
    inline auto udp_destination(ProxyAddress const& address) noexcept -> nx_destination {
        nx_destination result;
        result.network = NX_UDP;
        result.family = address.family == ProxyAddressFamily::ipv4 ? 4 :
                        address.family == ProxyAddressFamily::ipv6 ? 6 : 0;
        result.length = address.length;
        result.port = address.port;
        std::copy_n(address.bytes.data(), address.length, result.host);
        return result;
    }

    inline auto udp_address_view(nx_destination const& address) noexcept -> std::optional<AddressView> {
        if (address.network != NX_UDP || !address.port) return std::nullopt;
        auto family = ProxyAddressFamily::domain;
        if (address.family == 4 && address.length == 4) family = ProxyAddressFamily::ipv4;
        else if (address.family == 6 && address.length == 16) family = ProxyAddressFamily::ipv6;
        else if (address.family || !address.length) return std::nullopt;
        return AddressView{family, {address.host, address.length}, address.port};
    }

    struct DatagramView {
        AddressView destination;
        std::span<std::uint8_t const> payload;
    };
    // One writer and one reader on the tunnel's executor. A received view
    // is borrowed until the next receive. Cancel and join before destruction.
    struct NativePacketPort {
        struct Operations {
            capy::task<bool> (*send)(void*, ProxyAddress const&, std::span<std::uint8_t const>);
            capy::task<std::optional<DatagramView>> (*receive)(void*);
        };
        void* context = nullptr;
        Operations const* operations = nullptr;

        explicit operator bool() const noexcept { return operations != nullptr; }
        auto send(ProxyAddress const& address, std::span<std::uint8_t const> payload) const -> capy::task<bool> {
            return operations->send(context, address, payload);
        }
        auto receive() const -> capy::task<std::optional<DatagramView>> {
            return operations->receive(context);
        }
    };
    struct PacketTransport {
        PacketTransportKind kind=PacketTransportKind::none;
        DatagramFraming framing{};
        PacketPrefaceTable const* preface = nullptr;
        nx_packet_stream_v1 const* codec = nullptr;
        void const* configuration = nullptr;
        NativePacketPort native{};

        template<class Carrier>
        static auto addressed(Carrier& carrier) noexcept -> PacketTransport {
            static constexpr NativePacketPort::Operations operations{
                [](void* context, ProxyAddress const& address, std::span<std::uint8_t const> payload) {
                    return static_cast<Carrier*>(context)->send_packet(address, payload);
                },
                [](void* context) {
                    return static_cast<Carrier*>(context)->receive_packet();
                }
            };
            return {.kind = PacketTransportKind::native, .native = {&carrier, &operations}};
        }

        [[nodiscard]] static auto plugin(nx_packet_stream_v1 const& api, void const* configuration,
                                         void const* session = nullptr) noexcept -> PacketTransport {
            switch (api.kind(configuration, session)) {
                case NX_ASSOC_FIXED: return {PacketTransportKind::framed, {.connected = true}};
                case NX_ASSOC_ADDRESSED: return {PacketTransportKind::framed, {AddressWire::packetaddr}};
                case NX_ASSOC_SHARED: return {PacketTransportKind::channel, {}, nullptr, &api, configuration};
                default: return {};
            }
        }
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
