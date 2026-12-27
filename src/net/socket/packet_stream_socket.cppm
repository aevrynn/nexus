export module net.packet_stream_socket;
import std;
import net.datagram_frame;
import uot;
import xudp;
import xudp.client_io;
import xudp.client_sessions;
import capy;
import corosio;

export namespace net {
    inline auto packet_peer_address(corosio::endpoint const& peer) -> ProxyAddress {
        ProxyAddress result;result.port=peer.port();
        if(peer.is_v6()) {
            result.family=ProxyAddressFamily::ipv6;result.length=16;
            auto bytes=peer.address().to_v6().to_bytes();std::ranges::copy(bytes,result.bytes.begin());
        } else {
            result.family=ProxyAddressFamily::ipv4;result.length=4;
            auto bytes=peer.address().to_v4().to_bytes();std::ranges::copy(bytes,result.bytes.begin());
        }
        return result;
    }

    // Ordinary packet streams pin one peer. WireGuard can additionally
    // roam when the carrier supports unconnected datagrams. One reader and
    // one writer may run concurrently on the owning executor. Cancel and
    // join both before destroying this socket or its stream.
    template<class Stream, bool Roaming=false>
    class PacketStreamSocket {
        using Clock=std::chrono::steady_clock;
        using Io=corosio::io_context;
        using Endpoint=corosio::endpoint;
        struct Adapter {
            Stream& stream;
            auto write(std::span<std::uint8_t const> bytes) {return stream.send(bytes);}
            auto read(std::span<std::uint8_t> bytes) {return stream.read(bytes);}
            auto cancel() noexcept -> void {stream.cancel();}
        };
        struct Guard {
            PacketStreamSocket& owner;bool completed=false;
            ~Guard(){if(!completed)owner.close();}
        };
        struct Framed {
            DatagramDecoder decoder;
            std::array<std::uint8_t,16384> input;
            std::vector<std::uint8_t> output;
            std::size_t begin=0,end=0;
            Framed(DatagramFraming framing,ProxyAddress const& target):decoder(framing,target) {}
        };
        struct Multiplexed {
            Adapter adapter;
            xudp::ClientIo<Adapter> client;
            capy::async_event ready;
            xudp::Address target;
            std::uint16_t session=0;
            explicit Multiplexed(Stream& stream):adapter{stream},client(adapter,1) {}
        };
        // The two codecs are mutually exclusive. Each uses its own input
        // buffer and keeps incomplete frames until the following receive.
        std::variant<std::monostate,Framed,Multiplexed> channel_;
        Io& context_;
        Stream* stream_=nullptr;
        Endpoint peer_,local_;
        PacketTransport transport_;
        ProxyAddress target_;
        bool fixed_=true,closed_=false,prepared_=false,reading_=false,writing_=false;
        auto fixed_peer() const noexcept -> bool {return !Roaming || fixed_;}
        static auto failure(std::errc code) noexcept -> std::error_code {return std::make_error_code(code);}
        auto send_request(std::span<std::uint8_t const> bytes) -> capy::task<capy::results<>> {
            auto sent=co_await stream_->send(bytes);
            co_return capy::results<>{sent ? std::error_code{} : failure(std::errc::io_error)};
        }
        static auto xaddress(Endpoint const& peer) noexcept -> xudp::Address {
            xudp::Address result;result.port=peer.port();
            if(peer.is_v6()) {
                result.family=xudp::Family::ipv6;result.length=16;
                std::ranges::copy(peer.address().to_v6().to_bytes(),result.bytes.begin());
            } else {
                result.family=xudp::Family::ipv4;result.length=4;
                std::ranges::copy(peer.address().to_v4().to_bytes(),result.bytes.begin());
            }
            return result;
        }
        template<class Address>
        static auto endpoint(Address const& address) noexcept -> std::optional<Endpoint> {
            using Family=decltype(address.family);
            if(!address.port) return {};
            if(address.family==Family::ipv4 && address.length==4) {
                corosio::ipv4_address::bytes_type bytes{};
                std::copy_n(address.bytes.begin(),4,bytes.begin());
                return Endpoint(corosio::ipv4_address(bytes),address.port);
            }
            if(address.family==Family::ipv6 && address.length==16) {
                corosio::ipv6_address::bytes_type bytes{};
                std::copy_n(address.bytes.begin(),16,bytes.begin());
                return Endpoint(corosio::ipv6_address(bytes),address.port);
            }
            return {};
        }
    public:
        explicit PacketStreamSocket(Io& context) noexcept:context_(context) {}
        PacketStreamSocket(PacketStreamSocket const&)=delete;
        auto operator=(PacketStreamSocket const&) -> PacketStreamSocket& = delete;
        ~PacketStreamSocket(){close();}
        auto context() noexcept -> Io& {return context_;}
        // A lower packet transport is connected before this call. The peer is
        // resolved once by the caller, not through the business route again.
        auto attach(Stream& stream,PacketTransport transport,Endpoint peer,bool fixed_peer=true) -> bool {
            if(stream_ || closed_ || !peer.port() || transport.kind==PacketTransportKind::none)return false;
            stream_=&stream;peer_=peer;transport_=transport;target_=packet_peer_address(peer);
            local_=peer.is_v6() ? Endpoint(corosio::ipv6_address{},0) : Endpoint(corosio::ipv4_address{},0);
            if constexpr (Roaming) fixed_=fixed_peer || (transport.kind==PacketTransportKind::framed && transport.framing.connected);
            if(transport.kind==PacketTransportKind::framed)channel_.template emplace<Framed>(transport.framing,target_);
            else if(transport.kind==PacketTransportKind::xudp)channel_.template emplace<Multiplexed>(stream);
            else {stream_=nullptr;return false;}
            return true;
        }
        // UoT's request precedes every framed packet. The caller supplies the
        // same connection deadline already used to establish the lower stream.
        auto prepare(Clock::time_point deadline) -> capy::task<bool> {
            if(!stream_ || closed_ || prepared_)co_return false;
            Guard guard{*this};
            if(Clock::now()>=deadline)co_return false;
            if(transport_.needs_uot_request) {
                if(transport_.kind!=PacketTransportKind::framed)co_return false;
                auto request=uot::encode_request({transport_.framing.connected,target_});
                if(!request)co_return false;
                auto [error]=co_await corosio::timeout(send_request(*request),deadline);
                if(error || closed_ || Clock::now()>=deadline)co_return false;
            }
            prepared_=true;guard.completed=true;co_return true;
        }
        auto close() noexcept -> void {
            if(std::exchange(closed_,true))return;
            if(auto* mux=std::get_if<Multiplexed>(&channel_)) {
                mux->ready.set();
                mux->client.cancel();
            } else {
                if(auto* framed=std::get_if<Framed>(&channel_))framed->decoder.close();
                if(stream_)stream_->cancel();
            }
        }
        auto local_endpoint() const noexcept -> Endpoint {return local_;}
        auto send_to(capy::const_buffer buffer,Endpoint destination) -> capy::task<capy::results<std::size_t>> {
            if(!prepared_ || closed_ || writing_ || (fixed_peer() ? destination!=peer_ : !destination.port()))
                co_return capy::results<std::size_t>{failure(std::errc::invalid_argument),0};
            if(buffer.size()>65535)co_return capy::results<std::size_t>{failure(std::errc::message_size),0};
            writing_=true;struct Active{bool& value;~Active(){value=false;}} active{writing_};Guard guard{*this};
            auto bytes=std::span(static_cast<std::uint8_t const*>(buffer.data()),buffer.size());
            if(auto* mux=std::get_if<Multiplexed>(&channel_)) {
                if(!mux->session) {
                    mux->target=xaddress(destination);
                    auto opened=co_await mux->client.open(mux->target,bytes);
                    if(!opened || closed_)co_return capy::results<std::size_t>{failure(std::errc::io_error),0};
                    mux->session=*opened;mux->ready.set();
                } else {
                    std::optional<xudp::Address> target;
                    if(!fixed_peer()) {
                        auto addr=xaddress(destination);
                        if(addr!=mux->target) target=addr;
                    }
                    auto sent=co_await mux->client.send(mux->session,target,bytes);
                    if(!sent || closed_)co_return capy::results<std::size_t>{failure(std::errc::io_error),0};
                }
            } else {
                auto& output=std::get<Framed>(channel_).output;
                auto encoded=fixed_peer()
                    ? encode_datagram_into(output,transport_.framing,target_,bytes)
                    : encode_datagram_into(output,transport_.framing,packet_peer_address(destination),bytes);
                if(!encoded || !co_await stream_->send(output) || closed_)
                    co_return capy::results<std::size_t>{failure(std::errc::io_error),0};
            }
            guard.completed=true;co_return capy::results<std::size_t>{std::error_code{},buffer.size()};
        }
        auto recv_from(capy::mutable_buffer buffer,Endpoint& source) -> capy::task<capy::results<std::size_t>> {
            return receive(buffer,source,nullptr);
        }
        // DNS keeps a complete response. Copy it directly into the caller's
        // reusable storage without a maximum-size intermediate buffer.
        auto recv_owned(std::vector<std::uint8_t>& bytes,Endpoint& source) -> capy::task<capy::results<std::size_t>> {
            return receive({},source,&bytes);
        }
    private:
        auto receive(capy::mutable_buffer buffer,Endpoint& source,std::vector<std::uint8_t>* owned)
            -> capy::task<capy::results<std::size_t>> {
            if(!prepared_ || closed_ || reading_)co_return capy::results<std::size_t>{failure(std::errc::invalid_argument),0};
            reading_=true;struct Active{bool& value;~Active(){value=false;}} active{reading_};Guard guard{*this};
            auto output=std::span(static_cast<std::uint8_t*>(buffer.data()),buffer.size());
            auto deliver=[&](Endpoint peer,std::span<std::uint8_t const> bytes) -> capy::results<std::size_t> {
                // A short receive consumes one datagram and leaves the next frame intact.
                guard.completed=true;
                if(owned) owned->assign(bytes.begin(),bytes.end());
                else {
                    if(bytes.size()>output.size())return capy::results<std::size_t>{failure(std::errc::message_size),0};
                    std::ranges::copy(bytes,output.begin());
                }
                source=peer;
                return capy::results<std::size_t>{std::error_code{},bytes.size()};
            };
            if(auto* mux=std::get_if<Multiplexed>(&channel_)) {
                while(!closed_ && !mux->session) {
                    mux->ready.clear();auto [error]=co_await mux->ready.wait();
                    if(error)co_return capy::results<std::size_t>{error,0};
                }
                while(!closed_) {
                    auto event=co_await mux->client.read_borrowed();
                    if(!event || closed_ || event->action==xudp::Incoming::ended)break;
                    if(event->action!=xudp::Incoming::datagram || event->session!=mux->session || !event->address)continue;
                    if(fixed_peer()) {
                        if(*event->address==mux->target)co_return deliver(peer_,event->payload);
                    } else if(auto peer=endpoint(*event->address)) co_return deliver(*peer,event->payload);
                }
            } else {
                auto& framed=std::get<Framed>(channel_);
                while(!closed_) {
                    if(framed.begin==framed.end) {
                        auto result=co_await stream_->read(framed.input);
                        if(!result || !*result || *result>framed.input.size() || closed_)break;
                        framed.begin=0;framed.end=*result;
                    }
                    auto packet=framed.decoder.next(std::span(framed.input).subspan(framed.begin,framed.end-framed.begin));
                    framed.begin+=packet.consumed;
                    if(packet.status==DatagramStatus::incomplete && packet.consumed)continue;
                    if(packet.status!=DatagramStatus::accepted)break;
                    if(fixed_peer()) {
                        if(packet.destination==target_)co_return deliver(peer_,packet.payload);
                    } else if(auto peer=endpoint(packet.destination)) co_return deliver(*peer,packet.payload);
                }
            }
            co_return capy::results<std::size_t>{failure(closed_ ? std::errc::operation_canceled : std::errc::io_error),0};
        }
    };
}
