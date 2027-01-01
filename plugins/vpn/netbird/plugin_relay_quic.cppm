module;
#include <nexus/protocol_mesh.h>
export module plugin.netbird.relay_quic;
import std;
import plugin.netbird.auth;
import plugin.netbird.ice;
import plugin.netbird.protocol;
import plugin.netbird.relay;
import plugin.sdk.bytes;

export namespace netbird::relay {
    class Quic {
        static constexpr auto control_limit=handshake_limit+2;
        static constexpr std::size_t queue_limit=32;
        nx_mesh_quic_v1 const& api_;
        void* context_;
        nx_socket_address peer_;
        std::uint64_t id_=0;
        std::int64_t stream_=-1;
        bool ready_=false,failed_=false,opened_=false;
        std::deque<Buffer> wire_,messages_;
        Buffer partial_;
        std::uint64_t received_=0,credit_=0,sent_=0;
        std::array<std::uint8_t,control_limit> control_{};
        std::array<std::uint8_t,quic_datagram_limit> datagram_{};
        std::array<std::uint8_t,2048> packet_{};
        std::size_t control_size_=0,submitted_=0,acked_=0,datagram_size_=0,packet_size_=0;

        auto receive_stream(Bytes data) -> bool {
            std::size_t target=2;
            while (!data.empty()) {
                if (partial_.size()>=2) target=2+static_cast<std::size_t>(read_be(Bytes(partial_).first(2)));
                if (target>control_limit) return false;
                auto count=std::min(data.size(),target-partial_.size());
                partial_.insert(partial_.end(),data.data(),data.data()+count);
                data=data.subspan(count);
                if (partial_.size()==2) {
                    target=2+static_cast<std::size_t>(read_be(partial_));
                    if (target<4 || target>control_limit) return false;
                }
                if (partial_.size()!=target) continue;
                auto message=Bytes(partial_).subspan(2);
                if (datagram(message) || messages_.size()==queue_limit) return false;
                messages_.emplace_back(message.begin(),message.end());
                partial_.clear();
                target=2;
            }
            return true;
        }
        auto event(std::uint32_t kind,std::int64_t stream,std::uint64_t offset,Bytes data,std::uint64_t value) -> bool {
            if (kind==NX_QUIC_READY) {
                ready_=value>=quic_datagram_limit;
                return ready_;
            }
            if (kind==NX_QUIC_DATAGRAM) {
                if (data.size()>quic_datagram_limit || !datagram(data)) return false;
                if (messages_.size()<queue_limit) messages_.emplace_back(data.begin(),data.end());
                return true;
            }
            if (kind==NX_QUIC_WRITABLE || kind==NX_QUIC_CONFIRMED) return true;
            if (!opened_ || stream!=stream_) return false;
            if (kind==NX_QUIC_DATA) {
                if (offset!=received_ || !receive_stream(data)) return false;
                credit_+=data.size();
                received_+=data.size();
                return true;
            }
            if (kind==NX_QUIC_ACK) {
                if (offset<sent_ || offset-sent_>submitted_ || value>submitted_-(offset-sent_) ||
                    value>submitted_-acked_) return false;
                acked_+=static_cast<std::size_t>(value);
                return true;
            }
            return false;
        }
        auto command(nx_quic_op& op,std::uint32_t& delay) -> bool {
            return api_.step(context_,id_,&op,1,&delay) && !failed_;
        }
        auto flush_packet(auto const& send) -> bool {
            if (!packet_size_) return true;
            auto result=send(peer_,Bytes(packet_).first(packet_size_));
            if (result>0) packet_size_=0;
            return result>=0;
        }
        auto run(Client& wire,std::uint64_t now,std::uint32_t& delay,auto const& send,auto&& receive,auto&& changed) -> bool {
            std::array<std::uint8_t,handshake_limit> message;
            for (unsigned i=0;i<32;++i) {
                if (!flush_packet(send)) return false;
                if (packet_size_) { delay=1; return true; }
                if (!wire_.empty()) {
                    auto const& bytes=wire_.front();
                    nx_quic_op input{.kind=NX_QUIC_INPUT,.data=bytes.data(),.length=bytes.size()};
                    if (!command(input,delay)) return false;
                    wire_.pop_front();
                }
                while (!messages_.empty()) {
                    auto const& data=messages_.front();
                    if (wire.ready() || !datagram(data)) {
                        nx_mesh_event input{.now_ns=now,.kind=NX_MESH_INPUT,.input=data.data(),.length=data.size()};
                        if (wire.event(input,receive,changed,[]{})!=NX_MESH_IDLE) return false;
                    }
                    messages_.pop_front();
                }
                if (credit_) {
                    nx_quic_op consume{.kind=NX_QUIC_CONSUME,.stream=stream_,.value=credit_};
                    if (!command(consume,delay) || !consume.accepted) return false;
                    credit_=0;
                }
                if (control_size_ && acked_==control_size_) {
                    nexus::bytes::cleanse(std::span(control_).first(control_size_));
                    sent_+=control_size_;
                    acked_=submitted_=control_size_=0;
                }
                if (ready_ && !opened_) {
                    nx_quic_op open{.kind=NX_QUIC_OPEN_BIDI};
                    if (!command(open,delay)) return false;
                    if (open.accepted) { opened_=true; stream_=open.stream; }
                }
                if (opened_ && !control_size_ && !datagram_size_) {
                    nx_mesh_event output{.now_ns=now,.kind=NX_MESH_WRITE,.output=message.data(),.capacity=message.size()};
                    auto status=wire.event(output,receive,changed,[]{});
                    if (status==NX_MESH_CLOSE) return false;
                    if (status==NX_MESH_TRANSFER) {
                        auto bytes=std::span(message).first(output.written);
                        if (datagram(bytes)) {
                            if (bytes.size()>datagram_.size()) return false;
                            std::ranges::copy(bytes,datagram_.begin());
                            datagram_size_=bytes.size();
                        } else {
                            control_[0]=static_cast<std::uint8_t>(bytes.size()>>8);
                            control_[1]=static_cast<std::uint8_t>(bytes.size());
                            std::ranges::copy(bytes,control_.begin()+2);
                            control_size_=bytes.size()+2;
                            nexus::bytes::cleanse(bytes);
                        }
                    }
                }
                nx_quic_op output{.kind=NX_QUIC_FLUSH,.packet=packet_.data(),.capacity=packet_.size()};
                if (control_size_>submitted_) {
                    output.kind=NX_QUIC_SEND;
                    output.stream=stream_;
                    output.data=control_.data()+submitted_;
                    output.length=control_size_-submitted_;
                } else if (datagram_size_) {
                    output.kind=NX_QUIC_SEND_DATAGRAM;
                    output.data=datagram_.data();
                    output.length=datagram_size_;
                }
                if (!command(output,delay)) return false;
                packet_size_=output.produced;
                if (output.kind==NX_QUIC_SEND) submitted_+=output.consumed;
                if (output.kind==NX_QUIC_SEND_DATAGRAM && output.accepted) datagram_size_=0;
                if (!packet_size_ && wire_.empty()) return true;
            }
            if (!flush_packet(send)) return false;
            delay=1;
            return true;
        }
    public:
        Quic(nx_mesh_quic_v1 const& api,void* context,nx_socket_address const& peer,
             Address const& address,nx_option_text role)
            : api_(api),context_(context),peer_(peer) {
            id_=api_.create(context_,SIZE_MAX,&peer_,text(address.host),text("nb-quic-ctrl"),role,5000,
                [](void* user,std::uint32_t kind,std::int64_t stream,std::uint64_t offset,std::uint8_t const* data,
                   std::size_t length,std::uint64_t code) noexcept -> int {
                    auto& self=*static_cast<Quic*>(user);
                    try {
                        if (self.event(kind,stream,offset,Bytes(data,length),code)) return 0;
                    } catch (...) {}
                    self.failed_=true;
                    return -1;
                },this);
        }
        Quic(Quic const&)=delete;
        auto operator=(Quic const&) -> Quic& = delete;
        ~Quic() {
            if (id_) (void)api_.close(context_,id_);
            nexus::bytes::cleanse(control_);
        }
        auto valid() const noexcept -> bool { return id_!=0; }
        auto accept(nx_socket_address const& source,Bytes packet) -> bool {
            if (!ice::equal(source,peer_) || packet.empty() || (packet[0]&0x40)==0) return false;
            if (packet.size()<=packet_.size() && wire_.size()<queue_limit) wire_.emplace_back(packet.begin(),packet.end());
            return true;
        }
        auto poll(Client& client,std::uint64_t now,std::uint32_t& delay,auto const& send,auto&& receive,auto&& changed)
            -> bool {
            nx_mesh_event timer{.now_ns=now,.kind=NX_MESH_SENT};
            return client.event(timer,receive,changed,[]{})==NX_MESH_IDLE &&
                run(client,now,delay,send,receive,changed);
        }
    };
}
