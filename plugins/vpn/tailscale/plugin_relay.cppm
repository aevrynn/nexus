module;
#include <nexus/protocol_mesh.h>
export module plugin.tailscale.relay;
import std;
import plugin.tailscale.config;
import plugin.tailscale.derp;
import plugin.tailscale.derp_handshake;
import plugin.tailscale.derp_info;
import plugin.tailscale.derp_messages;
import plugin.tailscale.device;
import plugin.tailscale.http;
import plugin.tailscale.services;

export namespace tailscale {
    class RelayConnection {
        enum class Stage { upgrade,server_key,server_info,authenticated };
        Device& device_;
        Channel& channel_;
        Identity const& id_;
        std::string authority_;
        Reply response_;
        derp::ClientHandshake handshake_;
        derp::Decoder decoder_{derp::max_packet_size+derp::key_size};
        Stage stage_=Stage::upgrade;
        bool sent_=false;
        std::vector<std::uint8_t> login_;
        std::array<std::array<std::uint8_t,8>,16> pongs_;
        std::size_t first_pong_{},pong_count_{};
        DerpBucket bucket_{};

        auto write(Event& event) -> int {
            if (!sent_) {
                sent_=true;
                event.written=wire::upgrade_request(event.output,event.capacity,authority_.data(),authority_.size());
                return event.written ? NX_MESH_TRANSFER : NX_MESH_CLOSE;
            }
            if (!login_.empty()) {
                auto result=copy_out(event,login_);
                login_.clear();
                return result;
            }
            if (stage_!=Stage::authenticated) return NX_MESH_IDLE;
            if (pong_count_) {
                auto pong=derp::encode_pong(pongs_[first_pong_]);
                first_pong_=(first_pong_+1)%pongs_.size();
                --pong_count_;
                return copy_out(event,pong);
            }
            while (auto const* packet=device_.next_relay_packet()) {
                auto delay=wire::derp_pace(&bucket_,static_cast<std::int64_t>(event.now_ns),packet->bytes.size());
                if (delay>0) {
                    event.deadline_ns=std::min(channel_.deadline,event.now_ns+static_cast<std::uint64_t>(delay));
                    return NX_MESH_IDLE;
                }
                if (delay<0) {
                    device_.consume_relay_packet();
                    continue;
                }
                event.written=wire::derp_packet(event.output,event.capacity,packet->peer.data(),
                                                packet->bytes.data(),packet->bytes.size());
                device_.consume_relay_packet();
                return event.written ? NX_MESH_TRANSFER : NX_MESH_CLOSE;
            }
            return NX_MESH_IDLE;
        }
        auto receive(derp::Frame frame,std::uint64_t now,bool& notified) -> bool {
            auto payload=frame.payload;
            if (stage_==Stage::server_key) {
                derp::Nonce nonce;
                if (!crypto::random_bytes(id_.device.services(),nonce)) return false;
                auto result=handshake_.start(frame,nonce,point(now));
                if (!result) return false;
                login_=std::move(*result);
                stage_=Stage::server_info;
                channel_.wake();
                return true;
            }
            if (stage_==Stage::server_info) {
                auto settings=handshake_.finish(frame,point(now));
                if (!settings) return false;
                bucket_.bytes_per_second=settings->bytes_per_second;
                bucket_.burst=settings->burst;
                stage_=Stage::authenticated;
                device_.relay_ready(true);
                channel_.deadline=now+110*second;
                channel_.wake();
                return true;
            }
            auto action=wire::derp_event(std::to_underlying(frame.type),payload.data(),payload.size());
            if (action==wire_derp_close) return false;
            // Only complete, valid frames extend the idle timeout. A quiet
            // peer can send KeepAlive or Ping without sending any IP data.
            channel_.deadline=now+110*second;
            if (action==wire_derp_packet)
                return device_.deliver_relay(payload.first<derp::key_size>(),payload.subspan(derp::key_size),
                                             now,notified);
            if (action==wire_derp_pong) {
                auto tail=(first_pong_+pong_count_)%pongs_.size();
                std::copy_n(payload.begin(),8,pongs_[tail].begin());
                if (pong_count_==pongs_.size()) first_pong_=(first_pong_+1)%pongs_.size();
                else if (++pong_count_==1) channel_.wake();
            }
            return true;
        }
    public:
        RelayConnection(Device& device,Channel& channel,Identity const& identity,std::string authority,
                        std::optional<Key> pin,std::uint64_t started)
            : device_(device),channel_(channel),id_(identity),authority_(std::move(authority)),
              response_(*channel.host.http,Reply::Type::relay),
              handshake_(identity.device,pin,point(started),point(channel.deadline)) {}
        auto ready() const noexcept -> bool { return stage_==Stage::authenticated; }
        auto event(Event& event) -> int {
            if (event.now_ns>=channel_.deadline) return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_SENT) return NX_MESH_IDLE;
            if (event.kind==NX_MESH_WRITE) return write(event);
            if (event.kind!=NX_MESH_INPUT) return NX_MESH_CLOSE;
            Bytes input(event.input,event.length);
            if (stage_==Stage::upgrade) {
                auto result=response_.read(input);
                if (!result) return NX_MESH_CLOSE;
                if (!*result) return NX_MESH_IDLE;
                stage_=Stage::server_key;
            }
            bool notified=false;
            if (!decoder_.receive(input,[&](derp::Frame frame) { return receive(frame,event.now_ns,notified); }))
                return NX_MESH_CLOSE;
            return NX_MESH_IDLE;
        }
    };
}
