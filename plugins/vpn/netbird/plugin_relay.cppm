module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.netbird.relay;
import std;
import plugin.netbird.auth;
import plugin.netbird.network_map;
import plugin.netbird.protocol;
import plugin.sdk.bytes;

export namespace netbird::relay {
    inline constexpr std::string_view path="/relay";
    inline constexpr std::size_t message_limit=8820;
    inline constexpr std::size_t handshake_limit=8192;
    inline constexpr std::size_t quic_datagram_limit=1188;
    using PeerId=std::array<std::uint8_t,36>;
    inline constexpr std::size_t header=2+PeerId{}.size();
    enum class Kind : std::uint8_t {
        transport=3,close=4,health=5,authenticate=6,authenticated=7,subscribe=8,unsubscribe=9,online=10,offline=11,
    };
    inline auto datagram(Bytes message) noexcept -> bool {
        if (message.size()<2) return false;
        auto kind=static_cast<Kind>(message[1]);
        return kind==Kind::transport || kind==Kind::health;
    }

    inline auto peer_id(nx_key_services_v1 const& keys,Key const& key) -> std::optional<PeerId> {
        PeerId id{'s','h','a','-'};
        auto encoded=nexus::bytes::encode_base64(key);
        if (keys.digest(NX_SHA256,key_view(bytes(encoded)),{},id.data()+4,32)) return {};
        return id;
    }

    class Client {
        static constexpr auto seconds=std::uint64_t{1'000'000'000};
        static constexpr std::size_t queue_limit=64,sub_limit=128;
        Buffer initial_;
        std::deque<Buffer> queue_;
        std::uint64_t deadline_;
        std::uint8_t offered_;
        std::uint8_t version_=0;
        bool pong_=false;
        std::string instance_;
        std::vector<PeerId> desired_,subscribed_,online_;
        bool subscriptions_dirty_=false;

        auto write(nx_mesh_event& event,Bytes payload) const noexcept -> int {
            if (!event.output || payload.size()>event.capacity) return NX_MESH_CLOSE;
            std::ranges::copy(payload,event.output);
            event.written=payload.size();
            return NX_MESH_TRANSFER;
        }
        auto subscription(nx_mesh_event& event,Kind kind,std::vector<PeerId>& current,std::span<PeerId const> target)
            -> int {
            auto contains=[&](PeerId const& id){return std::ranges::binary_search(target,id);};
            auto remove=kind==Kind::unsubscribe;
            auto source=remove ? std::span<PeerId const>(current) : target;
            auto capacity=std::min(sub_limit,(event.capacity-2)/PeerId{}.size());
            std::array<PeerId,sub_limit> change;
            std::size_t count=0;
            for (auto const& id:source) {
                if (remove ? contains(id) : std::ranges::binary_search(current,id)) continue;
                if (count==capacity) break;
                change[count++]=id;
            }
            if (!count) return NX_MESH_IDLE;
            event.output[0]=version_;
            event.output[1]=std::to_underlying(kind);
            auto first=event.output+2;
            for (auto const& id:std::span(change).first(count)) {
                first=std::ranges::copy(id,first).out;
                if (!remove) current.push_back(id);
            }
            if (remove) std::erase_if(current,[&](auto const& id){return std::ranges::contains(std::span(change).first(count),id);});
            else std::ranges::sort(current);
            event.written=2+count*PeerId{}.size();
            return NX_MESH_TRANSFER;
        }
    public:
        Client(PeerId const& local,Servers const& servers,AuthKey const& key,std::string_view host,std::uint64_t now)
            : deadline_(now+8*seconds),offered_(servers.token.empty() ? 1 : 2) {
            Buffer credential;
            Buffer extension;
            struct Wipe {
                Buffer& first;
                Buffer& second;
                ~Wipe() { nexus::bytes::cleanse(first); nexus::bytes::cleanse(second); }
            } wipe{credential,extension};
            if (offered_==2) {
                auto proof=key.sign(AuthService::relay,servers.token,host);
                if (!proof) return;
                credential=servers.token;
                extension.push_back(1);
                write_be(extension,8+proof->signature.size()+host.size(),2);
                write_be(extension,proof->time,8);
                extension.insert(extension.end(),proof->signature.begin(),proof->signature.end());
                extension.insert(extension.end(),host.begin(),host.end());
            } else {
                std::array<std::uint8_t,32> signature;
                if (servers.token_payload.empty() ||
                    !nexus::bytes::decode_base64_exact(servers.token_signature,signature)) return;
                credential.reserve(1+signature.size()+servers.token_payload.size());
                credential.push_back(1);
                credential.insert(credential.end(),signature.begin(),signature.end());
                credential.insert(credential.end(),servers.token_payload.begin(),servers.token_payload.end());
            }
            auto size=6+local.size()+credential.size()+extension.size()+(offered_==2 ? 2 : 0);
            if (size>handshake_limit) return;
            initial_.reserve(size);
            for (auto byte:std::array<std::uint8_t,6>{offered_,std::to_underlying(Kind::authenticate),0x21,0x12,0xa4,0x42})
                initial_.push_back(byte);
            initial_.insert(initial_.end(),local.begin(),local.end());
            if (offered_==2) write_be(initial_,credential.size(),2);
            initial_.insert(initial_.end(),credential.begin(),credential.end());
            initial_.insert(initial_.end(),extension.begin(),extension.end());
        }
        ~Client() { nexus::bytes::cleanse(initial_); }
        Client(Client const&)=delete;
        auto operator=(Client const&) -> Client& = delete;
        auto valid() const noexcept -> bool { return !initial_.empty(); }
        auto ready() const noexcept -> bool { return version_!=0; }
        auto online(PeerId const& peer) const noexcept -> bool { return std::ranges::contains(online_,peer); }
        auto instance() const noexcept -> std::string_view { return instance_; }
        auto replace_subscriptions(std::vector<PeerId> peers) -> void {
            std::ranges::sort(peers);
            auto tail=std::ranges::unique(peers);
            peers.erase(tail.begin(),tail.end());
            if (peers==desired_) return;
            desired_=std::move(peers);
            std::erase_if(online_,[&](auto const& id){return !std::ranges::binary_search(desired_,id);});
            subscriptions_dirty_=true;
        }
        auto enqueue(PeerId const& peer,Bytes wire) -> int {
            if (!ready() || wire.size()>NX_WG_PACKET_BYTES || wire.empty()) return -1;
            if (queue_.size()>=queue_limit) return 0;
            Buffer message;
            message.reserve(header+wire.size());
            message.push_back(version_);
            message.push_back(std::to_underlying(Kind::transport));
            message.insert(message.end(),peer.begin(),peer.end());
            message.insert(message.end(),wire.begin(),wire.end());
            queue_.push_back(std::move(message));
            return 1;
        }
        auto event(nx_mesh_event& event,auto&& receive,auto&& changed,auto&& wake) -> int {
            if (event.now_ns>=deadline_) return NX_MESH_CLOSE;
            event.deadline_ns=deadline_;
            if (event.kind==NX_MESH_CONNECTED || event.kind==NX_MESH_SENT) return NX_MESH_IDLE;
            if (event.kind==NX_MESH_WRITE) {
                if (!event.output || event.capacity<header) return NX_MESH_CLOSE;
                if (!initial_.empty()) {
                    auto status=write(event,initial_);
                    nexus::bytes::cleanse(initial_);
                    initial_.clear();
                    return status;
                }
                if (!ready()) return NX_MESH_IDLE;
                if (std::exchange(pong_,false)) {
                    std::array reply{version_,std::to_underlying(Kind::health)};
                    return write(event,reply);
                }
                if (subscriptions_dirty_) {
                    auto result=subscription(event,Kind::unsubscribe,subscribed_,desired_);
                    if (result==NX_MESH_IDLE) result=subscription(event,Kind::subscribe,subscribed_,desired_);
                    if (result!=NX_MESH_IDLE) return result;
                    subscriptions_dirty_=false;
                }
                if (queue_.empty()) return NX_MESH_IDLE;
                auto status=write(event,queue_.front());
                queue_.pop_front();
                changed(false);
                return status;
            }
            if (event.kind!=NX_MESH_INPUT || event.length<2 || event.length>message_limit) return NX_MESH_CLOSE;
            auto message=Bytes(event.input,event.length);
            auto kind=static_cast<Kind>(message[1]);
            auto body=message.subspan(2);
            if (!ready()) {
                if (kind!=Kind::authenticated || message[0]!=offered_ || message.size()>handshake_limit)
                    return NX_MESH_CLOSE;
                if (offered_==2) {
                    if (body.size()<2) return NX_MESH_CLOSE;
                    auto length=read_be(body.first(2));
                    if (!length || length>body.size()-2) return NX_MESH_CLOSE;
                    body=body.subspan(2,length);
                }
                auto url=protobuf::text(body);
                if (url.empty() || url.size()>1024 ||
                    url.find_first_of(std::string_view("\r\n\0",3))!=url.npos) return NX_MESH_CLOSE;
                instance_=url;
                version_=offered_;
                deadline_=event.now_ns+90*seconds;
                changed(true);
                wake();
                return NX_MESH_IDLE;
            }
            if (message[0]!=version_) return NX_MESH_CLOSE;
            if (kind==Kind::close) return NX_MESH_CLOSE;
            if (kind==Kind::health && body.empty()) {
                deadline_=event.now_ns+90*seconds;
                pong_=true;
                wake();
                return NX_MESH_IDLE;
            }
            if (kind==Kind::transport && body.size()>PeerId{}.size() && body.size()<=PeerId{}.size()+NX_WG_PACKET_BYTES) {
                PeerId peer;
                std::ranges::copy(body.first(peer.size()),peer.begin());
                if (std::ranges::binary_search(desired_,peer) && !online(peer)) {
                    online_.push_back(peer);
                    changed(true);
                }
                if (!receive(peer,body.subspan(peer.size()))) return NX_MESH_CLOSE;
            }
            if (kind==Kind::online || kind==Kind::offline) {
                if (body.size()%PeerId{}.size()) return NX_MESH_CLOSE;
                bool updated=false;
                while (!body.empty()) {
                    PeerId peer;
                    std::ranges::copy(body.first(peer.size()),peer.begin());
                    body=body.subspan(peer.size());
                    if (kind==Kind::offline) updated|=std::erase(online_,peer)!=0;
                    else if (std::ranges::binary_search(desired_,peer) && !online(peer)) {
                        online_.push_back(peer);
                        updated=true;
                    }
                }
                if (updated) changed(true);
            }
            return NX_MESH_IDLE;
        }
    };
}
