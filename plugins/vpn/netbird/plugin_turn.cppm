module;
#include <nexus/protocol_mesh.h>
#include <nexus/protocol_wireguard.h>
export module plugin.netbird.turn;
import std;
import plugin.netbird.auth;
import plugin.netbird.ice;
import plugin.netbird.network_map;
import plugin.netbird.protocol;
import plugin.sdk.bytes;
import plugin.sdk.stun;

export namespace netbird::turn {
    namespace stun=nexus::stun;
    inline constexpr unsigned allocate=0x003,refresh=0x004,permission=0x008;
    inline constexpr unsigned send_data=0x016,receive_data=0x017;
    inline constexpr unsigned lifetime=0x00d,peer_address=0x012,data=0x013,realm=0x014,nonce=0x015;
    inline constexpr unsigned relay_address=0x016,transport=0x019,error=0x009;

    inline auto endpoint(nx_key_services_v1 const& keys,TurnServer const& server) -> std::optional<Address> {
        std::string_view uri=server.host.uri;
        if (server.host.protocol!=HostProtocol::udp || !uri.starts_with("turn:")) return {};
        uri.remove_prefix(5);
        if (uri.starts_with("//")) uri.remove_prefix(2);
        if (uri.ends_with("?transport=udp")) uri.remove_suffix(14);
        return parse_address(keys,uri,3478);
    }

    struct Message {
        ice::Parsed integrity;
        std::optional<nx_socket_address> peer,relay;
        Bytes payload;
        std::string_view realm,nonce;
        std::uint32_t seconds=0;
        unsigned error=0;
    };

    inline auto parse(Bytes bytes) noexcept -> std::optional<Message> {
        auto header=stun::parse_message(bytes);
        if (!header || header->consumed!=bytes.size()) return {};
        Message out{.integrity={.message=*header}};
        stun::detail::Attributes attributes(bytes,*header);
        while (attributes.more()) {
            auto field=attributes.next();
            if (!field) return {};
            if (out.integrity.authenticated && field->type!=0x8028) return {};
            switch (field->type) {
            case peer_address:
            case relay_address: {
                auto decoded=stun::detail::mapped(field->value,header->transaction,true);
                auto& slot=field->type==peer_address ? out.peer : out.relay;
                if (!decoded || slot || !ice::usable(ice::socket(*decoded))) return {};
                slot=ice::socket(*decoded);
                break;
            }
            case data:
                if (!out.payload.empty() || field->value.empty() || field->value.size()>NX_WG_PACKET_BYTES) return {};
                out.payload=field->value;
                break;
            case realm:
            case nonce: {
                auto& slot=field->type==realm ? out.realm : out.nonce;
                if (!slot.empty() || field->value.empty() || field->value.size()>512) return {};
                slot=protobuf::text(field->value);
                break;
            }
            case lifetime:
                if (field->value.size()!=4 || out.seconds) return {};
                out.seconds=static_cast<std::uint32_t>(read_be(field->value));
                break;
            case error:
                if (field->value.size()<4 || out.error || field->value[2]>6 || field->value[3]>99) return {};
                out.error=100u*field->value[2]+field->value[3];
                break;
            case ice::integrity:
                if (field->value.size()!=20) return {};
                out.integrity.tag=field->value;
                out.integrity.authenticated=static_cast<std::size_t>(field->value.data()-bytes.data())-4;
                break;
            }
        }
        return out;
    }

    inline auto append_address(Buffer& packet,nx_socket_address const& address,stun::Transaction const& id) -> void {
        std::array<std::uint8_t,20> value{0,static_cast<std::uint8_t>(address.ip.family==4 ? 1 : 2),
            static_cast<std::uint8_t>((address.port>>8)^stun::cookie[0]),
            static_cast<std::uint8_t>(address.port^stun::cookie[1])};
        auto size=address.ip.family==4 ? 4u : 16u;
        for (unsigned i=0;i<size;++i)
            value[4+i]=address.ip.bytes[i]^(i<4 ? stun::cookie[i] : id[i-4]);
        ice::attribute(packet,peer_address,std::span(value).first(4+size));
    }

    class Client {
        static constexpr auto second=ice::second;
        struct Permission {
            nx_socket_address peer;
            std::uint64_t expiry=0,retry=0;
        };
        struct Request {
            unsigned method;
            stun::Transaction id;
            nx_socket_address peer{};
            Buffer packet;
            std::uint64_t deadline=0;
            unsigned attempts=0;
            bool signed_request=false;
        };
        nx_key_services_v1 const& keys_;
        nx_socket_address server_;
        TurnServer const* credentials_;
        std::string realm_,nonce_;
        std::array<std::uint8_t,16> key_{};
        bool authenticated_=false;
        bool changed_=false;
        std::optional<nx_socket_address> address_;
        std::optional<Request> request_;
        std::vector<Permission> permissions_;
        Buffer outbound_;
        std::uint64_t expiry_=0,refresh_=0,retry_=0;

        auto find(nx_ip_address const& ip) noexcept {
            return std::ranges::find_if(permissions_,[&](auto const& item){return same_address(ip,item.peer.ip);});
        }
        auto begin(unsigned method,nx_socket_address peer={},std::uint32_t requested_lifetime=600) -> bool {
            stun::Transaction id;
            if (keys_.host->secure_random(id.data(),id.size())) return false;
            auto packet=ice::packet(method,id);
            if (method==allocate) ice::attribute_integer(packet,transport,std::uint32_t{17}<<24,4);
            if (method==refresh) ice::attribute_integer(packet,lifetime,requested_lifetime,4);
            if (method==permission) append_address(packet,peer,id);
            if (authenticated_) {
                ice::attribute(packet,ice::username,bytes(credentials_->user));
                ice::attribute(packet,realm,bytes(realm_));
                ice::attribute(packet,nonce,bytes(nonce_));
                if (!ice::seal(keys_,packet,key_)) return false;
            } else ice::length(packet,packet.size()-stun::header_size);
            request_=Request{.method=method,.id=id,.peer=peer,.packet=std::move(packet),.signed_request=authenticated_};
            return true;
        }
        auto challenge(Message const& reply) -> bool {
            if (reply.realm.empty() || reply.nonce.empty() ||
                (authenticated_ && reply.realm!=realm_)) return false;
            if (!authenticated_) {
                auto secret=credentials_->user+":";
                secret+=reply.realm;
                secret+=':';
                secret+=credentials_->password;
                auto result=keys_.md5_fingerprint(key_view(bytes(secret)),key_.data());
                nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(secret.data()),secret.size()});
                if (result) return false;
                realm_=reply.realm;
            }
            nonce_=reply.nonce;
            authenticated_=true;
            return true;
        }
        auto reset(std::uint64_t now) noexcept -> void {
            changed_|=address_.has_value();
            address_.reset();
            request_.reset();
            permissions_.clear();
            retry_=now+5*second;
        }
    public:
        Client(nx_key_services_v1 const& keys,nx_socket_address const& server,TurnServer const& credentials) noexcept
            : keys_(keys),server_(server),credentials_(&credentials) {}
        Client(Client const&)=delete;
        auto operator=(Client const&) -> Client& = delete;
        ~Client() { nexus::bytes::cleanse(key_); }
        auto credentials(TurnServer const& credentials) noexcept -> void { credentials_=&credentials; }
        auto address() const noexcept -> std::optional<nx_socket_address> { return address_; }
        auto changed() noexcept -> bool { return std::exchange(changed_,false); }
        auto deadline(std::uint64_t now) const noexcept -> std::uint64_t {
            if (retry_>now) return retry_;
            if (request_) return request_->deadline;
            if (!address_) return now+500'000'000;
            auto next=std::min(expiry_,refresh_);
            for (auto const& item:permissions_) {
                auto update=item.expiry>60*second ? item.expiry-60*second : 0;
                next=std::min(next,std::max({item.retry,update,now+1'000'000}));
            }
            return next;
        }
        auto close(auto const& send) -> void {
            if (address_ && authenticated_ && begin(refresh,{},0)) (void)send(server_,request_->packet);
        }
        auto tick(std::uint64_t now,auto const& send) -> void {
            if (address_ && now>=expiry_) reset(now);
            if (now<retry_) return;
            if (!request_) {
                if (!address_) (void)begin(allocate);
                else if (now>=refresh_) (void)begin(refresh);
                else {
                    auto need=std::ranges::find_if(permissions_,[&](auto const& item){
                        return now>=item.retry && now+60*second>=item.expiry;
                    });
                    if (need!=permissions_.end()) (void)begin(permission,need->peer);
                }
            }
            if (!request_ || now<request_->deadline) return;
            if (request_->attempts==4) {
                if (request_->method!=permission) reset(now);
                else {
                    auto target=find(request_->peer.ip);
                    if (target!=permissions_.end()) target->retry=now+15*second;
                    request_.reset();
                }
                return;
            }
            auto result=send(server_,request_->packet);
            if (result<0) reset(now);
            else if (!result) request_->deadline=now+10'000'000;
            else request_->deadline=now+(500'000'000ull<<request_->attempts++);
        }
        auto send(nx_socket_address const& peer,Bytes payload,std::uint64_t now,auto const& emit) -> int {
            if (!address_ || peer.ip.family!=address_->ip.family || now>=expiry_ || payload.empty() ||
                payload.size()>NX_WG_PACKET_BYTES) return -1;
            auto item=find(peer.ip);
            if (item==permissions_.end()) {
                if (permissions_.size()>=96) {
                    auto expired=std::ranges::find_if(permissions_,[&](auto const& entry){
                        return now>=entry.expiry && now>=entry.retry;
                    });
                    if (expired==permissions_.end()) return -1;
                    *expired={.peer=peer};
                } else permissions_.push_back({.peer=peer});
                return 0;
            }
            if (now>=item->expiry) return 0;
            stun::Transaction id;
            if (keys_.host->secure_random(id.data(),id.size())) return -1;
            outbound_.clear();
            if (outbound_.capacity()<stun::header_size+32+payload.size())
                outbound_.reserve(stun::header_size+32+NX_WG_PACKET_BYTES);
            write_be(outbound_,send_data,2);
            write_be(outbound_,0,2);
            outbound_.insert(outbound_.end(),stun::cookie.begin(),stun::cookie.end());
            outbound_.insert(outbound_.end(),id.begin(),id.end());
            append_address(outbound_,peer,id);
            ice::attribute(outbound_,data,payload);
            ice::length(outbound_,outbound_.size()-stun::header_size);
            return emit(server_,outbound_);
        }
        auto receive(nx_socket_address const& source,Bytes wire,std::uint64_t now,auto&& receive) -> bool {
            if (!ice::equal(server_,source)) return false;
            auto reply=parse(wire);
            if (!reply) return false;
            auto const& header=reply->integrity.message;
            if (header.type==receive_data) {
                if (address_ && now<expiry_ && reply->peer && !reply->payload.empty()) {
                    auto item=find(reply->peer->ip);
                    if (item!=permissions_.end() && now<item->expiry) receive(*reply->peer,reply->payload);
                }
                return true;
            }
            if (!request_ || header.transaction!=request_->id) return false;
            auto method=request_->method;
            if (request_->signed_request && !ice::verify(keys_,wire,reply->integrity,key_)) return true;
            if (header.type==(method|0x110)) {
                if ((!authenticated_ && reply->error==401) || (authenticated_ && reply->error==438 && nonce_!=reply->nonce)) {
                    if (challenge(*reply) && begin(method,request_->peer)) return true;
                }
                if (method!=permission) reset(now);
                else {
                    auto item=find(request_->peer.ip);
                    if (item!=permissions_.end()) item->retry=now+15*second;
                    request_.reset();
                }
                return true;
            }
            if (!request_->signed_request || header.type!=(method|0x100)) return true;
            if (method==permission) {
                auto item=find(request_->peer.ip);
                if (item!=permissions_.end()) item->expiry=now+300*second;
            } else {
                if (!reply->seconds || (method==allocate && !reply->relay)) { reset(now); return true; }
                auto valid_for=std::min<std::uint64_t>(reply->seconds,600);
                expiry_=now+valid_for*second;
                refresh_=now+std::max<std::uint64_t>(1,valid_for/2)*second;
                if (method==allocate) {
                    changed_=!address_ || !ice::equal(*address_,*reply->relay);
                    address_=reply->relay;
                }
            }
            request_.reset();
            return true;
        }
    };
}
