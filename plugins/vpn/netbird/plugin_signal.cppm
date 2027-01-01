module;
#include <nexus/protocol_mesh.h>
export module plugin.netbird.signal;
import std;
import plugin.netbird.auth;
import plugin.netbird.management;
import plugin.netbird.protocol;
import plugin.sdk.box;
import plugin.sdk.bytes;

export namespace netbird::signal {
    enum class Kind : std::uint8_t { offer=0,answer=1,candidate=2,mode=4,idle=5,heartbeat=6 };
    struct Message {
        Kind kind{};
        std::string payload,relay;
        std::uint16_t wireguard_port{};
        Buffer session;
        std::optional<bool> direct;
        ~Message() { nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(payload.data()),payload.size()}); }
    };
    inline auto encode(Message const& message,Key const& local) -> Buffer {
        Buffer body;
        if (message.kind!=Kind::offer) protobuf::append(body,1,std::to_underlying(message.kind));
        if (!message.payload.empty()) protobuf::append(body,2,message.payload);
        if (message.kind==Kind::offer || message.kind==Kind::answer) {
            if (message.wireguard_port) protobuf::append(body,3,message.wireguard_port);
            if (!message.relay.empty()) protobuf::append(body,8,message.relay);
            if (!message.session.empty()) protobuf::append(body,10,message.session);
        }
        if (message.direct) {
            Buffer mode;
            protobuf::append(mode,1,*message.direct ? 1u : 0u);
            protobuf::append(body,5,mode);
        }
        protobuf::append(body,14,local);
        return body;
    }
    inline auto decode(Bytes data,Key const& peer) -> std::optional<Message> {
        Message out{};
        auto parse_string=[](protobuf::Field f,std::string& value,std::size_t limit) {
            if (f.wire!=2 || f.data.size()>limit) return false;
            auto text=protobuf::text(f.data);
            if (text.find_first_of(std::string_view("\r\n\0",3))!=text.npos) return false;
            value=text;
            return true;
        };
        bool sender=false;
        auto ok=protobuf::fields(data,[&](protobuf::Field f) {
            switch (f.number) {
            case 1:
                if (f.wire!=0 || f.integer>6 || f.integer==3) return false;
                out.kind=static_cast<Kind>(f.integer);
                return true;
            case 2: return parse_string(f,out.payload,2048);
            case 3:
                if (f.wire!=0 || f.integer>65535) return false;
                out.wireguard_port=static_cast<std::uint16_t>(f.integer);
                return true;
            case 5:
                return f.wire==2 && protobuf::fields(f.data,[&](protobuf::Field mode) {
                    if (mode.number!=1) return true;
                    if (mode.wire!=0 || mode.integer>1) return false;
                    out.direct=mode.integer!=0;
                    return true;
                });
            case 8: return parse_string(f,out.relay,1024);
            case 10:
                if (f.wire!=2 || f.data.size()>64) return false;
                out.session.assign(f.data.begin(),f.data.end());
                return true;
            case 14:
                return f.wire==2 && !std::exchange(sender,true) && std::ranges::equal(f.data,peer);
            default: return true;
            }
        });
        if (!ok) return {};
        if (out.kind==Kind::offer || out.kind==Kind::answer) {
            auto separator=out.payload.find(':');
            if (separator==out.payload.npos || out.payload.find(':',separator+1)!=out.payload.npos) return {};
        }
        return out;
    }

    class Client {
        static constexpr auto seconds=std::uint64_t{1'000'000'000};
        static constexpr auto connect_rpc="/signalexchange.SignalExchange/ConnectStream";
        static constexpr auto send_rpc="/signalexchange.SignalExchange/Send";
        static constexpr std::size_t max_signal_packet=4096,queue_limit=128;
        nx_mesh_http_v2 const& http_;
        nx_key_services_v1 const& keys_;
        AuthKey const& auth_;
        Address address_;
        Bytes local_secret_;
        Key local_public_;
        std::string public_text_;
        Buffer token_;
        std::deque<Buffer> pending_;
        std::optional<management::Rpc> read_,send_;
        std::unique_ptr<nx_mesh_http,decltype(nx_mesh_http_v2::destroy)> connection_;
        std::uint64_t deadline_, next_heartbeat_,send_deadline_{};
        bool registered_=false;

        auto metadata(bool registration,auto&& start) const -> bool {
            auto http_text=[](std::string_view s) -> nx_http_text { return {s.data(),s.size()}; };
            std::array<nx_http_field,5> fields;
            std::size_t count=0;
            auto add=[&](std::string_view name,std::string_view value) {
                fields[count++]={http_text(name),http_text(value)};
            };
            if (registration) add("x-wiretrustee-peer-id",public_text_);
            if (token_.empty()) return start(std::span(fields).first(count));
            auto proof=auth_.sign(AuthService::signal,token_,address_.host);
            if (!proof) return false;
            auto token=nexus::bytes::encode_base64(token_);
            auto signature=nexus::bytes::encode_base64(proof->signature);
            auto timestamp=std::to_string(proof->time);
            while (token.ends_with('=')) token.pop_back();
            while (signature.ends_with('=')) signature.pop_back();
            add("x-netbird-auth-token-bin",token);
            add("x-netbird-auth-ts",timestamp);
            add("x-netbird-auth-host",proof->host);
            add("x-netbird-auth-sig-bin",signature);
            auto ok=start(std::span(fields).first(count));
            nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(token.data()),token.size()});
            return ok;
        }
        auto send_next(std::uint64_t now) -> bool {
            if (send_ || pending_.empty()) return true;
            send_.emplace(http_);
            if (!metadata(false,[&](auto fields) {
                return send_->start(connection_.get(),address_.authority,send_rpc,pending_.front(),fields);
            })) return false;
            pending_.pop_front();
            send_deadline_=now+10*seconds;
            return true;
        }
        auto deliver(Bytes data,auto&& known,auto&& receive) -> bool {
            std::optional<Key> from,to;
            Bytes sealed;
            bool server_heartbeat=false;
            auto ok=protobuf::fields(data,[&](protobuf::Field f) {
                if (f.number>=2 && f.number<=5 && f.wire!=2) return false;
                switch (f.number) {
                case 2:
                    if (from) return false;
                    from=parse_key(protobuf::text(f.data));
                    return from.has_value();
                case 3:
                    if (to) return false;
                    to=parse_key(protobuf::text(f.data));
                    return to.has_value();
                case 4:
                    if (!sealed.empty() || f.data.empty()) return false;
                    sealed=f.data;
                    return true;
                case 5: return !std::exchange(server_heartbeat,true) && f.data.empty();
                default: return true;
                }
            });
            if (!ok) return true;
            if (server_heartbeat) return true;
            constexpr auto nonce=nexus::box::nonce_size;
            constexpr auto overhead=nonce+nexus::box::tag_size;
            if (!from || (to && *to!=local_public_) || sealed.size()<overhead || sealed.size()>max_signal_packet ||
                ((*from)!=local_public_ && !known(*from))) return true;
            auto key=nexus::box::SharedKey::derive(keys_,local_secret_,*from);
            if (!key) return true;
            std::array<std::uint8_t,max_signal_packet> clear;
            auto plain=std::span(clear).first(sealed.size()-overhead);
            nexus::bytes::Wipe wipe{plain};
            if (!key->open_to(plain,sealed.first(nonce),sealed.subspan(nonce))) return true;
            auto message=decode(plain,*from);
            if (!message || (*from==local_public_ && message->kind!=Kind::heartbeat)) return true;
            return receive(*from,*message);
        }
    public:
        Client(nx_mesh_http_v2 const& http,nx_key_services_v1 const& keys,AuthKey const& auth,
               Address remote,Bytes local_secret,Key const& local,Bytes token,std::uint64_t now)
            : http_(http),keys_(keys),auth_(auth),address_(std::move(remote)),local_secret_(local_secret),
              local_public_(local),public_text_(nexus::bytes::encode_base64(local)),token_(token.begin(),token.end()),
              connection_(http.create(2u*1024u*1024u),http.destroy),deadline_(now+15*seconds),next_heartbeat_(now+2*seconds) {}
        ~Client() { nexus::bytes::cleanse(token_); }
        Client(Client const&)=delete;
        auto operator=(Client const&) -> Client& = delete;
        auto registered() const noexcept -> bool { return registered_; }
        [[nodiscard]] auto enqueue(Key const& to,Message const& message) -> bool {
            if (pending_.size()>=queue_limit) return false;
            auto key=nexus::box::SharedKey::derive(keys_,local_secret_,to);
            if (!key) return false;
            auto body=encode(message,local_public_);
            constexpr auto nonce=nexus::box::nonce_size;
            constexpr auto overhead=nonce+nexus::box::tag_size;
            bool ok=false;
            Buffer sealed(overhead+body.size());
            if (sealed.size()<=max_signal_packet && keys_.host->secure_random(sealed.data(),nonce)==0)
                ok=key->seal_to(std::span(sealed).subspan(nonce),std::span(sealed).first(nonce),body).has_value();
            nexus::bytes::cleanse(body);
            if (!ok) return false;
            Buffer envelope;
            protobuf::append(envelope,2,public_text_);
            protobuf::append(envelope,3,nexus::bytes::encode_base64(to));
            protobuf::append(envelope,4,sealed);
            pending_.push_back(std::move(envelope));
            return true;
        }
        [[nodiscard]] auto event(nx_mesh_event& event,auto&& known,auto&& receive,auto&& changed,auto&& wake) -> int {
            if (!connection_ || event.now_ns>=deadline_ || (send_ && event.now_ns>=send_deadline_))
                return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_CONNECTED) {
                read_.emplace(http_);
                return metadata(true,[&](auto fields) {
                    return read_->start(connection_.get(),address_.authority,connect_rpc,{},fields,false);
                }) ? NX_MESH_IDLE : NX_MESH_CLOSE;
            }
            if (!read_) return NX_MESH_CLOSE;
            event.deadline_ns=std::min(deadline_,next_heartbeat_);
            if (send_) event.deadline_ns=std::min(event.deadline_ns,send_deadline_);
            if (event.kind==NX_MESH_SENT) return NX_MESH_IDLE;
            if (event.kind==NX_MESH_WRITE) {
                if (event.now_ns>=next_heartbeat_) {
                    next_heartbeat_=event.now_ns+(registered_ ? 45 : 2)*seconds;
                    if (!enqueue(local_public_,Message{.kind=Kind::heartbeat})) return NX_MESH_CLOSE;
                    event.deadline_ns=std::min(deadline_,next_heartbeat_);
                }
                if (!send_next(event.now_ns) || http_.output(connection_.get(),event.output,event.capacity,&event.written))
                    return NX_MESH_CLOSE;
                if (send_) event.deadline_ns=std::min(event.deadline_ns,send_deadline_);
                return event.written ? NX_MESH_TRANSFER : NX_MESH_IDLE;
            }
            if (event.kind!=NX_MESH_INPUT || http_.input(connection_.get(),event.input,event.length))
                return NX_MESH_CLOSE;
            auto previous=registered_;
            auto status=read_->collect(connection_.get(),[&](Bytes message) {
                if (registered_) deadline_=event.now_ns+120*seconds;
                return registered_ && deliver(message,known,receive);
            },[](void* context,nx_http_field field) -> int {
                if (std::string_view(field.name.data,field.name.size)=="x-wiretrustee-peer-registered" && field.value.size)
                    *static_cast<bool*>(context)=true;
                return 0;
            },&registered_);
            if (!status || *status) return NX_MESH_CLOSE;
            if (registered_ && !previous) {
                deadline_=event.now_ns+120*seconds;
                changed();
            }
            if (send_) {
                auto sent=send_->collect(connection_.get(),[](Bytes){return true;});
                if (!sent) return NX_MESH_CLOSE;
                if (*sent) {
                    auto code=**sent;
                    send_.reset();
                    if (code && code!=5 && code!=14) return NX_MESH_CLOSE;
                }
            }
            wake();
            return NX_MESH_IDLE;
        }
    };
}
