module;
#include <nexus/protocol_mesh.h>
export module plugin.netbird.ice;
import std;
import plugin.netbird.network_map;
import plugin.netbird.protocol;
import plugin.sdk.bytes;
import plugin.sdk.stun;

export namespace netbird::ice {
    namespace stun=nexus::stun;
    inline constexpr auto second=std::uint64_t{1'000'000'000};
    inline constexpr unsigned binding=1, success=0x101;
    inline constexpr unsigned username=6, integrity=8, priority=0x24, nominate=0x25, controlled=0x8029, controlling=0x802a;
    inline auto equal(nx_socket_address const& a,nx_socket_address const& b) noexcept -> bool {
        return a.port==b.port && a.scope_id==b.scope_id && same_address(a.ip,b.ip);
    }
    inline auto socket(stun::Endpoint const& endpoint) noexcept -> nx_socket_address {
        nx_socket_address out{.ip={.family=endpoint.family},.port=endpoint.port};
        std::ranges::copy(endpoint.address,out.ip.bytes);
        return out;
    }
    inline auto usable(nx_socket_address const& address) noexcept -> bool {
        return address.port && !address.scope_id && (address.ip.family==4 || address.ip.family==6) &&
            !std::ranges::all_of(address.ip.bytes,[](auto byte){return byte==0;}) &&
            (address.ip.family==4 ? address.ip.bytes[0]!=127 && address.ip.bytes[0]<224 :
                address.ip.bytes[0]!=0xff && !(address.ip.bytes[0]==0xfe && (address.ip.bytes[1]&0xc0)==0x80));
    }
    inline auto packet(unsigned kind,stun::Transaction const& transaction) -> Buffer {
        Buffer out;
        out.reserve(256);
        write_be(out,kind,2);
        write_be(out,0,2);
        out.insert(out.end(),stun::cookie.begin(),stun::cookie.end());
        out.insert(out.end(),transaction.begin(),transaction.end());
        return out;
    }
    inline auto length(Buffer& packet,std::size_t bytes) noexcept -> void {
        packet[2]=static_cast<std::uint8_t>(bytes>>8);
        packet[3]=static_cast<std::uint8_t>(bytes);
    }
    inline auto attribute(Buffer& packet,unsigned type,Bytes value) -> void {
        write_be(packet,type,2);
        write_be(packet,value.size(),2);
        packet.insert(packet.end(),value.begin(),value.end());
        packet.resize((packet.size()+3)&~std::size_t{3});
    }
    inline auto attribute_integer(Buffer& packet,unsigned type,std::uint64_t value,unsigned width) -> void {
        write_be(packet,type,2);
        write_be(packet,width,2);
        write_be(packet,value,width);
    }
    inline auto seal(nx_key_services_v1 const& keys,Buffer& packet,Bytes key) -> bool {
        std::array<std::uint8_t,20> tag;
        length(packet,packet.size()-stun::header_size+24);
        if (keys.hmac(NX_SHA1,key_view(key),key_view(packet),{},tag.data(),tag.size())) return false;
        attribute(packet,integrity,tag);
        length(packet,packet.size()-stun::header_size+8);
        auto crc=stun::detail::fingerprint(packet);
        attribute_integer(packet,0x8028,crc,4);
        return true;
    }
    struct Parsed {
        stun::Message message;
        Bytes user,tag;
        std::size_t authenticated=0;
        std::uint64_t tie=0;
        std::uint32_t rank=0;
        unsigned role=0;
        bool selected=false;
    };
    inline auto parse(Bytes bytes) noexcept -> std::optional<Parsed> {
        auto header=stun::parse_message(bytes);
        if (!header || header->consumed!=bytes.size() || bytes.size()>1024 ||
            (header->type!=binding && header->type!=success)) return {};
        Parsed out{.message=*header};
        stun::detail::Attributes attributes(bytes,*header);
        while (attributes.more()) {
            auto next=attributes.next();
            if (!next) return {};
            auto field=*next;
            if (out.authenticated && field.type!=0x8028) return {};
            switch (field.type) {
            case username:
                if (!out.user.empty() || field.value.empty() || field.value.size()>513) return {};
                out.user=field.value;
                break;
            case integrity:
                if (field.value.size()!=20) return {};
                out.tag=field.value;
                out.authenticated=static_cast<std::size_t>(field.value.data()-bytes.data())-4;
                break;
            case priority:
                if (field.value.size()!=4 || out.rank) return {};
                out.rank=static_cast<std::uint32_t>(read_be(field.value));
                break;
            case nominate:
                if (!field.value.empty() || std::exchange(out.selected,true)) return {};
                break;
            case controlled:
            case controlling:
                if (field.value.size()!=8 || out.role) return {};
                out.role=field.type;
                out.tie=read_be(field.value);
                break;
            }
        }
        return out.authenticated ? std::optional(out) : std::nullopt;
    }
    inline auto verify(nx_key_services_v1 const& keys,Bytes wire,Parsed const& parsed,Bytes key)
        noexcept -> bool {
        if (!parsed.authenticated || key.empty()) return false;
        std::array<std::uint8_t,stun::header_size> header;
        std::ranges::copy(wire.first(stun::header_size),header.begin());
        auto size=parsed.authenticated-stun::header_size+24;
        header[2]=static_cast<std::uint8_t>(size>>8);
        header[3]=static_cast<std::uint8_t>(size);
        std::array<std::uint8_t,20> tag;
        if (keys.hmac(NX_SHA1,key_view(key),key_view(header),key_view(wire.subspan(stun::header_size,
                      parsed.authenticated-stun::header_size)),tag.data(),tag.size())) return false;
        return keys.equal(tag.data(),parsed.tag.data(),tag.size())==1;
    }
    struct Candidate {
        nx_socket_address address;
        std::uint32_t rank;
    };
    struct Path {
        nx_socket_address address;
        bool via_turn=false;
        auto operator==(Path const& other) const noexcept -> bool {
            return via_turn==other.via_turn && equal(address,other.address);
        }
    };
    enum class CandidateType { host, reflexive, relay };
    inline auto parse_candidate(nx_key_services_v1 const& keys,std::string_view candidate) -> std::optional<Candidate> {
        if (candidate.starts_with("candidate:")) candidate.remove_prefix(10);
        std::array<std::string_view,8> fields;
        std::size_t count=0;
        for (auto part:std::views::split(candidate,' ')) {
            if (part.empty()) continue;
            fields[count++]={std::ranges::data(part),static_cast<std::size_t>(std::ranges::distance(part))};
            if (count==fields.size()) break;
        }
        if (count!=fields.size() || fields[1]!="1" || (fields[2]!="udp" && fields[2]!="UDP") || fields[6]!="typ" ||
            (fields[7]!="host" && fields[7]!="srflx" && fields[7]!="prflx" && fields[7]!="relay")) return {};
        auto ip=address(keys,fields[4]);
        if (!ip) return {};
        Candidate out{.address={.ip=*ip}};
        auto number=[](std::string_view field,auto& value) {
            auto converted=std::from_chars(field.data(),field.data()+field.size(),value);
            return converted.ec==std::errc{} && converted.ptr==field.data()+field.size();
        };
        if (!number(fields[3],out.rank) || !out.rank || !number(fields[5],out.address.port) || !usable(out.address)) return {};
        return out;
    }
    inline auto advertise(nx_key_services_v1 const& keys,nx_socket_address const& candidate,CandidateType type)
        -> std::optional<std::string> {
        if (!usable(candidate)) return {};
        std::array<char,64> name;
        auto size=keys.format_ip(candidate.ip.family,candidate.ip.bytes,name.data(),name.size());
        if (size<=0) return {};
        auto base=std::string_view(name.data(),static_cast<std::size_t>(size));
        if (type==CandidateType::relay)
            return std::format("3 1 udp 16777215 {} {} typ relay",base,candidate.port);
        if (type==CandidateType::reflexive)
            return std::format("2 1 udp 1694498815 {} {} typ srflx",base,candidate.port);
        return std::format("1 1 udp 2130706431 {} {} typ host",base,candidate.port);
    }

    class Peer {
        struct Pending {
            stun::Transaction transaction;
            Path path;
            bool nominate;
            std::uint64_t until;
        };
        nx_key_services_v1 const& keys_;
        std::string local_user_,local_password_,remote_user_,remote_password_;
        std::array<std::uint8_t,5> session_{},remote_session_{};
        std::uint64_t tie_=0,next_=0,expiry_=0;
        std::vector<Candidate> candidates_;
        std::optional<Pending> pending_;
        std::optional<Path> selected_;
        std::optional<Path> nominated_;
        std::vector<Candidate> early_;
        std::size_t cursor_=0;
        bool controlling_;
        bool remote_ready_=false,has_remote_session_=false;

        static auto wipe(std::string& value) noexcept -> void {
            nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(value.data()),value.size()});
        }
        auto select(Path const& path,std::uint64_t now) noexcept -> void {
            selected_=path;
            expiry_=now+30*second;
        }
        auto request(Path const& path,bool select,std::uint64_t now,auto&& send) -> void {
            stun::Transaction id;
            if (keys_.host->secure_random(id.data(),id.size())) return;
            auto response=packet(binding,id);
            auto user=remote_user_+":"+local_user_;
            attribute(response,username,bytes(user));
            attribute_integer(response,priority,1862270975,4);
            attribute_integer(response,controlling_ ? controlling : controlled,tie_,8);
            if (select) attribute(response,nominate,{});
            if (seal(keys_,response,bytes(remote_password_)) && send(path,response)>0)
                pending_=Pending{id,path,select,now+2*second};
        }
    public:
        Peer(nx_key_services_v1 const& keys,bool controller) : keys_(keys),controlling_(controller) {
            std::array<std::uint8_t,32> random;
            if (keys.host->secure_random(random.data(),random.size()) ||
                keys.host->secure_random(session_.data(),session_.size())) return;
            tie_=read_be(std::span(random).first(8));
            local_user_=nexus::bytes::encode_base64(std::span(random).subspan(8,6));
            local_password_=nexus::bytes::encode_base64(std::span(random).subspan(14,18));
            nexus::bytes::cleanse(random);
        }
        Peer(Peer const&)=delete;
        auto operator=(Peer const&) -> Peer& = delete;
        ~Peer() { wipe(local_password_); wipe(remote_password_); }
        auto credentials() const -> std::string { return local_user_+":"+local_password_; }
        auto session() const noexcept -> Bytes { return session_; }
        auto local_user() const noexcept -> std::string_view { return local_user_; }
        auto remote(std::string_view credentials,Bytes session) -> bool {
            auto split=credentials.find(':');
            if (split==credentials.npos || split>256 || credentials.size()-split-1>256 || local_user_.empty() ||
                (!session.empty() && session.size()!=remote_session_.size())) return false;
            auto user=credentials.substr(0,split),pass=credentials.substr(split+1);
            if ((user.empty())!=pass.empty()) return false;
            auto restarted=!session.empty() && has_remote_session_ && !std::ranges::equal(session,remote_session_);
            if (!session.empty()) {
                std::ranges::copy(session,remote_session_.begin());
                has_remote_session_=true;
            }
            if (remote_ready_ && !restarted && user==remote_user_ && pass==remote_password_) return true;
            if (remote_ready_) candidates_.clear();
            else candidates_=std::move(early_);
            remote_ready_=true;
            selected_.reset();
            wipe(remote_password_);
            remote_user_=user;
            remote_password_=pass;
            pending_.reset();
            nominated_.reset();
            next_=0;
            cursor_=0;
            return true;
        }
        auto add(Candidate candidate) -> void {
            auto& target=remote_ready_ ? candidates_ : early_;
            if (target.size()>=32 || std::ranges::any_of(target,[&](auto const& item) {
                return equal(item.address,candidate.address);
            })) return;
            target.push_back(candidate);
            std::ranges::sort(target,std::greater<>{},&Candidate::rank);
            cursor_=0;
        }
        auto selected() const noexcept -> std::optional<Path> { return selected_; }
        auto deadline() const noexcept -> std::uint64_t {
            auto next=std::numeric_limits<std::uint64_t>::max();
            if (!remote_user_.empty() && (selected_ || nominated_ || !candidates_.empty()))
                next=pending_ ? std::max(next_,pending_->until) : next_;
            return selected_ ? std::min(next,expiry_) : next;
        }
        auto tick(std::uint64_t now,bool turn_ready,auto&& send) -> void {
            if (selected_ && (now>=expiry_ || (selected_->via_turn && !turn_ready))) selected_.reset();
            if (remote_user_.empty() || now<next_ || (pending_ && now<pending_->until)) return;
            pending_.reset();
            if (nominated_) {
                request(*nominated_,true,now,send);
                nominated_.reset();
            } else if (selected_) request(*selected_,false,now,send);
            else if (!candidates_.empty()) {
                auto index=cursor_++;
                auto via_turn=turn_ready && index%(2*candidates_.size())>=candidates_.size();
                request({candidates_[index%candidates_.size()].address,via_turn},false,now,send);
            }
            next_=now+(selected_ ? 10*second : 300'000'000);
        }
        auto receive(Path const& source,Bytes wire,Parsed const& parsed,std::uint64_t now,auto&& send) -> bool {
            if (remote_user_.empty()) return false;
            if (parsed.message.type==success) {
                if (!pending_ || now>=pending_->until || pending_->transaction!=parsed.message.transaction ||
                    pending_->path!=source || !verify(keys_,wire,parsed,bytes(remote_password_))) return false;
                bool nominate=pending_->nominate;
                pending_.reset();
                if (nominate || selected_==source) select(source,now);
                else if (controlling_ && !selected_) { nominated_=source; next_=now; }
                return true;
            }
            auto incoming=protobuf::text(parsed.user);
            auto colon=incoming.find(':');
            if (colon==incoming.npos || incoming.substr(0,colon)!=local_user_ || incoming.substr(colon+1)!=remote_user_ ||
                !parsed.rank || !verify(keys_,wire,parsed,bytes(local_password_))) return false;
            if (parsed.role==(controlling_ ? controlling : controlled)) {
                if ((controlling_ && tie_>=parsed.tie) || (!controlling_ && tie_<parsed.tie)) return false;
                controlling_=!controlling_;
            }
            auto const& address=source.address;
            stun::Endpoint endpoint{address.ip.family,std::to_array(address.ip.bytes),address.port};
            auto packet=stun::encode_response(parsed.message.transaction,endpoint);
            if (!packet) return false;
            // Retain the XOR-MAPPED-ADDRESS attribute generated by the SDK.
            auto message=stun::parse_message(packet->view());
            if (!message) return false;
            Buffer response(packet->view().begin(),packet->view().begin()+stun::header_size+
                            (address.ip.family==4 ? 12 : 24));
            if (!seal(keys_,response,bytes(local_password_)) || send(source,response)<=0) return false;
            add({address,parsed.rank});
            if ((!controlling_ && parsed.selected) || selected_==source) select(source,now);
            return true;
        }
    };
}
