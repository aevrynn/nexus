module;
#include <nexus/protocol_mesh.h>
export module plugin.netbird.login;
import std;
import plugin.netbird.auth;
import plugin.netbird.protocol;
import plugin.sdk.bytes;

export namespace netbird::login {
    struct Url {
        Address endpoint;
        std::string target;
    };

    auto parse_url(nx_key_services_v1 const& keys,std::string_view uri) -> std::optional<Url> {
        if (!uri.starts_with("https://") || uri.size()>2048 ||
            std::ranges::any_of(uri,[](unsigned char c){return c<=32 || c>=127 || c=='\\' || c=='#';})) return {};
        uri.remove_prefix(8);
        auto end=uri.find_first_of("/?");
        auto endpoint=parse_address(keys,uri.substr(0,end),443);
        if (!endpoint) return {};
        auto target=end==uri.npos ? std::string("/") : std::string(uri.substr(end));
        if (target.front()=='?') target.insert(target.begin(),'/');
        return Url{std::move(*endpoint),std::move(target)};
    }

    struct Provider {
        Url device,token;
        std::string client,audience,scope="openid";
        bool use_id_token=false;
    };

    auto provider(nx_key_services_v1 const& keys,Bytes record) -> std::optional<Provider> {
        Provider out{};
        bool found=false;
        bool valid=protobuf::fields(record,[&](protobuf::Field field) {
            if (field.number==1) return field.wire==0 && field.integer==0;
            if (field.number!=2) return true;
            if (field.wire!=2 || std::exchange(found,true)) return false;
            return protobuf::fields(field.data,[&](protobuf::Field field) {
                if (field.number==8) {
                    out.use_id_token=field.integer!=0;
                    return field.wire==0 && field.integer<=1;
                }
                if (field.number>7) return true;
                if (field.wire!=2 || field.data.size()>2048) return false;
                auto value=protobuf::text(field.data);
                if (field.number==1) out.client=value;
                else if (field.number==4) out.audience=value;
                else if (field.number==7 && !value.empty()) out.scope=value;
                else if (field.number==5 || field.number==6) {
                    auto url=parse_url(keys,value);
                    if (!url) return false;
                    (field.number==5 ? out.device : out.token)=std::move(*url);
                }
                return true;
            });
        });
        if (!valid || !found || out.client.empty() || out.audience.empty() || out.device.target.empty() ||
            out.token.target.empty()) return {};
        return out;
    }

    inline auto append_form(std::string& out,std::string_view key,std::string_view value) -> void {
        if (!out.empty()) out+='&';
        out+=key;
        out+='=';
        constexpr std::string_view hex="0123456789ABCDEF";
        for (unsigned char c:value) {
            if ((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') ||
                c=='-' || c=='_' || c=='.' || c=='~') out+=static_cast<char>(c);
            else {
                out+='%';
                out+=hex[c>>4];
                out+=hex[c&15];
            }
        }
    }

    class Flow {
        static constexpr auto second=std::uint64_t{1'000'000'000};
        static constexpr std::size_t body_limit=64*1024,request_limit=16*1024;
        nx_key_services_v1 const& keys_;
        nx_mesh_host_v1 const& host_;
        Provider config_;
        std::unique_ptr<nx_mesh_reply,decltype(nx_mesh_http_v2::discard)> response_;
        std::string device_code_,verification_,jwt_,request_;
        std::uint64_t interval_=5*second,expires_=0,next_=0,http_deadline_=0;
        bool sent_=false,polling_=false,failed_=false;

        static auto wipe(std::string& data) noexcept -> void {
            nexus::bytes::cleanse({reinterpret_cast<std::uint8_t*>(data.data()),data.size()});
            data.clear();
        }
        static auto scalar(std::string_view name,std::span<std::uint8_t> target) noexcept -> nx_service_scalar {
            nx_service_scalar field{};
            field.name=text(name);
            field.kind=NX_OPTION_STRING;
            field.text={target.data(),target.size(),0,0};
            return field;
        }
        static auto number(std::string_view name) noexcept -> nx_service_scalar {
            nx_service_scalar field{};
            field.name=text(name);
            field.kind=NX_OPTION_UINT;
            return field;
        }
        static auto value(nx_service_scalar const& field) noexcept -> std::string_view {
            return {reinterpret_cast<char const*>(field.text.base),field.text.length};
        }
        auto accept_device(nx_http_message const& msg,std::uint64_t now) -> bool {
            if (msg.status!=200) return false;
            std::array<std::uint8_t,4096> device,base,complete;
            std::array<std::uint8_t,256> user;
            nexus::bytes::Wipe clear{device};
            std::array fields{scalar("device_code",device),scalar("user_code",user),
                scalar("verification_uri",base),scalar("verification_uri_complete",complete),
                number("expires_in"),number("interval")};
            if (host_.json({msg.body.data,msg.body.size},fields.data(),fields.size()) || value(fields[0]).empty()) return false;
            auto link=value(fields[3]);
            if (link.empty()) {
                link=value(fields[2]);
                if (!parse_url(keys_,link) || value(fields[1]).empty()) return false;
                verification_=link;
                verification_+=link.contains('?') ? '&' : '?';
                std::string query;
                append_form(query,"user_code",value(fields[1]));
                verification_+=query;
            } else verification_=link;
            if (!parse_url(keys_,verification_)) return false;
            device_code_=value(fields[0]);
            interval_=fields[5].present ? std::clamp<std::uint64_t>(fields[5].unsigned_number,1,120)*second : 5*second;
            expires_=now+(fields[4].present ? std::clamp<std::uint64_t>(fields[4].unsigned_number,1,3600) : 300)*second;
            return true;
        }
        auto accept_token(nx_http_message const& msg) -> bool {
            if (msg.status>=500) return true;
            std::array<std::uint8_t,12000> token;
            std::array<std::uint8_t,128> error;
            nexus::bytes::Wipe clear{token};
            std::array fields{scalar(config_.use_id_token ? "id_token" : "access_token",token),scalar("error",error)};
            if (host_.json({msg.body.data,msg.body.size},fields.data(),fields.size())) return false;
            auto result=value(fields[1]);
            if (result=="authorization_pending") return true;
            if (result=="slow_down") { interval_+=5*second; return true; }
            if (msg.status!=200 || !result.empty() || value(fields[0]).empty()) return false;
            jwt_=value(fields[0]);
            wipe(device_code_);
            verification_.clear();
            return true;
        }
    public:
        Flow(nx_key_services_v1 const& keys,nx_mesh_host_v1 const& host,Provider config,std::uint64_t now)
            : keys_(keys),host_(host),config_(std::move(config)),response_(nullptr,host.http->discard),
              expires_(now+60*second),next_(now) {}
        ~Flow() { wipe(device_code_); wipe(jwt_); wipe(request_); }
        auto url() const noexcept -> Url const& { return device_code_.empty() ? config_.device : config_.token; }
        auto deadline() const noexcept -> std::uint64_t { return expires_ ? std::min(next_,expires_) : next_; }
        auto ready(std::uint64_t now) const noexcept -> bool { return !failed_ && now>=next_ && jwt_.empty(); }
        auto failed(std::uint64_t now) const noexcept -> bool { return failed_ || (expires_ && now>=expires_ && jwt_.empty()); }
        auto token() const noexcept -> std::string_view { return jwt_; }
        auto verification() const noexcept -> std::string_view { return verification_; }
        auto event(nx_mesh_event& e) -> int {
            if (e.kind==NX_MESH_RELEASED) {
                response_.reset();
                wipe(request_);
                if (!failed_ && jwt_.empty()) next_=e.now_ns+interval_;
                return NX_MESH_IDLE;
            }
            if (failed(e.now_ns)) return NX_MESH_CLOSE;
            if (e.kind==NX_MESH_CONNECTED) {
                response_.reset(host_.http->reply(body_limit));
                if (!response_) return NX_MESH_CLOSE;
                std::string form;
                append_form(form,"client_id",config_.client);
                polling_=!device_code_.empty();
                if (polling_) {
                    append_form(form,"grant_type","urn:ietf:params:oauth:grant-type:device_code");
                    append_form(form,"device_code",device_code_);
                } else {
                    append_form(form,"audience",config_.audience);
                    append_form(form,"scope",config_.scope);
                }
                auto const& target=url();
                request_=std::format("POST {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n"
                                     "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n",
                                     target.target,target.endpoint.authority,form.size());
                request_+=form;
                wipe(form);
                sent_=false;
                http_deadline_=e.now_ns+10*second;
                return request_.size()<=request_limit ? NX_MESH_IDLE : NX_MESH_CLOSE;
            }
            if (!response_ || e.now_ns>=http_deadline_) return NX_MESH_CLOSE;
            e.deadline_ns=expires_ ? std::min(http_deadline_,expires_) : http_deadline_;
            if (e.kind==NX_MESH_WRITE) {
                if (sent_) return NX_MESH_IDLE;
                if (request_.empty() || request_.size()>e.capacity) return NX_MESH_CLOSE;
                std::ranges::copy(request_,e.output);
                e.written=request_.size();
                sent_=true;
                wipe(request_);
                return NX_MESH_TRANSFER;
            }
            if (e.kind==NX_MESH_SENT) return NX_MESH_IDLE;
            if (e.kind!=NX_MESH_INPUT && e.kind!=NX_MESH_EOF) return NX_MESH_CLOSE;
            nx_http_message reply{};
            std::size_t consumed=0;
            auto status=host_.http->parse(response_.get(),e.input,e.length,e.kind==NX_MESH_EOF,nullptr,nullptr,
                                           &reply,&consumed);
            if (!status) return NX_MESH_IDLE;
            failed_=status<0 || consumed!=e.length ||
                !(polling_ ? accept_token(reply) : accept_device(reply,e.now_ns));
            return NX_MESH_CLOSE;
        }
    };
}
