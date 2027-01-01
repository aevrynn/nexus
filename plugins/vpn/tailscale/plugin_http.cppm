module;
#include <nexus/protocol_mesh.h>
export module plugin.tailscale.http;
import std;
import plugin.tailscale.config;
import plugin.tailscale.derp;
import plugin.tailscale.services;

export namespace tailscale {
    using Event=nx_mesh_event;
    using Plan=nx_mesh_channel;
    using Http=nx_mesh_http_v2;
    struct Channel {
        nx_ip_host_v1 const& ip;
        nx_mesh_host_v1 const& host;
        std::size_t slot;
        std::uint64_t generation{},deadline{};
        bool active{};

        auto start(this Channel& self,std::uint64_t until) noexcept -> void {
            ++self.generation;
            self.deadline=until;
            self.active=true;
        }
        auto wake(this Channel const& self) noexcept -> void {
            self.host.signal(self.ip.context,self.slot);
        }
        auto cancel(this Channel& self) noexcept -> void {
            if (std::exchange(self.active,false)) self.wake();
        }
    };
    inline auto copy_out(Event& event,Bytes data) noexcept -> int {
        if (data.empty() || !event.output || data.size()>event.capacity) return NX_MESH_CLOSE;
        std::ranges::copy(data,event.output);
        event.written=data.size();
        return NX_MESH_TRANSFER;
    }
    inline auto as_http(std::string_view s) noexcept -> nx_http_text { return {s.data(),s.size()}; }

    struct Request {
        nx_mesh_request ticket{};
        std::string payload;
        std::vector<std::uint8_t> response;
        std::uint64_t deadline=never;
        bool pending=false;
        auto submit(this Request& request,Http const& api,nx_mesh_http* client,std::string_view authority,
                    std::string_view path,Bytes body,std::uint64_t deadline) -> bool {
            char digits[std::numeric_limits<std::size_t>::digits10+1];
            auto end=std::to_chars(digits,digits+sizeof digits,body.size()).ptr;
            std::string_view length(digits,end);
            std::array<nx_http_field,2> headers{{
                {as_http("content-type"),as_http("application/json")},{as_http("content-length"),as_http(length)}}};
            nx_http_message message{
                .method=as_http("POST"),.target=as_http(path),.authority=as_http(authority),.scheme=as_http("https"),
                .headers=headers.data(),.count=headers.size(),
                .body={reinterpret_cast<char const*>(body.data()),body.size()},.length=body.size(),
                .version=2,.secure=1,.has_length=1};
            if (api.submit(client,&message,1,&request.ticket)) return false;
            request.response.clear();
            request.deadline=deadline;
            request.pending=true;
            return true;
        }
        // Zero status means the response is pending. A terminal error
        // retires the HTTP session before request storage can be reused.
        auto collect(this Request& req,Http const& api,nx_mesh_http* client,std::size_t limit)
            -> std::expected<unsigned,int> {
            for (;;) {
                nx_http_message response{};
                if (api.response(client,req.ticket,&response)) return std::unexpected(-1);
                if (response.body.size) {
                    if (req.response.size()>limit || response.body.size>limit-req.response.size()) return std::unexpected(-1);
                    auto* data=reinterpret_cast<std::uint8_t const*>(response.body.data);
                    req.response.insert(req.response.end(),data,data+response.body.size);
                    if (api.consume(client,req.ticket,response.body.size)) return std::unexpected(-1);
                    continue;
                }
                if (!response.remote_end || !response.close) return 0;
                auto released=api.release(client,req.ticket);
                if (released<0) return std::unexpected(-1);
                if (!released) return 0;
                req.pending=false;
                req.deadline=never;
                return response.status;
            }
        }
    };

    class Reply {
        Http const& api_;
        std::unique_ptr<nx_mesh_reply,decltype(Http::discard)> parser_;
        std::uint8_t flags_{};
    public:
        enum class Type { key,control,relay };
        Type type;
        explicit Reply(Http const& api,Type kind) :
            api_(api),parser_(api.reply(kind==Type::key ? 65536 : 0),api.discard),type(kind) {}

        [[nodiscard]] auto read(this Reply& self,Bytes& bytes,bool eof=false)
            -> std::expected<std::optional<Bytes>,int> {
            if (!self.parser_) return std::unexpected(-1);
            nx_http_message reply{};
            std::size_t consumed{};
            auto field=[](void* c,nx_http_field h) -> int {
                auto& r=*static_cast<Reply*>(c);
                if (r.type==Type::key) return 0;
                auto check=r.type==Type::control ? wire::control_field : wire::upgrade_field;
                return check(&r.flags_,h.name.data,h.name.size,h.value.data,h.value.size)==1 ? 0 : -1;
            };
            auto result=self.api_.parse(self.parser_.get(),bytes.data(),bytes.size(),eof,field,&self,&reply,&consumed);
            if (result<0 || consumed>bytes.size()) return std::unexpected(-1);
            bytes=bytes.subspan(consumed);
            if (!result) return std::nullopt;
            if (self.type==Type::key) {
                if (reply.status!=200 || !bytes.empty()) return std::unexpected(-1);
            } else {
                auto check=self.type==Type::control ? wire::control_field : wire::upgrade_field;
                if (reply.status!=101 || reply.version!=1 || check(&self.flags_,nullptr,0,nullptr,0)!=1)
                    return std::unexpected(-1);
                self.parser_.reset();
                return Bytes{};
            }
            return Bytes(reinterpret_cast<std::uint8_t const*>(reply.body.data),reply.body.size);
        }
    };
}
