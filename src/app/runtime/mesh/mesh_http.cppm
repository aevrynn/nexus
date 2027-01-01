module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.mesh_http;
import std;
import http.connect;
import http.header;
import http2.client;

namespace cli::mesh_endpoint::http_client {
    using Body=std::span<std::uint8_t const>;
    auto view(nx_http_text s) noexcept -> std::string_view {
        return s.size ? std::string_view(s.data,s.size) : std::string_view{};
    }
    auto client(nx_mesh_http* p) noexcept -> http2::Client& { return *reinterpret_cast<http2::Client*>(p); }
    auto ticket(nx_mesh_request r) noexcept -> http2::StreamTicket { return {r.slot,r.generation,r.id}; }
    auto create(std::size_t budget) -> nx_mesh_http* {
        http2::ClientLimits limits;
        limits.shared_bytes=budget;
        auto created=http2::Client::create(limits);
        return created ? reinterpret_cast<nx_mesh_http*>(created->release()) : nullptr;
    }
    auto destroy(nx_mesh_http* p) noexcept -> void {
        if (!p) return;
        auto& current=client(p);
        current.cancel();
        delete &current;
    }
    auto submit(nx_mesh_http* p,nx_http_message const* msg,int end_stream,nx_mesh_request* out) -> int {
        if (!p || !msg || !out || msg->count>96 || (msg->count && !msg->headers) ||
            !msg->method.data || !msg->authority.data || !msg->target.data ||
            !msg->scheme.data || (msg->body.size && !msg->body.data)) return -1;
        std::array<http2::FieldView,100> fields{{
            {":method",view(msg->method)},{":scheme",view(msg->scheme)},
            {":authority",view(msg->authority)},{":path",view(msg->target)}}};
        for (std::size_t i=0;i<msg->count;++i) {
            auto const& field=msg->headers[i];
            if (!field.name.data || (field.value.size && !field.value.data)) return -1;
            fields[4+i]={view(field.name),view(field.value)};
        }
        Body body(reinterpret_cast<std::uint8_t const*>(msg->body.data),msg->body.size);
        auto result=client(p).submit(std::span(fields).first(msg->count+4),{body,end_stream!=0});
        if (!result) return -1;
        *out={result->slot,result->generation,result->id};
        return 0;
    }
    auto provide(nx_mesh_http* p,nx_mesh_request request,nx_key_view body,int end_stream) noexcept -> int {
        if (!p || (body.size && !body.data)) return -1;
        auto result=client(p).provide(ticket(request),{{body.data,body.size},end_stream!=0});
        return result ? static_cast<int>(*result) : -1;
    }
    auto tx_consumed(nx_mesh_http* p,nx_mesh_request request) noexcept -> int {
        if (!p) return -1;
        auto result=client(p).tx_consumed(ticket(request));
        return result ? static_cast<int>(*result) : -1;
    }
    auto response(nx_mesh_http* p,nx_mesh_request request,nx_http_message* out) -> int {
        auto result=client(p).response(ticket(request));
        if (!result || result->failure) return -1;
        auto data=client(p).peek(ticket(request));
        if (!data) return -1;
        *out={.body={reinterpret_cast<char const*>(data->data()),data->size()},
              .status=static_cast<std::uint16_t>(result->status),.version=2,.remote_end=result->remote_end,
              .close=result->closed};
        return 0;
    }
    auto fields(nx_mesh_http* p,nx_mesh_request request,int trailers,nx_mesh_field emit,void* context) -> int {
        if (!p || !emit) return -1;
        auto result=client(p).response(ticket(request));
        if (!result || result->failure) return -1;
        for (auto const& field:trailers ? result->trailers : result->headers) {
            if (emit(context,{{field.name.data(),field.name.size()},{field.value.data(),field.value.size()}}))
                return -1;
        }
        return 0;
    }
    auto consume(nx_mesh_http* p,nx_mesh_request request,std::size_t n) -> int {
        return client(p).consume(ticket(request),n) ? 0 : -1;
    }
    auto release(nx_mesh_http* p,nx_mesh_request request) -> int {
        auto result=client(p).release(ticket(request));
        return result ? static_cast<int>(*result) : -1;
    }
    auto input(nx_mesh_http* p,std::uint8_t const* data,std::size_t n) -> int {
        auto result=client(p).receive({data,n});
        return result && *result==n ? 0 : -1;
    }
    auto output(nx_mesh_http* p,std::uint8_t* out,std::size_t capacity,std::size_t* written) -> int {
        auto result=client(p).output({out,capacity});
        if (!result || client(p).failure()) return -1;
        *written=*result;
        return 0;
    }

    class Reply {
        std::size_t limit_;
        std::string header_,body_,chunk_;
        std::optional<http::BodyDecoder> decoder_;
        std::uint16_t status_{};

        static auto equal(std::string_view a,std::string_view b) noexcept -> bool {
            return std::ranges::equal(a,b,[](char x,char y){return (x>='A' && x<='Z' ? x+32 : x)==y;});
        }
        auto headers(this Reply& self,http::HeaderView head,nx_mesh_field emit,void* context) -> bool {
            auto line=head.first;
            if ((!line.starts_with("HTTP/1.1 ") && !line.starts_with("HTTP/1.0 ")) || line.size()<12 ||
                (line.size()>12 && line[12]!=' ') || !http::valid_header_field_value(line)) return false;
            auto [end,error]=std::from_chars(line.data()+9,line.data()+12,self.status_);
            if (error!=std::errc{} || end!=line.data()+12 || self.status_<100 || self.status_>599 ||
                (self.status_==101 && !line.starts_with("HTTP/1.1 "))) return false;
            http::HeaderFieldCursor cursor(head.field_lines);
            bool chunked=false;
            std::optional<std::uint64_t> length;
            for (;;) {
                auto field=cursor.next();
                if (field.status==http::HeaderFieldStatus::end) break;
                if (field.status!=http::HeaderFieldStatus::field) return false;
                auto [name,value]=field.field;
                if (emit && emit(context,{{name.data(),name.size()},{value.data(),value.size()}})) return false;
                if (equal(name,"content-length")) {
                    if (length || value.empty()) return false;
                    auto [ptr,ec]=std::from_chars(value.data(),value.data()+value.size(),length.emplace());
                    if (ec!=std::errc{} || ptr!=value.data()+value.size()) return false;
                } else if (equal(name,"transfer-encoding")) {
                    if (chunked || !equal(value,"chunked")) return false;
                    chunked=true;
                } else if (equal(name,"content-encoding") && self.status_!=101 && !equal(value,"identity")) return false;
            }
            if ((chunked && length) || (length && *length>self.limit_)) return false;
            if (self.status_==101) {
                if (chunked || length.value_or(0)) return false;
                self.decoder_.emplace(http::BodyMode::fixed,0);
            } else {
                if (!self.limit_) return false;
                self.decoder_.emplace(chunked ? http::BodyMode::chunked :
                    length ? http::BodyMode::fixed : http::BodyMode::close_delimited,
                    length.value_or(0),http::ChunkOutput::payload);
            }
            return true;
        }
    public:
        explicit Reply(std::size_t limit) : limit_(limit) {}
        auto parse(this Reply& self,std::string_view data,bool eof,nx_mesh_field emit,void* context,
                   nx_http_message& out,std::size_t& consumed) -> int {
            consumed=0;
            if (!self.decoder_) {
                auto before=self.header_.size();
                auto take=std::min(data.size(),http::max_header_bytes-before);
                self.header_.append(data.substr(0,take));
                auto head=http::inspect_header(self.header_);
                if (head.status==http::HeaderStatus::incomplete) {
                    consumed=take;
                    return eof ? -1 : 0;
                }
                if (head.status!=http::HeaderStatus::complete || !self.headers(head,emit,context)) return -1;
                consumed=head.consumed-before;
                data.remove_prefix(consumed);
                self.header_.clear();
            }
            while (!data.empty() && !self.decoder_->complete()) {
                auto step=self.decoder_->feed(data,self.chunk_);
                if (!step.consumed || step.event==http::BodyEvent::malformed ||
                    step.wire.size()>self.limit_-self.body_.size()) return -1;
                self.body_.append(step.wire);
                consumed+=step.consumed;
                data.remove_prefix(step.consumed);
            }
            if (eof && self.decoder_->finish().event!=http::BodyEvent::complete) return -1;
            if (!self.decoder_->complete()) return 0;
            out={.body={self.body_.data(),self.body_.size()},.status=self.status_,.version=1,.remote_end=1};
            return 1;
        }
    };
    auto reply(std::size_t max_body) -> nx_mesh_reply* {
        return reinterpret_cast<nx_mesh_reply*>(new Reply(max_body));
    }
    auto discard(nx_mesh_reply* p) -> void { delete reinterpret_cast<Reply*>(p); }
    auto parse(nx_mesh_reply* p,std::uint8_t const* data,std::size_t n,int eof,nx_mesh_field emit,
               void* context,nx_http_message* out,std::size_t* consumed) -> int {
        auto bytes=n ? std::string_view(reinterpret_cast<char const*>(data),n) : std::string_view{};
        return reinterpret_cast<Reply*>(p)->parse(bytes,eof!=0,emit,context,*out,*consumed);
    }
    export inline constexpr nx_mesh_http_v2 api{
        NX_MESH_HTTP_ABI,sizeof(nx_mesh_http_v2),create,destroy,submit,provide,tx_consumed,response,fields,consume,release,input,output,
        reply,discard,parse
    };
}
