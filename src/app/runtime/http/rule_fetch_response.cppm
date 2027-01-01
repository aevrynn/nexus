module;
#include <proxy/proxy_macros.h>

export module cli.rule_fetch_response;
import std;
import functional;
import http.header;
import tls.byte_stream;
import proxy.v4;
import capy;

export namespace cli::rule_fetch {
    // A consumer may suspend while processing a chunk. Its view stays valid
    // until it returns, and false aborts the response.
    using BodySink=functional::function_ref<capy::task<bool>(std::string_view,std::chrono::steady_clock::time_point)>;
    using TransferResult=std::expected<unsigned,std::string>;
    using ResponseHeaders=functional::function_ref<void(std::string_view,std::string_view)>;
    struct ResponsePolicy {
        bool conditional=false;
        bool redirect=false;

        [[nodiscard]] auto accepts(unsigned code) const noexcept -> bool {
            return code==200 || (conditional && code==304) || (redirect && http::redirect_status(code));
        }
    };
    struct Response {
        unsigned status;
        std::string body;
    };
    using Result=std::expected<Response,std::string>;
    using Http2Deadline=std::optional<std::chrono::steady_clock::time_point>;

    PRO_DEF_MEM_DISPATCH(HttpStreamRead,read);
    PRO_DEF_MEM_DISPATCH(HttpStreamSend,send);
    PRO_DEF_MEM_DISPATCH(HttpStreamClose,close_output);
    PRO_DEF_MEM_DISPATCH(HttpStreamCancel,cancel);
    struct Http2StreamFacade : pro::facade_builder
        ::add_convention<HttpStreamRead,capy::task<std::expected<std::size_t,tls::detail::ByteStreamError>>(
            std::span<std::uint8_t>,Http2Deadline)>
        ::add_convention<HttpStreamSend,capy::task<bool>(std::span<std::uint8_t const>,Http2Deadline)>
        ::add_convention<HttpStreamClose,capy::task<bool>(Http2Deadline)>
        ::add_convention<HttpStreamCancel,void() noexcept>
        ::build {};
    using Http2Stream=pro::proxy<Http2StreamFacade>;

    struct Http2StreamRef {
        Http2Stream& stream;

        auto read(std::span<std::uint8_t> bytes, Http2Deadline deadline)
            -> capy::task<std::expected<std::size_t, tls::detail::ByteStreamError>> {
            return stream->read(bytes, deadline);
        }
        auto send(std::span<std::uint8_t const> bytes, Http2Deadline deadline) -> capy::task<bool> {
            return stream->send(bytes, deadline);
        }
        auto close_output(Http2Deadline deadline) -> capy::task<bool> { return stream->close_output(deadline); }
        auto cancel() noexcept -> void { stream->cancel(); }
    };

    struct Transfer {
        std::string_view authority,target;
        std::size_t maximum;
        std::chrono::steady_clock::time_point deadline;
        std::span<http::HeaderField const> extra_fields;
        ResponsePolicy policy;
        ResponseHeaders const* headers;
        BodySink sink;
    };

}
