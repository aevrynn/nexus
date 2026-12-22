export module hysteria2.stream_state;
import std;
import quic.stream_slots;
import hysteria2.dispatch;
import hysteria2.wire;
import quic.stream_output;
import hysteria2.receive_buffer;
import quic.http3_headers;
import nghttp3;
import http.header;

export namespace hysteria2 {
    template<std::size_t Window>
    using StreamBuffer = quic::StreamOutput<Window, 4096, 16384, 65536, 262144, 1048576>;

    enum class StreamPhase : std::uint8_t { opening,request,routing,ready,rejected,reset,closed,masquerade };
    enum class ApplicationError { state,capacity,header,authentication,flow_control,protocol,unsupported,exhausted };
    struct StreamHandle {
        std::uint32_t slot=0;
        std::uint64_t generation=0;
        auto operator==(StreamHandle const&) const noexcept -> bool = default;
    };
    struct StreamRead { std::size_t size=0; bool eof=false; };
    struct Http3ResponseBody {
        std::vector<std::uint8_t> bytes;
        std::size_t sent=0,acked=0;

        auto read(std::span<nghttp3::nghttp3_vec> vectors, std::uint32_t& flags) noexcept -> nghttp3::nghttp3_ssize {
            if (sent == bytes.size()) {
                flags |= nghttp3::data_flag_eof;
                return 0;
            }
            if (vectors.empty()) return nghttp3::err_wouldblock;
            auto const chunk = std::min<std::size_t>(bytes.size() - sent, 16384);
            vectors.front() = {bytes.data() + sent, chunk};
            sent += chunk;
            if (sent == bytes.size()) flags |= nghttp3::data_flag_eof;
            return 1;
        }
    };
    template<std::size_t Window> struct StreamState {
        std::int64_t id=-1;
        std::uint64_t generation=0,received=0;
        std::uint32_t slot=0,active_pos=0;
        quic::StreamLink tx, pending;
        StreamPhase phase=StreamPhase::opening;
        bool tcp : 1 = false, header_done : 1 = false, input_fin : 1 = false, output_fin : 1 = false;
        bool output_stopped : 1 = false, fin_accepted : 1 = false, transport_closed : 1 = false;
        bool abandoned : 1 = false, business_owned : 1 = false;
        bool masquerade_pending = false;
        std::uint64_t reset_code=0;
        ReceiveBuffer input;
        StreamBuffer<Window> output;
        StreamDispatch dispatch;
        // A stream carries either a TCP header or HTTP/3 fields, never both.
        using Headers = quic::Http3Headers<>;
        std::variant<TcpRequestDecoder, TcpResponseDecoder, Headers> header;
        std::optional<Http3ResponseBody> http3_body;
        StreamState(std::int64_t id,std::uint64_t generation,bool server,nghttp3::nghttp3_mem memory,std::size_t input_limit)
            :id(id),generation(generation),input(memory,input_limit) {
            if (!server) header.template emplace<TcpResponseDecoder>();
        }
        auto begin_headers() noexcept -> void { header.template emplace<Headers>(); }
        auto clear_headers() noexcept -> void {
            if (auto* fields = std::get_if<Headers>(&header)) fields->clear();
        }
        auto append_header(nghttp3::nghttp3_rcbuf* name, nghttp3::nghttp3_rcbuf* value) noexcept -> bool {
            auto* fields = std::get_if<Headers>(&header);
            return fields && fields->append(name, value);
        }
        auto headers() const noexcept -> std::span<http::HeaderField const> {
            if (auto* fields = std::get_if<Headers>(&header)) return fields->fields();
            return {};
        }
        auto address() const noexcept -> std::string_view {
            if (auto* decoder=std::get_if<TcpRequestDecoder>(&header)) {
                if (auto request=decoder->request()) return request->address;
            }
            return {};
        }
    };
}
