export module hysteria2.stream_state;
import std;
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

    enum class StreamPhase { opening,request,routing,ready,rejected,reset,closed,masquerade };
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
        static constexpr std::uint32_t kNoTx = std::numeric_limits<std::uint32_t>::max();
        std::int64_t id=-1;
        std::uint64_t generation=0,received=0;
        std::uint32_t slot=0,active_pos=0,tx_prev=kNoTx,tx_next=kNoTx;
        StreamDispatch dispatch;
        // A stream carries either a TCP header or HTTP/3 fields, never both.
        using Headers = quic::Http3Headers<>;
        std::variant<TcpRequestDecoder, TcpResponseDecoder, Headers> header;
        std::optional<Http3ResponseBody> http3_body;
        ReceiveBuffer input;
        StreamBuffer<Window> output;
        StreamPhase phase=StreamPhase::opening;
        bool tcp=false,header_done=false,input_fin=false,output_fin=false,output_stopped=false,fin_accepted=false,transport_closed=false,abandoned=false,business_owned=false,masquerade_pending=false,tx_queued=false;
        std::uint64_t reset_code=0;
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
    struct TxReadyQueue {
        static constexpr std::uint32_t kNone = std::numeric_limits<std::uint32_t>::max();
        std::uint32_t head=kNone,tail=kNone;
        std::size_t count=0;
        template<class Storage> auto push(Storage& streams,std::uint32_t idx) noexcept -> void {
            auto& s=*streams[idx];
            if (s.tx_queued) return;
            s.tx_queued=true; s.tx_prev=tail; s.tx_next=kNone;
            if (tail!=kNone) streams[tail]->tx_next=idx; else head=idx;
            tail=idx; ++count;
        }
        template<class Storage> auto remove(Storage& streams,std::uint32_t idx) noexcept -> void {
            auto& s=*streams[idx];
            if (!s.tx_queued) return;
            if (s.tx_prev!=kNone) streams[s.tx_prev]->tx_next=s.tx_next; else head=s.tx_next;
            if (s.tx_next!=kNone) streams[s.tx_next]->tx_prev=s.tx_prev; else tail=s.tx_prev;
            s.tx_prev=s.tx_next=kNone; s.tx_queued=false; --count;
        }
        template<class Storage> auto pop(Storage& streams) noexcept -> std::uint32_t {
            auto idx=head; remove(streams,idx); return idx;
        }
    };
}
