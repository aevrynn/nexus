export module anytls.streams;
import std;
import containers.flat_hash_map;
import anytls;

export namespace anytls {
    enum class StreamError { closed,full,exhausted,invalid,duplicate,backpressure };
    enum class PushResult { queued,discarded,backpressure };
    struct StreamLimits {
        std::size_t max_streams=0,per_stream_bytes=524288,total_bytes=4*1024*1024;
        std::size_t per_stream_frames=64,total_frames=512;
        auto valid() const noexcept -> bool {
            return per_stream_bytes && per_stream_bytes<=1024*1024 &&
                total_bytes>=per_stream_bytes && total_bytes<=16*1024*1024 &&
                per_stream_frames && per_stream_frames<=256 && total_frames>=per_stream_frames && total_frames<=4096;
        }
    };
    // One executor owns the table. Handles are numeric and IDs never wrap or
    // repeat within a TLS session. Frame payload is copied only after limits
    // admit it; on backpressure the decoder retains that same frame.
    class StreamTable {
        struct Stream {
            std::deque<std::vector<std::uint8_t>> pending;
            std::size_t buffered=0,offset=0;
            bool ended=false,acknowledged=false,rejected=false;
        };
        containers::FlatHashMap<std::uint32_t,Stream> streams_;
        StreamLimits limits_;
        std::size_t rx_open_=0,buffered_=0,queued_=0;
        MuxState state_{};
        auto insert(std::uint32_t id) noexcept -> std::expected<std::uint32_t,StreamError> {
            auto next = state_;
            switch (admit_stream(next,limits_.max_streams,id)) {
                case Admission::accepted: break;
                case Admission::closed: return std::unexpected(StreamError::closed);
                case Admission::duplicate: return std::unexpected(StreamError::duplicate);
                case Admission::exhausted: return std::unexpected(StreamError::exhausted);
                case Admission::full: return std::unexpected(StreamError::full);
                case Admission::invalid: return std::unexpected(StreamError::invalid);
            }
            try {
                if (!streams_.try_emplace(next.highest).second) return std::unexpected(StreamError::duplicate);
            } catch (...) { return std::unexpected(StreamError::full); }
            state_=next;
            ++rx_open_;
            return state_.highest;
        }
        template<class Self>
        auto find(this Self& self, std::uint32_t id) noexcept
            -> std::conditional_t<std::is_const_v<Self>, Stream const*, Stream*> {
            if (!id) return nullptr;
            auto it=self.streams_.find(id);
            return it==self.streams_.end() ? nullptr : &it->second;
        }
    public:
        explicit StreamTable(StreamLimits limits={}) : limits_(limits) {
            if (!limits.valid()) throw std::invalid_argument("invalid AnyTLS stream limits");
        }
        StreamTable(StreamTable const&)=delete;
        auto operator=(StreamTable const&) -> StreamTable& = delete;
        auto open() noexcept -> std::expected<std::uint32_t,StreamError> { return insert(0); }
        auto accept(std::uint32_t id) noexcept -> std::expected<void,StreamError> {
            if (!id) return std::unexpected(state_.closed ? StreamError::closed : StreamError::invalid);
            if (auto result=insert(id); !result) return std::unexpected(result.error());
            return {};
        }
        auto push(std::uint32_t id,std::span<std::uint8_t const> payload) -> PushResult {
            auto* stream=find(id);
            if (state_.closed || !stream || stream->ended || stream->rejected || payload.empty()) return PushResult::discarded;
            if (payload.size()>limits_.per_stream_bytes || stream->buffered>limits_.per_stream_bytes-payload.size() ||
                payload.size()>limits_.total_bytes || buffered_>limits_.total_bytes-payload.size() ||
                stream->pending.size()>=limits_.per_stream_frames || queued_>=limits_.total_frames) return PushResult::backpressure;
            stream->pending.emplace_back(payload.begin(),payload.end());
            stream->buffered+=payload.size(); buffered_+=payload.size(); ++queued_; return PushResult::queued;
        }
        auto read(std::uint32_t id,std::span<std::uint8_t> output) noexcept -> std::expected<std::size_t,StreamError> {
            auto* stream=find(id);
            if (!stream) return std::unexpected(StreamError::invalid);
            if (stream->rejected || state_.closed) return std::unexpected(StreamError::closed);
            if (output.empty()) return 0;
            if (stream->pending.empty()) return stream->ended ? std::expected<std::size_t,StreamError>{0} : std::unexpected(StreamError::backpressure);
            std::size_t copied=0;
            while (!stream->pending.empty() && copied<output.size()) {
                auto& bytes=stream->pending.front();
                auto count=std::min(output.size()-copied,bytes.size()-stream->offset);
                std::copy_n(bytes.begin()+stream->offset,count,output.begin()+copied);
                copied+=count; stream->offset+=count; stream->buffered-=count; buffered_-=count;
                if (stream->offset==bytes.size()) { stream->pending.pop_front(); stream->offset=0; --queued_; }
            }
            return copied;
        }
        auto finish(std::uint32_t id) noexcept -> bool {
            auto* stream=find(id);
            if (!stream) return false;
            if (!stream->ended) { stream->ended=true; if (rx_open_) --rx_open_; }
            return true;
        }
        auto acknowledge(std::uint32_t id,bool success=true) noexcept -> bool {
            auto* stream=find(id);
            if (!stream || stream->ended || state_.closed) return false;
            stream->acknowledged=success;
            if (!success) {
                stream->rejected=true; stream->ended=true; if (rx_open_) --rx_open_;
                buffered_-=stream->buffered; queued_-=stream->pending.size();
                std::deque<std::vector<std::uint8_t>>{}.swap(stream->pending);
                stream->buffered=stream->offset=0;
            }
            return true;
        }
        auto acknowledged(std::uint32_t id) const noexcept -> bool { auto* stream=find(id); return stream && stream->acknowledged; }
        auto rejected(std::uint32_t id) const noexcept -> bool { auto* stream=find(id); return stream && stream->rejected; }
        auto writable(std::uint32_t id) const noexcept -> bool { auto* stream=find(id); return !state_.closed && stream && !stream->ended && !stream->rejected; }
        auto release(std::uint32_t id) noexcept -> bool {
            auto it=streams_.find(id);
            if (it==streams_.end()) return false;
            auto& stream=it->second;
            if (!stream.ended && rx_open_) --rx_open_;
            buffered_-=stream.buffered; queued_-=stream.pending.size();
            streams_.erase(it);
            return release_stream(state_);
        }
        auto close() noexcept -> void {
            state_.closed=true;
            for (auto& [_,stream]:streams_) { std::deque<std::vector<std::uint8_t>>{}.swap(stream.pending); stream.buffered=stream.offset=0; stream.ended=true; }
            rx_open_=buffered_=queued_=0;
        }
        auto size() const noexcept -> std::size_t { return state_.active; }
        auto rx_open() const noexcept -> std::size_t { return rx_open_; }
        auto buffered() const noexcept -> std::size_t { return buffered_; }
        auto buffered(std::uint32_t id) const noexcept -> std::size_t { auto* stream=find(id); return stream ? stream->buffered : 0; }
        auto exhausted() const noexcept -> bool { return state_.highest==std::numeric_limits<std::uint32_t>::max(); }
        auto max_frame_payload() const noexcept -> std::size_t { return std::min({limits_.per_stream_bytes,limits_.total_bytes,max_payload}); }
    };
}
