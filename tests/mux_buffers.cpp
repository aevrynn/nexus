#if defined(MCPP_FEATURE_CLIENT_CONFIG_TESTS)
import std;
import capy;
import corosio;
import mux.stream;
import mux.sing_wire;
import mux.smux_wire;
import mux.smux_streams;
import mux.smux_session;
import platform.byte_pool;
import platform.socket_options;

namespace {
    namespace smux=mux::smux;
    using namespace std::chrono_literals;

    auto padding_boundaries() -> bool {
        using namespace mux::sing;
        std::vector<std::uint8_t> encoded, expected;
        // Include empty chunks, zero padding and an unframed tail in the
        // same read. Split at every possible offset, including in a header.
        for (std::size_t i = 0; i < first_paddings; ++i) {
            std::vector<std::uint8_t> data(i % 5, static_cast<std::uint8_t>(i));
            auto chunk = encode_padding_chunk(data, static_cast<std::uint16_t>(i % 4));
            encoded.append_range(chunk);
            expected.append_range(data);
        }
        std::array<std::uint8_t, 5> tail{0, 0, 0, 0, 91};
        encoded.append_range(tail);
        expected.append_range(tail);
        for (std::size_t split = 0; split <= encoded.size(); ++split) {
            PaddingDecoder decoder;
            auto wire = encoded;
            auto head = std::span(wire).first(split), rest = std::span(wire).subspan(split);
            auto first = decoder.consume(head);
            auto second = decoder.consume(rest);
            if (decoder.active() || decoder.incomplete() || first + second != expected.size()) return false;
            if (!std::ranges::equal(head.first(first), std::span(expected).first(first)) ||
                !std::ranges::equal(rest.first(second), std::span(expected).subspan(first))) return false;
        }
        PaddingDecoder plain(false);
        auto copy = encoded;
        if (plain.consume(copy) != encoded.size() || copy != encoded) return false;
        // A partial header, missing data and unfinished padding are all
        // incomplete until their last byte arrives.
        PaddingDecoder fragmented;
        std::array<std::uint8_t, 7> single{0, 1, 0, 2, 42, 0, 0};
        for (std::size_t i = 0; i < single.size(); ++i) {
            auto n = fragmented.consume(std::span(single).subspan(i, 1));
            if (n != (i == 4 ? 1u : 0u) || fragmented.incomplete() != (i + 1 < single.size())) return false;
        }
        return fragmented.active();
    }

    auto queue_wrap_and_grow() -> bool {
        mux::ByteQueue queue;
        std::array<std::uint8_t,64> first{},out{};
        for (std::size_t i=0;i<first.size();++i) first[i]=static_cast<std::uint8_t>(i);
        std::array<std::uint8_t,3> next{7,8,9};
        queue.append(first);
        if (queue.read(std::span(out).first(62))!=62 || out[61]!=61) return false;
        queue.append(next);
        // Grow while bytes are wrapped at both ends of the old allocation.
        queue.append(first);
        if (queue.read(std::span(out).first(5))!=5 || out[0]!=62 || out[1]!=63 ||
            !std::ranges::equal(std::span(out).subspan(2,3),next)) return false;
        if (queue.read(out)!=out.size() || out!=first || queue.capacity()!=0) return false;
        std::vector<std::uint8_t> burst(256*1024);
        for (std::size_t i=0;i<burst.size();++i) burst[i]=static_cast<std::uint8_t>(i);
        queue.append(burst);
        std::vector<std::uint8_t> copy(burst.size());
        std::size_t offset=0;
        while (!queue.empty()) {
            auto body=std::span(copy).subspan(offset);
            auto n=queue.read(body.first(std::min<std::size_t>(body.size(),257)));
            if (!n) return false;
            offset+=n;
        }
        if (queue.capacity()!=0) return false;
        for (std::size_t n=1;n<=32769;n*=2) {
            auto body=std::span(burst).first(n);
            queue.append(body);
            mux::ByteQueue second;
            second.append(body);
            queue.clear();
            platform::reclaim_thread_buffers();
            if (second.read(copy)!=n || second.capacity()!=0 ||
                !std::ranges::equal(body,std::span(copy).first(n))) return false;
        }
        queue.append(next);
        return copy==burst && queue.read(out)==3 && out[2]==9 && !queue.read(out);
    }

    auto stable_waiters() -> bool {
        smux::StreamTable table(false);
        if (!table.accept(1) || !table.accept(3)) return false;
        auto* one=table.readable(1);
        auto* three=table.readable(3);
        if (!one || !three || one==three) return false;
        auto ctx=corosio::make_io_context(false);
        int first=0,other=0;
        auto wait=[&](capy::async_event& event,int& result) -> capy::task<> {
            auto [ec]=co_await event.wait();
            result=ec ? -1 : 1;
        };
        capy::run_async(ctx.get_executor())(wait(*one,first));
        capy::run_async(ctx.get_executor())(wait(*three,other));
        ctx.poll();
        for (unsigned i=5;i<1024;i+=2) if (!table.accept(i)) return false;
        if (table.readable(1)!=one || table.readable(3)!=three) return false;
        std::array<std::uint8_t,2> msg{4,5};
        if (table.push(1,msg)!=smux::PushResult::queued) return false;
        ctx.poll();
        if (first!=1 || other || three->is_set()) return false;
        if (!table.release(3) || !table.accept(1025)) return false;
        ctx.poll();
        if (other!=-1 || table.readable(1025)->is_set()) return false;
        if (!table.finish_remote(1)) return false;
        table.close();
        std::array<std::uint8_t,2> out;
        auto body=table.read(1,out);
        auto eof=table.read(1,out);
        return body && body->bytes_read==2 && out==msg && eof && !eof->bytes_read && !table.buffered();
    }

    auto tx_wraparound() -> bool {
        smux::StreamTable table(true);
        auto id=table.open();
        if (!id) return false;
        auto fill=[&](std::size_t bytes) {
            while (bytes) {
                auto frame=std::min(bytes,smux::default_max_frame_size);
                if (table.reserve_tx(*id,bytes)!=frame) return false;
                bytes-=frame;
            }
            return true;
        };
        // Reach the 32-bit boundary through the real reservations and updates.
        constexpr auto window=smux::initial_peer_window;
        for (std::uint32_t sent=0;sent<0xFFFF'FF00u;) {
            auto step=std::min(window,0xFFFF'FF00u-sent);
            if (!fill(step)) return false;
            sent+=step;
            if (!table.on_upd(*id,{sent,window})) return false;
        }
        return fill(window) && table.reserve_tx(*id,1)==0 && table.on_upd(*id,{44u,window}) &&
               table.reserve_tx(*id,301)==300u;
    }

    auto window_and_backpressure() -> bool {
        smux::Limits lim{.max_streams=2,.max_frame_size=8,.per_stream_rx_bytes=12,.total_rx_bytes=16};
        smux::StreamTable table(false,smux::version_2,lim);
        if (!table.accept(1) || !table.accept(3) || table.accept(5).error()!=smux::StreamError::full) return false;
        std::array<std::uint8_t,13> bytes{};
        if (table.push(1,bytes)!=smux::PushResult::too_large) return false;
        auto eight=std::span(bytes).first(8);
        if (table.push(1,eight)!=smux::PushResult::queued || table.push(3,eight)!=smux::PushResult::queued) return false;
        if (table.push(1,eight)!=smux::PushResult::backpressure || table.buffered()!=16) return false;
        if (!table.release(1) || table.buffered()!=8 || !table.accept(5)) return false;
        if (!table.on_upd(3,{0,4}) || table.reserve_tx(3,8)!=4 || table.reserve_tx(3,8)!=0) return false;
        table.writable(3)->clear();
        if (table.on_upd(3,{5,4}) || table.writable(3)->is_set()) return false;
        if (!table.on_upd(3,{4,4}) || !table.writable(3)->is_set() || table.writable(5)->is_set()) return false;
        return table.finish_local(3) && !table.reserve_tx(3,8);
    }

    struct Fragmented {
        std::vector<std::uint8_t> wire;
        std::size_t pos=0;
        bool stopped=false;
        capy::async_event done;
        auto read(std::span<std::uint8_t> dst) -> capy::task<std::optional<std::size_t>> {
            if (pos==wire.size()) {
                if (!stopped) (void)co_await done.wait();
                co_return std::nullopt;
            }
            auto count=std::min({wire.size()-pos,dst.size(),std::size_t(pos<10 ? 3 : 4091)});
            std::memcpy(dst.data(),wire.data()+pos,count);
            pos+=count;
            co_return count;
        }
        auto send(std::span<std::uint8_t const>) -> capy::task<bool> { co_return true; }
        auto cancel() noexcept -> void { stopped=true; done.set(); }
        auto frame(smux::Command cmd,std::uint16_t n=0) -> void {
            auto header=smux::encode_header({smux::version_2,cmd,n,1});
            wire.append_range(header);
            for (std::size_t i=0;i<n;++i) wire.push_back(static_cast<std::uint8_t>(i));
        }
    };

    auto fragmented_max_frame() -> bool {
        Fragmented pipe;
        pipe.frame(smux::Command::syn);
        pipe.frame(smux::Command::psh,65535);
        pipe.frame(smux::Command::psh,32768);
        pipe.frame(smux::Command::fin);
        auto ctx=corosio::make_io_context(false);
        smux::Session mux(pipe,false);
        bool drained=false,complete=false;
        auto sink=[&]() -> capy::task<> {
            auto id=co_await mux.accept_stream();
            if (!id || *id!=1) co_return;
            decltype(mux)::StreamHandle stream(mux,*id);
            auto reader=stream.reader();
            std::array<std::uint8_t,733> data;
            std::size_t seen=0;
            for (;;) {
                auto n=co_await reader.read(data);
                if (!n) co_return;
                if (!*n) break;
                for (std::size_t i=0;i<*n;++i,++seen)
                    if (data[i]!=static_cast<std::uint8_t>(seen<65535 ? seen : seen-65535)) co_return;
            }
            stream.cancel();
            complete=seen==65535+32768 && !(co_await reader.read(data));
            mux.cancel();
        };
        capy::run_async(ctx.get_executor(),[&](auto) {drained=true;},[](std::exception_ptr) noexcept {})(mux.run());
        capy::run_async(ctx.get_executor())(sink());
        ctx.run_for(2s);
        if (!drained) {mux.cancel(); ctx.run_for(100ms);}
        return drained && complete && !mux.active_streams() && mux.drained();
    }

    auto buffer_reclaim() -> bool {
        using Buffer=platform::ThreadLocalBytePool<1024,1>;
        Buffer first,second;
        if (!first.acquire() || !second.acquire() || first.get()==second.get()) return false;
        auto* keep=first.get();
        first.reset(); second.reset();
        if (!second.acquire() || second.get()!=keep) return false;
        second.get()[0]=42;
        platform::reclaim_thread_buffers();
        if (second.get()[0]!=42) return false;
        second.reset();
        platform::reclaim_thread_buffers();
        return first.acquire() && second.acquire() && first.get()!=second.get();
    }
}

int main() {
    if (!queue_wrap_and_grow()) return 1;
    if (!stable_waiters()) return 2;
    if (!window_and_backpressure()) return 3;
    if (!fragmented_max_frame()) return 4;
    if (!buffer_reclaim()) return 5;
    if (!tx_wraparound()) return 6;
    if (!padding_boundaries()) return 7;
    std::println("Multiplexed buffering, stream-local wakeups, shutdown and reclaim passed");
}

#else
auto main() -> int { return 0; }
#endif
