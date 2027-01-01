// Borrow the protocol endpoint, leaving the socket side statically typed.
export module net.stream_views;
import std;
import capy;

export namespace net::stream_relay {
    using Bytes = std::span<std::uint8_t>;
    using Input = std::span<std::uint8_t const>;

    // Preserve each operation's original awaiter and cancellation contract.
    // Protocols returning the same task share a loop, including its frame.
    // A buffered read that completes synchronously still does so.
    template<class Operation>
    struct Reader {
        void* owner;
        Operation (*start)(void*,Bytes);

        template<class Stream>
        static auto bind(Stream& stream) noexcept -> Reader {
            return {&stream, [](void* p,Bytes bytes) { return static_cast<Stream*>(p)->read(bytes); }};
        }
        auto read(Bytes bytes) const { return start(owner,bytes); }
    };

    template<class Stream>
    auto reader(Stream& stream) noexcept {
        return Reader<decltype(stream.read(Bytes{}))>::bind(stream);
    }

    struct Writer {
        void* owner;
        capy::task<bool> (*write)(void*,Input);
        capy::task<bool> (*finish)(void*);

        template<class Stream>
        static auto bind(Stream& stream) noexcept -> Writer {
            return {&stream,
                [](void* p,Input bytes) { return static_cast<Stream*>(p)->send(bytes); },
                [](void* p) { return static_cast<Stream*>(p)->close_output(); }};
        }
        auto send(Input bytes) const { return write(owner,bytes); }
        auto close_output() const { return finish(owner); }
    };

    template<class View>
    struct Cancelable : View {
        void (*stop)(void*) noexcept;
        auto cancel() const noexcept -> void { stop(this->owner); }
    };

    template<class Stream,class View>
    auto cancelable(Stream&,View view) noexcept -> Cancelable<View> {
        return {view, [](void* p) noexcept { static_cast<Stream*>(p)->cancel(); }};
    }
}
