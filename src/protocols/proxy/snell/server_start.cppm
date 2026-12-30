export module snell.server_start;
import std;
import snell.record;
import crypto;
import snell.kdf;
import snell.cipher;
import snell.replay;
import snell.async_record;
import capy;
import corosio;
export namespace snell {
    enum class StartError { timeout,transport,truncated,crypto,authentication,request,unauthorized,replay,capacity };
    struct NextRequest {
        Request request;
        Bytes early;
        std::optional<std::size_t> user_index;
    };
    template<class Reader> struct Started : NextRequest {
        Reader reader;
    };
    using ServerStart = Started<Record<Cipher>>;

    // The identity view never crosses a suspension point. Only the table
    // index and the application bytes survive the plaintext cleanup.
    inline auto take_request(ParsedRequest& parsed, View plain, std::optional<std::size_t> index) -> NextRequest {
        auto early = plain.subspan(parsed.consumed);
        return {std::move(parsed.request), Bytes(early.begin(), early.end()), index};
    }
    template<std::size_t N>
    auto publish_salt(ReplayCache<N>& cache, std::span<std::uint8_t const, 16> salt,
                      std::chrono::steady_clock::duration window) -> std::expected<void, StartError> {
        using Result = typename ReplayCache<N>::Result;
        auto result = cache.publish(salt, std::chrono::steady_clock::now(), window);
        if (result == Result::replay) return std::unexpected(StartError::replay);
        if (result != Result::accepted) return std::unexpected(StartError::capacity);
        return {};
    }
    // The credential, cache, socket and task inputs must outlive the operation.
    // One cache is shared for a credential epoch across all workers. Failed
    // authentication never inserts salt; authenticated duplicate claims race
    // atomically and at most one can release request/early application data.
    template<class Socket,std::size_t N,std::size_t PingN,class Authenticate>
    auto server_start(Socket& socket,View psk,ReplayCache<N>& cache,ReplayCache<PingN>& ping_cache,std::chrono::steady_clock::duration replay_window,Deadline deadline,Authenticate authenticate)
      -> capy::task<std::expected<ServerStart,StartError>> {
        struct Guard {Socket& s;bool done=false;~Guard(){if(!done)s.cancel();}} guard{socket};
        auto read=[&](std::span<std::uint8_t> out)->capy::task<std::expected<void,StartError>> {
            std::size_t off=0;while(off<out.size()){
                if(std::chrono::steady_clock::now()>=deadline)co_return std::unexpected(StartError::timeout);
                auto op=socket.read_some(capy::mutable_buffer(out.data()+off,out.size()-off));
                auto [ec,n]=co_await corosio::timeout(std::move(op),deadline);
                if(capy::is_timeout(ec)||(!ec && std::chrono::steady_clock::now()>=deadline))co_return std::unexpected(StartError::timeout);
                if(capy::is_eof(ec)||(!ec && !n))co_return std::unexpected(StartError::truncated);
                if(ec || n>out.size()-off)co_return std::unexpected(StartError::transport);off+=n;
            }co_return std::expected<void,StartError>{};
        };
        std::array<std::uint8_t,16> salt{};auto r=co_await read(salt);if(!r)co_return std::unexpected(r.error());
        auto key=Key::derive(psk,salt);if(!key)co_return std::unexpected(StartError::crypto);
        Record<Cipher> reader{Cipher(std::move(*key))};std::array<std::uint8_t,header_size> head{};
        r=co_await read(head);if(!r)co_return std::unexpected(r.error());auto lengths=reader.read_header(head);
        if(!lengths)co_return std::unexpected(lengths.error()==Error::crypto_failure?StartError::crypto:StartError::authentication);
        if(!lengths->payload)co_return std::unexpected(StartError::request);
        Bytes body(std::size_t(lengths->padding)+lengths->payload+tag_size);r=co_await read(body);if(!r)co_return std::unexpected(r.error());
        auto plain=reader.read_body(body);if(!plain)co_return std::unexpected(plain.error()==Error::crypto_failure?StartError::crypto:StartError::authentication);
        struct ErasePlain {Bytes& bytes;~ErasePlain(){crypto::cleanse(bytes);}} erase_plain{*plain};
        auto parsed=parse_request(*plain);if(!parsed)co_return std::unexpected(StartError::request);
        auto user = authenticate(parsed->client_id);
        if (!user) co_return std::unexpected(user.error());
        auto published = parsed->request.command == 0 ? publish_salt(ping_cache, salt, replay_window)
                                                       : publish_salt(cache, salt, replay_window);
        if (!published) co_return std::unexpected(published.error());
        auto result = take_request(*parsed, *plain, *user);
        guard.done = true;
        co_return ServerStart{std::move(result), std::move(reader)};
    }
}
