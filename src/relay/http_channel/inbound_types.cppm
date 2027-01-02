module relay:http_channel_inbound_types;
import std;
import functional;
import relay.plugin;
import :stream_admission;
import proxy.v5;
import http.connect;
import http.header;
import memory.budget;
import rules;
import tls.byte_stream;
import http.channel.config;
import http.channel.client;
import http.channel.server;
import http.channel.wire;
import containers.flat_hash_map;
import capy;
import corosio;
import :types;
import :tunnel_facade;
import :session_interface;
import :internal_decls;
import :http_channel_http1;

namespace relay::http_channel {
    struct Split {
        capy::async_event change, paired, space;
        http::channel::Pairing sides;
        http::channel::Reassembly input;
        std::uint64_t sequence = 0;
        bool upload_end = false;
        auto close() noexcept -> void {
            sides.state.closed = true;
            input.close();
            change.set(); paired.set(); space.set();
        }
        Split(http::channel::Limits limits, std::shared_ptr<memory::Budget> const& budget, http::channel::Wire const& api)
            : sides{Clock::now() + limits.pair_timeout, &api}, input(limits, budget, *sides.api) {}
    };

    struct InboundProfile {
        admission::Profile stream;
        http::channel::Wire const* wire;
        http::channel::Channel transport;
        std::shared_ptr<memory::Budget> budget;
        containers::FlatHashMap<std::string, std::shared_ptr<Split>, containers::FlatStringHash, std::equal_to<>> sessions;
        bool secure;
        std::size_t streaming = 0;
        auto find(std::string_view key) -> std::pair<std::shared_ptr<Split>, bool> {
            if (auto item = sessions.find(key); item != sessions.end()) return {item->second, false};
            if (sessions.size() + streaming >= transport.limits.sessions) return {};
            auto session = std::make_shared<Split>(transport.limits, budget, *wire);
            sessions.try_emplace(std::string(key), session);
            return {std::move(session), true};
        }
        auto retire(std::string_view key, std::shared_ptr<Split> const& split, bool unpaired_only) noexcept -> void {
            if (unpaired_only && split->sides.state.download) return;
            split->close();
            auto entry = sessions.find(key);
            if (entry != sessions.end() && entry->second == split) sessions.erase(entry);
        }
    };

    struct SplitOwner {
        InboundProfile& profile;
        std::string_view id;
        std::shared_ptr<Split> const& split;
        bool active, orphan = false;
        ~SplitOwner() { if (active) profile.retire(id, split, orphan); }
    };

    inline auto read_split(Split& split, std::span<std::uint8_t> output, Deadline until)
        -> capy::task<std::expected<std::size_t, IoError>> {
        while (!output.empty()) {
            auto now=Clock::now();
            auto progress=split.input.progress(split.sides.state,now>=split.sides.deadline,split.upload_end);
            if (progress==http::channel::Progress::closed)
                co_return std::unexpected(split.sides.expired(now) ? IoError::timeout : IoError::io);
            if (progress==http::channel::Progress::read) {
                auto size=split.input.read(output);
                if (!size) co_return std::unexpected(IoError::io);
                split.space.set();
                co_return size;
            }
            if (progress==http::channel::Progress::fin) co_return 0;
            auto deadline=until.value_or(now+std::chrono::minutes(5));
            if (progress==http::channel::Progress::pair) deadline=std::min(deadline,split.sides.deadline);
            if (Clock::now() >= deadline) co_return std::unexpected(IoError::timeout);
            split.change.clear();
            auto [error] = co_await corosio::timeout(split.change.wait(), deadline);
            if (error) co_return std::unexpected(Clock::now() >= deadline ? IoError::timeout : IoError::io);
        }
        co_return 0;
    }

    class DownloadStream {
        Lower& lower_;
        Split& split_;
    public:
        DownloadStream(Lower& lower, Split& split) noexcept : lower_(lower), split_(split) {}
        auto cancel() noexcept -> void { split_.close(); lower_.cancel(); }
        auto read(std::span<std::uint8_t> output, Deadline until = {}) { return read_split(split_, output, until); }
        auto send(std::span<std::uint8_t const> input, Deadline until = {}) -> capy::task<bool> {
            if (input.empty()) co_return true;
            std::array<char, 2 * sizeof(std::size_t) + 2> head;
            auto [end, error] = std::to_chars(head.data(), head.data() + head.size() - 2, input.size(), 16);
            if (error != std::errc{}) co_return false;
            *end++ = '\r'; *end++ = '\n';
            co_return co_await lower_.send(bytes(std::string_view(head.data(), end)), until) &&
                co_await lower_.send(input, until) && co_await lower_.send(bytes("\r\n"), until);
        }
        auto close_output(Deadline until = {}) -> capy::task<bool> {
            co_return co_await lower_.send(bytes("0\r\n\r\n"), until) && co_await lower_.close_output(until);
        }
    };

    struct PayloadFacade : pro::facade_builder
        ::add_convention<TunnelRead, capy::task<std::expected<std::size_t, IoError>>(std::span<std::uint8_t>, Deadline)>
        ::add_convention<TunnelSend, capy::task<bool>(std::span<std::uint8_t const>, Deadline)>
        ::add_convention<TunnelCloseOutput, capy::task<bool>(Deadline)>
        ::add_convention<TunnelCancel, void() noexcept>::build {};

    // The request and optional split outlive the joined watcher and payload tasks.
    struct PayloadStream {
        pro::proxy_view<PayloadFacade> view;
        Split* paired;
        bool http1;

        template<class Request>
        static auto from(Request& request, Split* split = nullptr) noexcept -> PayloadStream {
            return {pro::make_proxy_view<PayloadFacade>(request), split, std::is_same_v<Request, DownloadStream>};
        }
        auto read(std::span<std::uint8_t> out, Deadline until = {}) {
            return paired ? read_split(*paired, out, until) : view->read(out, until);
        }
        auto send(std::span<std::uint8_t const> input, Deadline until = {}) { return view->send(input, until); }
        auto close_output(Deadline until = {}) { return view->close_output(until); }
        auto cancel() noexcept -> void {
            if (paired) paired->close();
            view->cancel();
        }
        auto packet_up() const noexcept -> bool {
            // A download may arrive before the H2/H3 upload kind is known.
            return http1 || (paired && paired->sides.state.upload == static_cast<unsigned>(http::channel::RequestKind::packet));
        }
    };

    auto payload(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
                 InboundProfile const& profile, PayloadStream& stream, Clock::time_point deadline)
        -> capy::task<capy::results<>> {
        struct Close {
            Session& session;
            ~Close() { session.close(); }
        } close{session};
        auto ends_on_download = [&]() noexcept { return stream.packet_up(); };
        co_await admission::serve_filter(session, context, policy, profile.stream, plugin::StreamIo(stream),
                                         deadline, admission::EndsOnDownload{ends_on_download});
        co_return capy::results<>{};
    }

    inline auto watch_download(Session& session, Lower& lower) -> capy::task<capy::results<>> {
        std::array<std::uint8_t, 1> buffer;
        (void)co_await lower.read(buffer);
        session.close();
        co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
    }

    inline auto response_head(InboundProfile const& profile,unsigned status,bool stream,bool close)
        -> std::optional<std::string> {
        auto random=entropy();
        if (!random) return {};
        return http::channel::http1_response(*profile.wire, profile.transport, status, stream, close, *random);
    }

    inline auto read_request(Lower& lower,std::string& input,Clock::time_point deadline,InboundProfile const& profile)
        -> capy::task<std::optional<RequestHead>> {
        std::array<std::uint8_t, 4096> block;
        for (;;) {
            auto head = http::inspect_header(input);
            if (head.status == http::HeaderStatus::complete) co_return parse_request(*profile.wire, profile.transport, head, input.size() == head.consumed);
            if (head.status != http::HeaderStatus::incomplete) co_return std::nullopt;
            auto size = co_await lower.read(block, deadline);
            if (!size || !*size) co_return std::nullopt;
            input.append(reinterpret_cast<char const*>(block.data()), *size);
        }
    }
}
