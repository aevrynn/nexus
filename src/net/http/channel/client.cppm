module;
#include "../../../../include/nexus/protocol_http_channel.h"
export module http.channel.client;
import std;
import http.channel.config;
import http.channel.wire;

export namespace http::channel {
    enum class RequestKind { stream, download, upload, packet };

    class Request {
        Message message_;
        std::vector<Header> fields_;
        bool close_ = false;
    public:
        Request() = default;
        Request(Request const&) = delete;
        auto operator=(Request const&) -> Request& = delete;
        [[nodiscard]] auto fields(this Request const& self) noexcept -> std::span<Header const> { return self.fields_; }
        [[nodiscard]] auto get(this Request const& self) noexcept -> bool {
            return !self.fields_.empty() && view(self.fields_.front().value) == "GET";
        }
        auto build(this Request& self, Wire const& api, Channel const& profile, Endpoint const& endpoint,
                   RequestKind kind, std::string_view session, std::uint64_t sequence, std::uint64_t entropy,
                   bool secure, std::size_t body_size) -> bool {
            auto f = format(profile, endpoint, secure);
            nx_channel_request request{text(session), sequence, entropy, body_size, static_cast<std::uint8_t>(kind)};
            auto* m = self.message_.render([&](auto* out) { return api.request(&f, &request, out); });
            if (!m || !safe(m->method) || !m->method.size || !safe(m->target) || !m->target.size ||
                m->target.size > 16384 || !safe(m->scheme) || !safe(m->authority)) return false;
            auto& fields = self.fields_;
            fields.clear();
            fields.reserve(4 + profile.headers.size() + m->count);
            fields.push_back({text(":method"), m->method});
            fields.push_back({text(":scheme"), m->scheme});
            fields.push_back({text(":path"), m->target});
            fields.push_back({text(":authority"), m->authority});
            for (auto const& [name, value] : profile.headers) fields.push_back({text(name), text(value)});
            fields.append_range(std::span(m->headers, m->count));
            self.close_ = m->close;
            return true;
        }
        [[nodiscard]] auto http1(this Request const& self) -> std::optional<std::string> {
            auto fields = self.fields();
            if (fields.size() < 4) return {};
            std::string head;
            head.reserve(128 + fields[2].value.size + fields[3].value.size);
            head.append(view(fields[0].value)).append(" ").append(view(fields[2].value))
                .append(" HTTP/1.1\r\nHost: ").append(view(fields[3].value));
            if (self.close_) head.append("\r\nConnection: close");
            for (auto const& field : fields.subspan(4)) append_field(head, field);
            head.append("\r\n\r\n");
            return head;
        }
    };

    // Session state is owned by the module. The carrier owns stream tickets
    // and awaits the requested I/O using its executor's absolute deadlines.
    class Client {
        using Clock=std::chrono::steady_clock;
        Wire const& api_;
        nx_channel_client state_{};
        static auto ticks(Clock::time_point at) noexcept -> std::uint64_t {
            if (at == Clock::time_point::max()) return std::numeric_limits<std::uint64_t>::max();
            return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::nanoseconds>(at.time_since_epoch()).count());
        }
    public:
        Client(Wire const& api,std::uint8_t mode) noexcept :api_(api) {state_.mode=static_cast<std::uint8_t>(mode);}
        auto sequence() const noexcept -> std::uint64_t {return state_.sequence;}
        auto next(bool opened) noexcept -> std::expected<std::optional<RequestKind>,int> {
            auto kind=api_.next_open(&state_,opened);
            if (kind==NX_CHANNEL_DONE) return std::optional<RequestKind>{};
            if (kind<0 || kind>NX_CHANNEL_UPLOAD) return std::unexpected(kind);
            return std::optional{static_cast<RequestKind>(kind)};
        }
        struct Chunk { std::size_t size; Clock::time_point start; };
        auto post(Limits const& limits,std::size_t available,Clock::time_point now,Clock::time_point deadline)
            noexcept -> std::optional<Chunk> {
            auto delay=std::chrono::duration_cast<std::chrono::nanoseconds>(limits.post_interval).count();
            if (now>=deadline || delay<0) return {};
            nx_channel_post plan{ticks(now),ticks(deadline),static_cast<std::uint64_t>(delay),0,available,limits.post_bytes,0};
            if (api_.begin_post(&state_,&plan) || !plan.bytes || plan.bytes>available || plan.bytes>limits.post_bytes ||
                plan.wait_ns>static_cast<std::uint64_t>(delay)) return {};
            return Chunk{plan.bytes,now+std::chrono::ceil<Clock::duration>(std::chrono::nanoseconds(plan.wait_ns))};
        }
        auto reply(Clock::time_point started,std::size_t bytes) noexcept -> bool {
            return api_.post_reply(&state_,ticks(started),bytes)==(bytes ? NX_CHANNEL_NEXT : NX_CHANNEL_DONE);
        }
        auto close() noexcept -> void {state_.closed=true;}
    };

    // Tracks upload and download stream tickets explicitly so stream-up mode
    // always releases both streams even when distinct HTTP/2 or HTTP/3
    // connections assign colliding numeric stream IDs / tickets.
    template<class Ticket>
    struct StreamTickets {
        std::optional<Ticket> upload;
        std::optional<Ticket> download;
        bool shared_stream = false;

        auto bind_shared(Ticket ticket) noexcept -> void {
            upload = ticket;
            download = ticket;
            shared_stream = true;
        }
        auto bind_download(Ticket ticket) noexcept -> void {
            download = ticket;
            shared_stream = false;
        }
        auto bind_upload(Ticket ticket) noexcept -> void {
            upload = ticket;
            shared_stream = false;
        }
        template<class ReleaseDown, class ReleaseUp>
        auto release_all(ReleaseDown&& release_down, ReleaseUp&& release_up) noexcept -> void {
            auto down = std::exchange(download, std::nullopt);
            auto up = std::exchange(upload, std::nullopt);
            bool const shared = std::exchange(shared_stream, false);
            if (down) release_down(*down);
            if (up && (!shared || !down)) release_up(*up);
        }
    };
}
