module relay:http_channel_stream_client;
import std;
import crypto;
import http2.client_types;
import platform.socket_options;
import http.channel.client;
import http.channel.config;
import http.channel.wire;
import capy;
import corosio;
import :types;
import :session_interface;
import :http_channel_http1;
import :http_channel_http1_dial;
import :http_channel_pool;

namespace relay::http_channel {
    template<class Carrier>
    class HttpStream {
        using Worker = HttpWorker<Carrier>;
        using Pool = HttpPool<Carrier>;
        using Ticket = typename Carrier::Ticket;
        Session& session_;
        http::channel::Wire const& wire_;
        Profile const& profile_;
        TcpSocketOptions options_;
        std::shared_ptr<Worker> worker_;
        typename Pool::Lease up_, down_;
        http::channel::StreamTickets<Ticket> tickets_;
        http::channel::Client state_;
        std::string id_;
        std::stop_source stop_;
        bool stopped_ = false, output_closed_ = false;
        std::uint16_t last_http_status_ = 0;
        auto note_status(typename Pool::Lease const& lease) noexcept -> void {
            if (lease) if (auto s = lease->last_http_status(); s && s != 200) last_http_status_ = s;
        }
        auto open(typename Pool::Lease& carrier, Peer const& peer, http::channel::RequestKind kind, http2::BodyView body, Clock::time_point until)
            -> capy::task<std::optional<Ticket>> {
            auto random=entropy();
            http::channel::Request request;
            if (!random || !request.build(wire_,profile_.transport,peer.endpoint,kind,id_,state_.sequence(),*random,
                                          peer.secure(),body.bytes.size())) co_return std::nullopt;
            co_return co_await carrier->open(request,body,until);
        }
        auto downlink() noexcept -> typename Pool::Lease& { return down_ ? down_ : up_; }
        auto packet(std::span<std::uint8_t const> data, Clock::time_point until) -> capy::task<bool> {
            if (!up_ || !up_.request()) {
                up_.reset();
                up_ = co_await worker_->up.acquire(session_, profile_.up, profile_.bootstrap, options_, until);
                if (!up_ || stopped_ || !up_.request()) co_return false;
            }
            auto stream = co_await open(up_, profile_.up, http::channel::RequestKind::packet, {data, true}, until);
            if (!stream) co_return false;
            struct Pending {
                Carrier& carrier;
                Ticket stream;
                ~Pending() { carrier.release(stream); }
            } pending{*up_.operator->(), *stream};
            if (stopped_) co_return false;
            auto const started=Clock::now();
            std::array<std::uint8_t, 1024> reply;
            for (;;) {
                auto result = co_await up_->read(*stream, reply, until);
                if (!result || !state_.reply(started,*result)) {
                    note_status(up_);
                    co_return false;
                }
                if (!*result) break;
            }
            co_return true;
        }
    public:
        HttpStream(Session& session, corosio::io_context& /*context*/, Profile const& profile, TcpSocketOptions const& options,
                   std::shared_ptr<Worker> worker)
            : session_(session), wire_(*profile.wire), profile_(profile), options_(options),
              worker_(std::move(worker)),
              state_(wire_, profile.transport.mode) {}
        ~HttpStream() { cancel(); }
    private:
        auto start_impl(Clock::time_point until) -> capy::task<bool> {
            auto next=state_.next(false);
            while (next && *next && !stopped_) {
                auto kind=**next;
                bool download=kind==http::channel::RequestKind::download;
                if (download) {
                    std::array<std::uint8_t,16> random;
                    if (!crypto::random_bytes(random)) co_return false;
                    id_=http::channel::session_id(wire_,random);
                    if (id_.empty()) co_return false;
                }
                auto& lease=download ? down_ : up_;
                auto& pool=download ? worker_->down : worker_->up;
                auto const& peer=download && profile_.down ? *profile_.down : profile_.up;
                lease=co_await pool.acquire(session_,peer,profile_.bootstrap,options_,until);
                if (!lease || stopped_ || !lease.request()) co_return false;
                auto ticket=co_await open(lease,peer,kind,{{},download},until);
                if (!ticket) co_return false;
                if (stopped_) { lease->release(*ticket); co_return false; }
                if (download) tickets_.bind_download(*ticket);
                else if (kind==http::channel::RequestKind::stream) tickets_.bind_shared(*ticket);
                else tickets_.bind_upload(*ticket);
                next=state_.next(true);
            }
            co_return next && !stopped_ && tickets_.download.has_value();
        }
    public:
        auto start(Clock::time_point until) -> capy::task<bool> {
            co_return co_await capy::run(stop_.get_token())(start_impl(until));
        }
        auto last_http_status() const noexcept -> std::uint16_t { return last_http_status_; }
        auto read(std::span<std::uint8_t> output, Deadline until = {})
            -> capy::task<std::expected<std::size_t, IoError>> {
            if (!tickets_.download || stopped_) co_return std::unexpected(IoError::state);
            auto result = co_await downlink()->read(*tickets_.download, output, until);
            if (!result) note_status(downlink());
            co_return result;
        }
    private:
        auto send_impl(std::span<std::uint8_t const> input, Deadline until) -> capy::task<bool> {
            if (stopped_ || output_closed_) co_return false;
            bool ok = true;
            if (tickets_.upload) ok = co_await up_->transmit(*tickets_.upload, {input, false}, until);
            else while (!input.empty()) {
                auto now=Clock::now();
                auto stop=until.value_or(now+std::chrono::milliseconds(profile_.timeout));
                auto part=state_.post(profile_.transport.limits,input.size(),now,stop);
                if (!part) {ok=false;break;}
                if (part->start>now) {
                    auto [error]=co_await corosio::delay(part->start);
                    if (error || stopped_ || Clock::now()>=stop) {ok=false;break;}
                }
                if (!co_await packet(input.first(part->size),stop)) {ok=false;break;}
                input=input.subspan(part->size);
            }
            if (!ok) {
                note_status(up_);
                cancel();
            }
            co_return ok;
        }
    public:
        auto send(std::span<std::uint8_t const> input, Deadline until = {}) -> capy::task<bool> {
            co_return co_await capy::run(stop_.get_token())(send_impl(input, until));
        }
        auto close_output(Deadline until = {}) -> capy::task<bool> {
            if (stopped_) co_return false;
            if (output_closed_) co_return true;
            output_closed_ = true;
            if (!tickets_.upload) co_return true;
            auto ok = co_await up_->transmit(*tickets_.upload, {{}, true}, until);
            if (!ok) note_status(up_);
            co_return ok;
        }
        auto cancel() noexcept -> void {
            stopped_ = true;
            state_.close();
            stop_.request_stop();
            tickets_.release_all(
                [this](Ticket const& t) noexcept { if (auto& dl = downlink()) dl->release(t); },
                [this](Ticket const& t) noexcept { if (up_) up_->release(t); });
        }
    };
}
