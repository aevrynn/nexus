module relay:http_channel_http1_ingress;
import std;
import proxy.v5;
import memory.budget;
import rules;
import http.channel.config;
import http.channel.client;
import http.channel.server;
import http.channel.wire;
import capy;
import corosio;
import :types;
import :session_interface;
import :http_channel_http1;
import :http_channel_inbound_types;

namespace relay::http_channel {
    inline auto process(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        InboundProfile& profile, Lower& lower) -> capy::task<> {
        std::string input;
        while (!session.closed) {
            auto deadline = Clock::now() + std::chrono::seconds(10);
            auto head_in=co_await read_request(lower,input,deadline,profile);
            if (!head_in) co_return;
            auto const& request=head_in->request;
            if (!request) {
                if (auto head=response_head(profile,400,false,true)) (void)co_await lower.send(bytes(*head),deadline);
                co_return;
            }
            bool download=static_cast<http::channel::RequestKind>(request->kind)==http::channel::RequestKind::download;
            auto id=http::channel::id(*request);
            std::vector<std::uint8_t> body;
            std::optional<memory::Budget::Reservation> body_charge;
            if (!download) {
                body_charge = memory::Budget::reserve(profile.budget, request->length + 128);
                if (!body_charge) {
                    if (auto head = response_head(profile, 503, false, true))
                        (void)co_await lower.send(bytes(*head), deadline);
                    co_return;
                }
                body.resize(request->length);
                auto buffered = bytes(input).subspan(head_in->consumed);
                auto consumed = std::min(buffered.size(), body.size());
                std::ranges::copy(buffered.first(consumed), body.begin());
                input.erase(0, head_in->consumed + consumed);
                while (consumed < body.size()) {
                    auto size = co_await lower.read(std::span(body).subspan(consumed), deadline);
                    if (!size || !*size) co_return;
                    consumed += *size;
                }
            }
            auto [split, created] = profile.find(id);
            if (!split) {
                if (auto head = response_head(profile, 503, false, true)) (void)co_await lower.send(bytes(*head), deadline);
                co_return;
            }
            SplitOwner retire{profile, id, split, created, created};
            bool accepted = false;
            {
                auto sides = split->sides;
                if (sides.attach(static_cast<http::channel::RequestKind>(request->kind), Clock::now())) {
                    if (download) { retire.active = true; retire.orphan = false; accepted = true; }
                    else {
                        accepted = split->input.submit_owned(request->sequence, std::move(body), std::move(*body_charge)).has_value();
                    }
                    if (accepted) {
                        split->sides = sides;
                        split->change.set();
                        if (split->sides.state.download) split->paired.set();
                    }
                }
            }
            auto status = accepted ? 200u : 409u;
            auto close = download || !accepted || request->close;
            auto head = response_head(profile, status, download && accepted, close);
            if (!head || !co_await lower.send(bytes(*head), deadline) || !accepted) co_return;
            session.relaying = true;
            session.touched = Clock::now();
            if (download) {
                DownloadStream down(lower, *split);
                auto stream = PayloadStream::from(down);
                (void)co_await capy::when_all(watch_download(session, lower), payload(session, context, policy, profile, stream, split->sides.deadline));
                co_return;
            }
            if (created) {
                // The first POST retains the orphan until a GET can own it.
                // A closing upload releases the socket before awaiting pairing.
                if (close) session.client.close();
                auto wait = [&]() -> capy::task<> {
                    auto [error] = co_await corosio::timeout(split->paired.wait(), split->sides.deadline);
                    (void)error;
                };
                co_await capy::run(session.stop.get_token())(wait());
            }
            if (close) co_return;
        }
    }
}
