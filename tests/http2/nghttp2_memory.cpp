#include <new>
import std;
import nghttp2;
import http2.headers;
import http2.client;
import http2.client_types;
import http2.server_streams;
import http2.driver;
import http2.client_channel;
import memory.budget;
import capy;
import corosio;

namespace h2 = ::nghttp2;

namespace { bool reject_array_allocation = false; }
void* operator new[](std::size_t n, std::nothrow_t const&) noexcept {
    if (reject_array_allocation) return nullptr;
    try { return ::operator new[](n); } catch (...) { return nullptr; }
}

struct Observed {
    std::vector<std::pair<std::string, std::string>> headers;
    std::int32_t stream = 0;
    bool failed = false;
};

auto header_callback(h2::nghttp2_session*, h2::nghttp2_frame const* frame,
                     std::uint8_t const* name, std::size_t name_size,
                     std::uint8_t const* value, std::size_t value_size,
                     std::uint8_t, void* data) noexcept -> int {
    auto& observed = *static_cast<Observed*>(data);
    try {
        observed.stream = frame->hd.stream_id;
        observed.headers.emplace_back(std::string(reinterpret_cast<char const*>(name), name_size),
                                      std::string(reinterpret_cast<char const*>(value), value_size));
        return 0;
    } catch (...) { observed.failed = true; return -1; }
}

struct BoundedObserved {
    http2::HeaderBlock block{4, 128};
    std::vector<std::int32_t> completed;
    std::vector<http2::Header> last;
    unsigned rejected = 0;
};

auto begin_bounded(h2::nghttp2_session*, h2::nghttp2_frame const* frame, void* data) noexcept -> int {
    static_cast<BoundedObserved*>(data)->block.begin(frame->hd.stream_id);
    return 0;
}
auto header_bounded(h2::nghttp2_session*, h2::nghttp2_frame const* frame,
                    std::uint8_t const* name, std::size_t name_size,
                    std::uint8_t const* value, std::size_t value_size,
                    std::uint8_t, void* data) noexcept -> int {
    auto& observed = *static_cast<BoundedObserved*>(data);
    auto result = observed.block.add(frame->hd.stream_id,
        {reinterpret_cast<char const*>(name), name_size},
        {reinterpret_cast<char const*>(value), value_size});
    if (result == http2::HeaderResult::accepted) return 0;
    observed.block.discard();
    if (result == http2::HeaderResult::limit_exceeded) {
        ++observed.rejected;
        return h2::NGHTTP2_ERR_TEMPORAL_CALLBACK_FAILURE;
    }
    return h2::NGHTTP2_ERR_CALLBACK_FAILURE;
}
auto frame_bounded(h2::nghttp2_session*, h2::nghttp2_frame const* frame, void* data) noexcept -> int {
    if (frame->hd.type != h2::NGHTTP2_HEADERS) return 0;
    auto& observed = *static_cast<BoundedObserved*>(data);
    try {
        if (observed.block.stream() != frame->hd.stream_id) return h2::NGHTTP2_ERR_CALLBACK_FAILURE;
        auto const* fields = observed.block.fields().data();
        auto const charge = observed.block.memory_charge();
        if (observed.block.release_to(observed.last) != charge || observed.last.data() != fields ||
            observed.block.memory_charge() || observed.block.stream()) return h2::NGHTTP2_ERR_CALLBACK_FAILURE;
        observed.completed.push_back(frame->hd.stream_id);
        return 0;
    } catch (...) { return h2::NGHTTP2_ERR_CALLBACK_FAILURE; }
}

struct ClosedStream { std::int32_t id = 0; std::uint32_t error = 0; };
auto closed_stream(h2::nghttp2_session*, std::int32_t id, std::uint32_t error, void* data) noexcept -> int {
    *static_cast<ClosedStream*>(data) = {id, error};
    return 0;
}

auto nv(std::string_view name, std::string_view value) -> h2::nghttp2_nv {
    return {reinterpret_cast<std::uint8_t*>(const_cast<char*>(name.data())),
            reinterpret_cast<std::uint8_t*>(const_cast<char*>(value.data())),
            name.size(), value.size(), 0};
}

auto pump(h2::nghttp2_session* from, h2::nghttp2_session* to) -> std::expected<std::size_t, int> {
    std::size_t total = 0;
    for (unsigned round = 0; round != 32; ++round) {
        auto const* data = static_cast<std::uint8_t const*>(nullptr);
        auto length = h2::nghttp2_session_mem_send2(from, &data);
        if (length < 0) return std::unexpected(static_cast<int>(length));
        if (length == 0) return total;
        // Deliberately fragment input; data remains valid until the next send.
        for (std::size_t offset = 0; offset < static_cast<std::size_t>(length); ++offset) {
            auto consumed = h2::nghttp2_session_mem_recv2(to, data + offset, 1);
            if (consumed != 1) return std::unexpected(static_cast<int>(consumed));
        }
        total += static_cast<std::size_t>(length);
    }
    return std::unexpected(-1);
}

auto bounded_test() -> bool {
    using namespace http2;
    HeaderBlock block{2, 3};
    block.begin(1);
    if (block.add(1, "a", "bc") != HeaderResult::accepted ||
        block.add(1, "", "x") != HeaderResult::limit_exceeded ||
        block.add(3, "", "") != HeaderResult::invalid_state) return false;
    block.begin(3);
    if (block.add(3, "", "") != HeaderResult::accepted ||
        block.add(3, "", "") != HeaderResult::accepted ||
        block.add(3, "", "") != HeaderResult::limit_exceeded) return false;
    block.discard();
    if (block.stream() != 0 || !block.fields().empty()) return false;

    h2::nghttp2_session_callbacks* callbacks = nullptr;
    if (h2::nghttp2_session_callbacks_new(&callbacks) != 0) return false;
    h2::nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, begin_bounded);
    h2::nghttp2_session_callbacks_set_on_header_callback(callbacks, header_bounded);
    h2::nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, frame_bounded);
    BoundedObserved observed;
    ClosedStream closed;
    h2::nghttp2_session_callbacks* client_callbacks = nullptr;
    if (h2::nghttp2_session_callbacks_new(&client_callbacks) != 0) {
        h2::nghttp2_session_callbacks_del(callbacks); return false;
    }
    h2::nghttp2_session_callbacks_set_on_stream_close_callback(client_callbacks, closed_stream);
    h2::nghttp2_session *client = nullptr, *server = nullptr;
    auto error = h2::nghttp2_session_client_new(&client, client_callbacks, &closed);
    h2::nghttp2_session_callbacks_del(client_callbacks);
    if (error == 0) error = h2::nghttp2_session_server_new(&server, callbacks, &observed);
    h2::nghttp2_session_callbacks_del(callbacks);
    if (error != 0) { if (client) h2::nghttp2_session_del(client); return false; }
    auto cleanup = [&] { h2::nghttp2_session_del(client); h2::nghttp2_session_del(server); };
    std::array large{nv(":method", "GET"), nv(":scheme", "https"),
                     nv(":authority", "example.test"), nv(":path", "/"), nv("extra", "value")};
    std::array good{nv(":method", "GET"), nv(":scheme", "https"),
                    nv(":authority", "example.test"), nv(":path", "/ok")};
    auto first = h2::nghttp2_submit_request2(client, nullptr, large.data(), large.size(), nullptr, nullptr);
    auto second = h2::nghttp2_submit_request2(client, nullptr, good.data(), good.size(), nullptr, nullptr);
    bool ok = h2::nghttp2_submit_settings(client, 0, nullptr, 0) == 0 &&
              h2::nghttp2_submit_settings(server, 0, nullptr, 0) == 0 &&
              first > 0 && second > first && pump(client, server).has_value() &&
              pump(server, client).has_value() && observed.rejected == 1 &&
              observed.completed == std::vector<std::int32_t>{second} &&
              observed.last.size() == 4 && observed.last.back() == Header{":path", "/ok"} &&
              observed.block.stream() == 0 && closed.id == first && closed.error == h2::NGHTTP2_INTERNAL_ERROR;
    cleanup();
    return ok;
}

auto header_budget() -> bool {
    auto transfer = [](auto& sender, auto& receiver) {
        std::array<std::uint8_t, 127> buffer{};
        for (;;) {
            auto size = sender.output(buffer);
            if (!size) return false;
            if (!*size) return true;
            if (receiver.receive(std::span(buffer).first(*size)) != *size) return false;
        }
    };
    http2::ClientLimits limits;
    limits.header_bytes = 512;
    auto client = http2::Client::create(limits);
    auto server = http2::ServerStreams::create();
    if (!client || !server) return false;
    using http2::FieldView;
    std::array request{FieldView{":method","GET"}, FieldView{":scheme","https"},
                       FieldView{":authority","example.test"}, FieldView{":path","/"}};
    // :status 200 costs 42 bytes, the x field costs 33 plus its value.
    for (auto length : {438u, 437u}) {
        auto ticket = (*client)->submit(request);
        if (!ticket || !transfer(**client, **server)) return false;
        auto incoming = (*server)->accept();
        if (!incoming) return false;
        auto received = (*server)->inspect(*incoming);
        if (!received || received->headers.size()!=request.size() ||
            received->headers.back()!=http2::Header{":path","/"}) return false;
        std::string value(length, 'a');
        std::array response{FieldView{":status","200"}, FieldView{"x",value}};
        if (!(*server)->respond(*incoming, response, true) ||
            !transfer(**server, **client) || !transfer(**client, **server)) return false;
        auto result = (*client)->response(*ticket);
        if (!result || (*client)->failure() || (*server)->failure()) return false;
        if (length == 438) {
            if (!result->failure || result->failure->error != http2::ClientError::reset) return false;
        } else if (result->failure || result->status != 200 || !result->remote_end ||
                   result->headers.size()!=2 || result->headers.back().value!=value) return false;
        (*server)->release(*incoming);
        if (!(*client)->release(*ticket).value_or(false)) return false;
    }
    return true;
}

auto header_lifetime(bool cancel) -> bool {
    using http2::FieldView;
    http2::ClientLimits limits;
    auto budget = std::make_shared<memory::Budget>(limits.shared_bytes);
    auto created = http2::Client::create(limits, budget);
    if (!created) return false;
    auto& client = **created;
    auto logical = [&] { return client.memory_charge() - client.library_used(); };
    auto const base = logical();
    std::array request{FieldView{":method","POST"}, FieldView{":scheme","https"},
                       FieldView{":authority","example.test"}, FieldView{":path","/"}};
    auto ticket = client.submit(request, {{}, !cancel});
    if (!ticket || ticket->id != 1) return false;
    std::array<std::uint8_t, 256> out;
    for (;;) {
        auto n = client.output(out);
        if (!n) return false;
        if (!*n) break;
    }
    auto const admitted = logical();
    auto receive = [&](std::span<std::uint8_t const> frame) { return client.receive(frame) == frame.size(); };
    // SETTINGS, an informational 103, then an indexed :status 200 without END_HEADERS.
    constexpr std::array<std::uint8_t, 9> settings{0,0,0,4,0,0,0,0,0};
    constexpr std::array<std::uint8_t, 14> hints{0,0,5,1,4,0,0,0,1, 8,3,'1','0','3'};
    constexpr std::array<std::uint8_t, 10> headers{0,0,1,1,0,0,0,0,1, 0x88};
    if (!receive(settings) || !receive(hints) || logical()!=admitted || !receive(headers)) return false;
    auto const with_headers = admitted + sizeof(http2::Header) + 10;
    if (logical()!=with_headers) return false;
    if (cancel) {
        std::array<std::uint8_t, 23> borrowed{};
        if (!client.provide(*ticket, {borrowed,false}).value_or(false) ||
            logical()!=with_headers+borrowed.size()) return false;
        client.cancel();
        auto result = client.response(*ticket);
        if (!result || !result->closed || !result->body_released || !result->failure ||
            result->failure->error!=http2::ClientError::canceled || logical()!=admitted) return false;
    } else {
        // The last CONTINUATION has no fields. There is no room for a second copy.
        constexpr std::array<std::uint8_t, 9> finish{0,0,0,9,4,0,0,0,1};
        auto rest = memory::Budget::reserve(budget, budget->limit()-budget->used());
        if (!rest || !receive(finish) || logical()!=with_headers) return false;
        rest.reset();
        auto result = client.response(*ticket);
        if (!result || result->failure || result->status!=200 || result->headers.size()!=1) return false;
        auto const* stored = result->headers.data();
        constexpr std::array<std::uint8_t, 14> trailers{0,0,5,1,5,0,0,0,1, 0,1,'x',1,'v'};
        if (!receive(trailers)) return false;
        result = client.response(*ticket);
        if (!result || result->failure || !result->remote_end || result->headers.data()!=stored ||
            result->trailers.size()!=1 || result->trailers[0]!=http2::Header{"x","v"} ||
            logical()!=with_headers+sizeof(http2::Header)+2) return false;
    }
    return client.release(*ticket).value_or(false) && logical()==base;
}

auto advertised_limits() -> bool {
    auto check = [](auto& sender, h2::nghttp2_session* peer, std::uint32_t expected) {
        std::array<std::uint8_t, 17> fragment{};
        for (;;) {
            auto size = sender.output(fragment);
            if (!size) return false;
            if (!*size) break;
            if (h2::nghttp2_session_mem_recv2(peer, fragment.data(), *size) != static_cast<h2::nghttp2_ssize>(*size))
                return false;
        }
        return h2::nghttp2_session_get_remote_settings(peer, h2::NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE) == expected;
    };
    http2::ClientLimits limits;
    limits.header_bytes = 513;
    auto client = http2::Client::create(limits);
    limits.header_bytes = 2049;
    auto server = http2::ServerStreams::create(limits);
    if (!client || !server) return false;
    h2::nghttp2_session_callbacks* callbacks = nullptr;
    if (h2::nghttp2_session_callbacks_new(&callbacks)) return false;
    h2::nghttp2_session *rx_client = nullptr, *rx_server = nullptr;
    bool ok = !h2::nghttp2_session_client_new(&rx_client, callbacks, nullptr) &&
              !h2::nghttp2_session_server_new(&rx_server, callbacks, nullptr) &&
              check(**client, rx_server, 513) && check(**server, rx_client, 2049) &&
              h2::nghttp2_session_get_remote_settings(rx_server, h2::NGHTTP2_SETTINGS_ENABLE_PUSH) == 0;
    if (rx_client) h2::nghttp2_session_del(rx_client);
    if (rx_server) h2::nghttp2_session_del(rx_server);
    h2::nghttp2_session_callbacks_del(callbacks);
    return ok;
}

auto deferred_ring() -> bool {
    reject_array_allocation=true;
    http2::detail::ClientStream stream(5, {});
    auto& ring=stream.input;
    if (stream.charge()!=5 || !ring.peek().empty() || !ring.append({}) || !ring.consume(0)) return false;
    std::array<std::uint8_t,4> first{1,2,3,4};
    std::array<std::uint8_t,3> second{5,6,7};
    auto failed=ring.append(first);
    reject_array_allocation=false;
    if (failed || failed.error()!=http2::ClientError::allocation || ring.size() || stream.charge()!=5) return false;
    if (!ring.append(first) || !ring.consume(2)) return false;
    auto held=ring.peek();
    if (!ring.append(second) || held.data()!=ring.peek().data() || held.size()!=2 || held[0]!=3) return false;
    auto overflow=ring.append(first);
    if (overflow || overflow.error()!=http2::ClientError::limit || ring.size()!=5) return false;
    if (!std::ranges::equal(ring.peek(),std::array{3,4,5}) || !ring.consume(3)) return false;
    if (!std::ranges::equal(ring.peek(),std::array{6,7})) return false;
    stream.finish_input();
    if (!ring.allocated() || !std::ranges::equal(ring.peek(),std::array{6,7})) return false;
    stream.consume_input(1);
    if (!ring.allocated() || ring.peek().front()!=7) return false;
    stream.consume_input(1);
    if (ring.allocated() || !ring.peek().empty() || stream.charge()!=5) return false;
    http2::detail::ClientStream late_end(5, {});
    if (!late_end.input.append(first)) return false;
    late_end.consume_input(first.size());
    if (!late_end.input.allocated()) return false;
    late_end.finish_input();
    return !late_end.input.allocated() && late_end.charge()==5;
}

namespace {
    struct WaitLower {
        unsigned cancellations=0;
        auto cancel() noexcept -> void { ++cancellations; }
    };
    using WaitDriver=http2::detail::Driver<WaitLower,http2::Client,http2::detail::ClientDriverPolicy>;
    using Deadline=http2::detail::DriverDeadline;
    using Clock=http2::detail::DriverClock;

    auto listen(WaitDriver& driver, Deadline until, std::optional<bool>& result) -> capy::task<> {
        result=co_await driver.wait_change(until);
    }

    auto wait_lifecycle() -> bool {
        auto client=http2::Client::create();
        if (!client) return false;
        WaitLower lower;
        WaitDriver driver(lower,std::move(*client));
        auto io=corosio::make_io_context(false);
        std::optional<bool> plain,timed,expired,canceled;
        std::stop_source stop;
        auto const later=Clock::now()+std::chrono::minutes(1);
        // An already published edge must not wake a newly registered waiter.
        driver.changed().set();
        capy::run_async(io.get_executor())(listen(driver,{},plain));
        capy::run_async(io.get_executor())(listen(driver,later,timed));
        capy::run_async(io.get_executor())(listen(driver,Clock::now(),expired));
        capy::run_async(io.get_executor(),stop.get_token())(listen(driver,later,canceled));
        io.poll();
        if (plain || timed || expired!=false || canceled || driver.failure()) return false;
        stop.request_stop();
        io.poll();
        if (plain || timed || canceled!=false || driver.failure() || lower.cancellations) return false;
        driver.changed().set();
        io.poll();
        if (plain!=true || timed!=true || driver.failure()) return false;
        // A connection-owned deadline fails the transport exactly once, even
        // if another direction observes the same failure during teardown.
        bool done=false;
        auto timeout=[&]() -> capy::task<> {
            if (co_await driver.wait(driver.changed(),Clock::now())) co_return;
            if (co_await driver.wait_change()) co_return;
            done=true;
        };
        io.restart();
        capy::run_async(io.get_executor())(timeout());
        io.poll();
        driver.stop({http2::ClientError::transport});
        return done && lower.cancellations==1 && driver.failure() &&
            driver.failure()->error==http2::ClientError::timeout;
    }
}

int main() {
    if (!header_lifetime(false) || !header_lifetime(true)) return 12;
    if (!wait_lifecycle()) return 11;
    if (!deferred_ring()) return 10;
    if (!advertised_limits()) return 8;
    if (!header_budget()) return 9;
    h2::nghttp2_session_callbacks* callbacks = nullptr;
    if (h2::nghttp2_session_callbacks_new(&callbacks) != 0) return 1;
    h2::nghttp2_session_callbacks_set_on_header_callback(callbacks, header_callback);
    Observed client_observed, server_observed;
    h2::nghttp2_session *client = nullptr, *server = nullptr;
    auto error = h2::nghttp2_session_client_new(&client, callbacks, &client_observed);
    if (error == 0) error = h2::nghttp2_session_server_new(&server, callbacks, &server_observed);
    h2::nghttp2_session_callbacks_del(callbacks);
    if (error != 0 || !client || !server) return 2;
    auto cleanup = [&] { h2::nghttp2_session_del(client); h2::nghttp2_session_del(server); };
    if (h2::nghttp2_submit_settings(client, 0, nullptr, 0) != 0 ||
        h2::nghttp2_submit_settings(server, 0, nullptr, 0) != 0) { cleanup(); return 3; }
    std::array request{nv(":method", "GET"), nv(":scheme", "https"),
                       nv(":authority", "example.test"), nv(":path", "/probe")};
    auto stream = h2::nghttp2_submit_request2(client, nullptr, request.data(), request.size(), nullptr, nullptr);
    if (stream <= 0) { cleanup(); return 4; }
    if (!pump(client, server) || !pump(server, client) || server_observed.failed ||
        server_observed.stream != stream || server_observed.headers.size() != 4 ||
        server_observed.headers[3] != std::pair<std::string, std::string>{":path", "/probe"}) { cleanup(); return 5; }
    std::array response{nv(":status", "204")};
    if (h2::nghttp2_submit_response2(server, stream, response.data(), response.size(), nullptr) != 0 ||
        !pump(server, client) || client_observed.failed || client_observed.stream != stream ||
        client_observed.headers != std::vector<std::pair<std::string, std::string>>{{":status", "204"}}) { cleanup(); return 6; }
    cleanup();
    if (!bounded_test()) return 7;
    std::println("nghttp2 fragmented memory request, response, and bounded headers passed");
}
