module relay:http_h3_stream_io;
import std;
import capy;
import corosio;
import http2.headers;
import nghttp3;
import ngtcp2;
import :http_buffers;

namespace relay::http_stream {
    using H3Clock = std::chrono::steady_clock;
    using H3Deadline = std::optional<H3Clock::time_point>;
    inline constexpr std::size_t kH3Window = 128 * 1024;

    struct H3ByteStream {
        LazyInputRing input{kH3Window};
        std::vector<http2::Header> headers;
        WriteBuffer output;
        std::size_t header_bytes = 0, acked = 0;
        bool accepted = false, complete = false, failed = false, closed = false, retired = false, abort = false;
        bool remote_end = false, fin_requested = false, fin_written = false, supplied = false, credited = false;
    };

    inline auto h3_nv(std::string_view name, std::string_view value) noexcept -> nghttp3::nghttp3_nv {
        auto sensitive = [&](std::string_view lower) {
            return name.size() == lower.size() && std::ranges::equal(name, lower, {}, [](char c) {
                return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
            });
        };
        auto flags = sensitive("authorization") || sensitive("proxy-authorization") ||
                     sensitive("cookie") || sensitive("set-cookie")
            ? nghttp3::nv_flag_never_index : nghttp3::nv_flag_none;
        return {reinterpret_cast<std::uint8_t const*>(name.data()),
                reinterpret_cast<std::uint8_t const*>(value.data()),
                name.size(), value.size(), static_cast<std::uint8_t>(flags)};
    }

    template<class Bundle, class Driver>
    auto wait_h3_stream_change(Bundle& bundle, Driver& driver, H3Deadline deadline) -> capy::task<bool> {
        if (bundle.hooks.dead) co_return false;
        auto& event = driver.changed();
        event.clear();
        auto [error] = deadline ? co_await corosio::timeout(event.wait(), *deadline) : co_await event.wait();
        co_return !error && !bundle.hooks.dead;
    }

    template<class Bundle, class Driver>
    auto respond_h3_stream(Bundle& bundle, Driver& driver, std::int64_t id,
                           std::span<nghttp3::nghttp3_nv const> fields, bool body) -> bool {
        auto* stream = bundle.hooks.find(id);
        if (!stream || stream->failed || stream->closed || stream->retired) return false;
        if (bundle.app.h3().response(id, fields, body)) {
            if (bundle.app.h3().terminal_error()) {
                bundle.app.request_stop();
                driver.notify();
            }
            return false;
        }
        if (auto* current = bundle.hooks.find(id)) current->fin_requested = !body;
        driver.notify();
        return true;
    }

    template<class Bundle, class Driver>
    auto abort_h3_native_stream(Bundle& bundle, Driver& driver, std::int64_t id) noexcept -> void {
        auto& transport = bundle.session.transport();
        if (transport.active())
            (void)ngtcp2::ngtcp2_conn_shutdown_stream(transport.native(), 0, id, nghttp3::h3_request_cancelled);
        driver.notify();
    }

    template<class Bundle, class Driver>
    auto retire_h3_stream(Bundle& bundle, Driver& driver, std::int64_t id) noexcept -> void {
        auto* stream = bundle.hooks.find(id);
        if (!stream || stream->retired) return;
        bundle.app.discard_body(stream->input.size());
        stream->input.discard();
        if constexpr (requires { stream->is_datagram; bundle.hooks.tx_dgrams; }) {
            if (stream->is_datagram)
                std::erase_if(bundle.hooks.tx_dgrams, [id](auto const& packet) { return packet.stream == id; });
        }
        if (stream->closed) {
            bundle.hooks.streams.erase(id);
            if constexpr (std::remove_cvref_t<decltype(bundle.hooks)>::is_server)
                if ((id & 3) == 0) bundle.app.extend_client_streams();
        } else {
            stream->retired = true;
            if (!stream->remote_end || !stream->fin_written) {
                bundle.hooks.fail(*stream);
                if (!bundle.app.stopping() && bundle.app.flush_pending()) bundle.app.request_stop();
            }
        }
        driver.notify();
    }
}
