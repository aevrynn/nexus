export module tuic.stream;
import std;
import tuic.application;
import capy;
import corosio;

export namespace tuic {
    template<class App, class Driver>
    class TcpStream {
        App& app_;
        Driver& driver_;
        StreamHandle handle_;
        capy::async_mutex write_lock_;
        bool canceled_ = false;
        bool output_closed_ = false;
        using Deadline = std::optional<std::chrono::steady_clock::time_point>;

        auto wait_changed(Deadline deadline) -> capy::task<bool> {
            driver_.changed().clear();
            auto op = driver_.changed().wait();
            auto [werr] = deadline ? co_await corosio::timeout(std::move(op), *deadline) : co_await std::move(op);
            co_return !werr;
        }
    public:
        TcpStream(App& app, Driver& driver, StreamHandle handle) noexcept
            : app_(app), driver_(driver), handle_(handle) {}
        // Application mutations signal the driver through Hooks::changed().
        ~TcpStream() { app_.release_stream(handle_); }
        TcpStream(TcpStream const&) = delete;
        auto operator=(TcpStream const&) -> TcpStream& = delete;

        auto cancel() noexcept -> void { canceled_ = true; driver_.notify(); }

        auto send(std::span<std::uint8_t const> data, Deadline deadline = std::nullopt) -> capy::task<bool> {
            auto [ec, guard] = co_await write_lock_.scoped_lock();
            if (ec || canceled_ || output_closed_) co_return false;
            std::size_t off = 0;
            while (off < data.size()) {
                if (canceled_ || output_closed_ || app_.stopping() || app_.stream_failed(handle_) || !driver_.running()) co_return false;
                auto const avail = app_.writable_bytes(handle_);
                if (avail > 0) {
                    auto const chunk = std::min(data.size() - off, avail);
                    if (!app_.send_stream(handle_, data.subspan(off, chunk))) co_return false;
                    off += chunk;
                    continue;
                }
                if (!co_await wait_changed(deadline)) co_return false;
            }
            co_return true;
        }

        auto read(std::span<std::uint8_t> out, Deadline deadline = std::nullopt) -> capy::task<std::expected<std::size_t, std::string>> {
            for (;;) {
                if (canceled_) co_return std::unexpected("TUIC stream canceled");
                auto n = app_.read_stream(handle_, out);
                if (!n) co_return std::unexpected("TUIC stream reset");
                if (*n > 0) co_return *n;
                if (app_.stream_eof(handle_)) co_return std::size_t{0};
                if (app_.stream_failed(handle_) || app_.stopping() || !driver_.running())
                    co_return std::unexpected("TUIC stream closed");
                if (!co_await wait_changed(deadline)) co_return std::unexpected("TUIC stream read timeout");
            }
        }

        auto close_output() -> capy::task<bool> {
            auto [ec, guard] = co_await write_lock_.scoped_lock();
            if (ec || canceled_) co_return false;
            if (!app_.close_stream_write(handle_)) co_return false;
            output_closed_ = true;
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(300);
            while (!app_.stream_fin_flushed(handle_)) {
                if (canceled_ || app_.stopping() || app_.stream_failed(handle_) || !driver_.running()) co_return false;
                driver_.changed().clear();
                auto [werr] = co_await corosio::timeout(driver_.changed().wait(), deadline);
                if (werr) co_return false;
            }
            co_return true;
        }
    };
}
