module;
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

module cli.tun_event_wait;
import std;
import capy;
import corosio;

namespace cli::tun_enabled {
    TunEventWait::~TunEventWait() { stop(); }

    auto TunEventWait::start(corosio::io_context& io, int, int, void* read_wait_handle) -> void {
        if (state_ || io_) stop();
        auto st = std::make_shared<SharedState>();
        st->io = &io;
        st->wake->attach_if_open(io);
        {
            std::lock_guard lock(state_mu_);
            io_ = &io;
            state_ = st;
        }
        if (!read_wait_handle) return;
        arm_ev_ = ::CreateEventW(nullptr, FALSE, FALSE, nullptr);
        stop_ev_ = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
        if (!arm_ev_ || !stop_ev_) {
            if (arm_ev_) { ::CloseHandle(static_cast<HANDLE>(arm_ev_)); arm_ev_ = nullptr; }
            if (stop_ev_) { ::CloseHandle(static_cast<HANDLE>(stop_ev_)); stop_ev_ = nullptr; }
            return;
        }
        try {
            rx_thread_ = std::thread([st = std::move(st), read_ev = read_wait_handle, arm_ev = arm_ev_, stop_ev = stop_ev_] {
                HANDLE arm_wait[2]{static_cast<HANDLE>(stop_ev), static_cast<HANDLE>(arm_ev)};
                HANDLE rx_wait[2]{static_cast<HANDLE>(stop_ev), static_cast<HANDLE>(read_ev)};
                for (;;) {
                    if (::WaitForMultipleObjects(2, arm_wait, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) break;
                    if (::WaitForMultipleObjects(2, rx_wait, FALSE, INFINITE) != WAIT_OBJECT_0 + 1) break;
                    if (st->stopped.load(std::memory_order_acquire)) break;
                    (void)st->wake->notify();
                }
            });
        } catch (...) {
            ::CloseHandle(static_cast<HANDLE>(arm_ev_)); arm_ev_ = nullptr;
            ::CloseHandle(static_cast<HANDLE>(stop_ev_)); stop_ev_ = nullptr;
        }
    }

    auto TunEventWait::notify_async() const noexcept -> void {
        std::shared_ptr<SharedState> st;
        {
            std::lock_guard lock(state_mu_);
            st = state_;
        }
        if (st && !st->stopped.load(std::memory_order_acquire))
            (void)st->wake->notify();
    }

    auto TunEventWait::wake_local() noexcept -> void {
        if (state_ && !state_->stopped.load(std::memory_order_acquire) && io_)
            io_->stop();
    }

    auto TunEventWait::drain_wake() noexcept -> void {
        if (state_) state_->wake->event().clear();
    }

    auto TunEventWait::arm(bool) -> void {
        if (!state_ || state_->stopped.load(std::memory_order_acquire) || !io_) return;
        if (!state_->in_flight) {
            state_->in_flight = true;
            auto st = state_;
            auto wait_once = [](std::shared_ptr<SharedState> s) -> capy::task<> {
                auto [ec] = co_await s->wake->event().wait();
                if (!ec && !s->stopped.load(std::memory_order_acquire) && s->io)
                    s->io->stop();
            };
            auto finish = [st]() noexcept { st->in_flight = false; };
            try {
                capy::run_async(io_->get_executor(),
                    [finish]() noexcept { finish(); },
                    [finish](std::exception_ptr) noexcept { finish(); })(wait_once(st));
            } catch (...) { state_->in_flight = false; }
        }
        if (arm_ev_) (void)::SetEvent(static_cast<HANDLE>(arm_ev_));
    }

    auto TunEventWait::stop() noexcept -> void {
        std::shared_ptr<SharedState> st;
        {
            std::lock_guard lock(state_mu_);
            st = std::move(state_);
        }
        if (st) {
            st->stopped.store(true, std::memory_order_release);
            st->wake->notify_and_close();
        }
        if (stop_ev_) (void)::SetEvent(static_cast<HANDLE>(stop_ev_));
        if (rx_thread_.joinable()) rx_thread_.join();
        if (arm_ev_) { ::CloseHandle(static_cast<HANDLE>(arm_ev_)); arm_ev_ = nullptr; }
        if (stop_ev_) { ::CloseHandle(static_cast<HANDLE>(stop_ev_)); stop_ev_ = nullptr; }
        if (st && io_) {
            auto const deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
            while (st->in_flight && std::chrono::steady_clock::now() < deadline) {
                io_->restart();
                if (!io_->poll()) (void)io_->run_for(std::chrono::milliseconds(5));
            }
            st->io = nullptr;
        }
        io_ = nullptr;
    }
}
