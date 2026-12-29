module;
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

module cli.local_control;
import std;
#if defined(MCPP_FEATURE_MANAGEMENT) && !defined(MCPP_FEATURE_RUNTIME_ONLY)
import cli.commands;
import cli.control_probe_batch;
import capy;
import corosio;
#endif
import cli.control_types;
import platform.os_fs;

namespace cli {
    namespace {
        constexpr std::size_t kPipeSlots = 4;

        auto to_handle(std::uintptr_t raw) noexcept -> HANDLE {
            return reinterpret_cast<HANDLE>(raw);
        }

        auto from_handle(HANDLE h) noexcept -> std::uintptr_t {
            return reinterpret_cast<std::uintptr_t>(h);
        }

        auto valid_handle(std::uintptr_t raw) noexcept -> bool {
            HANDLE h = to_handle(raw);
            return h != INVALID_HANDLE_VALUE && h != nullptr;
        }

        auto close_handle(std::uintptr_t& raw) noexcept -> void {
            if (valid_handle(raw)) {
                ::CloseHandle(to_handle(raw));
            }
            raw = from_handle(INVALID_HANDLE_VALUE);
        }

        auto to_wide(std::string_view utf8) -> std::wstring {
            if (utf8.empty()) return {};
            int const len = ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), nullptr, 0);
            std::wstring out(static_cast<std::size_t>(std::max(len, 0)), L'\0');
            if (len > 0) ::MultiByteToWideChar(CP_UTF8, 0, utf8.data(), static_cast<int>(utf8.size()), out.data(), len);
            return out;
        }

        auto create_owner_pipe(std::wstring const& pipe_name, bool first_instance) -> std::uintptr_t {
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (!::ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;;GA;;;OW)", SDDL_REVISION_1, &sd, nullptr))
                return from_handle(INVALID_HANDLE_VALUE);
            SECURITY_ATTRIBUTES sa{sizeof(SECURITY_ATTRIBUTES), sd, FALSE};
            DWORD const open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first_instance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
            HANDLE const raw = ::CreateNamedPipeW(
                pipe_name.c_str(), open_mode,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                static_cast<DWORD>(kPipeSlots), static_cast<DWORD>(kAsyncPipeMaxReply),
                static_cast<DWORD>(kAsyncPipeMaxRequest), 0, &sa);
            ::LocalFree(sd);
            return from_handle(raw);
        }

        template <class SlotArray>
        struct WinPipeOpsView {
            SlotArray& slots;

            static auto ol_ptr(auto& s) noexcept -> OVERLAPPED* {
                static_assert(sizeof(OVERLAPPED) <= sizeof(s.overlapped));
                static_assert(alignof(OVERLAPPED) <= alignof(decltype(s.overlapped)));
                return reinterpret_cast<OVERLAPPED*>(s.overlapped.data());
            }

            static auto ol_cptr(auto const& s) noexcept -> OVERLAPPED const* {
                return reinterpret_cast<OVERLAPPED const*>(s.overlapped.data());
            }

            static auto classify_error(DWORD err, DWORD transferred) noexcept -> AsyncPipeIoResult {
                if (err == ERROR_IO_PENDING || err == ERROR_IO_INCOMPLETE) return {AsyncPipeIoStatus::pending, 0};
                if (err == ERROR_MORE_DATA) return {AsyncPipeIoStatus::more_data, static_cast<std::size_t>(transferred)};
                if (err == ERROR_BROKEN_PIPE || err == ERROR_PIPE_NOT_CONNECTED || err == ERROR_NO_DATA)
                    return {AsyncPipeIoStatus::broken, 0};
                return {AsyncPipeIoStatus::failed, 0};
            }

            auto prepare(auto& s) noexcept -> void {
                HANDLE const ev = to_handle(s.event);
                ::ResetEvent(ev);
                auto* ol = ol_ptr(s);
                *ol = OVERLAPPED{};
                ol->hEvent = ev;
            }

            auto start_connect(std::size_t idx) noexcept -> AsyncPipeIoStatus {
                auto& s = slots[idx];
                HANDLE const pipe = to_handle(s.pipe);
                for (int attempt = 0; attempt < 2; ++attempt) {
                    prepare(s);
                    if (::ConnectNamedPipe(pipe, ol_ptr(s))) return AsyncPipeIoStatus::completed;
                    DWORD const err = ::GetLastError();
                    if (err == ERROR_PIPE_CONNECTED) return AsyncPipeIoStatus::completed;
                    if (err == ERROR_IO_PENDING) return AsyncPipeIoStatus::pending;
                    if (err == ERROR_NO_DATA && attempt == 0) {
                        (void)::DisconnectNamedPipe(pipe);
                        continue;
                    }
                    return AsyncPipeIoStatus::failed;
                }
                return AsyncPipeIoStatus::failed;
            }

            auto start_read(std::size_t idx, std::span<char> buf) noexcept -> AsyncPipeIoResult {
                auto& s = slots[idx];
                prepare(s);
                DWORD got = 0;
                if (::ReadFile(to_handle(s.pipe), buf.data(), static_cast<DWORD>(buf.size()), &got, ol_ptr(s)))
                    return {AsyncPipeIoStatus::completed, static_cast<std::size_t>(got)};
                return classify_error(::GetLastError(), got);
            }

            auto start_write(std::size_t idx, std::span<char const> buf) noexcept -> AsyncPipeIoResult {
                auto& s = slots[idx];
                prepare(s);
                DWORD wrote = 0;
                if (::WriteFile(to_handle(s.pipe), buf.data(), static_cast<DWORD>(buf.size()), &wrote, ol_ptr(s)))
                    return {AsyncPipeIoStatus::completed, static_cast<std::size_t>(wrote)};
                return classify_error(::GetLastError(), wrote);
            }

            auto start_drain(std::size_t idx, char& sink) noexcept -> AsyncPipeIoResult {
                return start_read(idx, std::span<char>(&sink, 1));
            }

            auto poll_io(std::size_t idx) noexcept -> AsyncPipeIoResult {
                auto& s = slots[idx];
                DWORD transferred = 0;
                if (::GetOverlappedResult(to_handle(s.pipe), ol_ptr(s), &transferred, FALSE))
                    return {AsyncPipeIoStatus::completed, static_cast<std::size_t>(transferred)};
                return classify_error(::GetLastError(), transferred);
            }

            [[nodiscard]] auto has_ready_io(std::size_t idx) const noexcept -> bool {
                return HasOverlappedIoCompleted(ol_cptr(slots[idx]));
            }

            auto cancel_io(std::size_t idx) noexcept -> void {
                auto& s = slots[idx];
                if (valid_handle(s.pipe)) (void)::CancelIoEx(to_handle(s.pipe), ol_ptr(s));
            }

            auto disconnect(std::size_t idx) noexcept -> void {
                auto& s = slots[idx];
                if (valid_handle(s.pipe)) (void)::DisconnectNamedPipe(to_handle(s.pipe));
            }
        };

#if defined(MCPP_FEATURE_MANAGEMENT) && !defined(MCPP_FEATURE_RUNTIME_ONLY)
        auto verify_pipe_server_owner(HANDLE pipe) -> bool {
            HANDLE tok = nullptr;
            if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tok)) return false;
            DWORD needed = 0;
            (void)::GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
            if (needed == 0 || needed > 4096) { ::CloseHandle(tok); return false; }
            std::vector<std::byte> user_buf(needed);
            bool tok_ok = ::GetTokenInformation(tok, TokenUser, user_buf.data(), needed, &needed) != FALSE;
            ::CloseHandle(tok);
            if (!tok_ok) return false;
            PSID cur_sid = reinterpret_cast<TOKEN_USER const*>(user_buf.data())->User.Sid;

            PSID owner_sid = nullptr;
            PSECURITY_DESCRIPTOR sd = nullptr;
            if (::GetSecurityInfo(pipe, SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION,
                    &owner_sid, nullptr, nullptr, nullptr, &sd) != ERROR_SUCCESS) {
                return false;
            }
            bool ok = false;
            if (owner_sid && ::IsValidSid(owner_sid)) {
                if (::EqualSid(owner_sid, cur_sid)) ok = true;
                else {
                    std::array<std::byte, SECURITY_MAX_SID_SIZE> sys_buf{}, adm_buf{};
                    DWORD sys_sz = static_cast<DWORD>(sys_buf.size()), adm_sz = static_cast<DWORD>(adm_buf.size());
                    if (::CreateWellKnownSid(WinLocalSystemSid, nullptr, sys_buf.data(), &sys_sz) &&
                        ::EqualSid(owner_sid, sys_buf.data())) ok = true;
                    else if (::CreateWellKnownSid(WinBuiltinAdministratorsSid, nullptr, adm_buf.data(), &adm_sz) &&
                        ::EqualSid(owner_sid, adm_buf.data())) ok = true;
                }
            }
            if (sd) ::LocalFree(sd);
            return ok;
        }

        auto send_pipe_once(corosio::io_context& io, std::string_view pipe_utf8, std::span<std::string const> tokens)
            -> capy::task<control_detail::ProbeReply> {
            using namespace std::chrono_literals;
            using Clock = std::chrono::steady_clock;
            auto deadline = Clock::now() + 3s;
            std::string req("NEXUS/1");
            for (std::size_t i = 0; i < tokens.size(); ++i) {
                if (tokens[i].empty() || req.size() + tokens[i].size() + 1 > kAsyncPipeMaxRequest)
                    co_return std::unexpected(std::pair{2, std::string("invalid control argument")});
                req += (i == 0 ? ' ' : '\0');
                req += tokens[i];
            }
            auto const wname = to_wide(pipe_utf8);
            HANDLE pipe = INVALID_HANDLE_VALUE;
            auto retry = 2ms;
            for (;;) {
                pipe = ::CreateFileW(wname.c_str(), GENERIC_READ | GENERIC_WRITE | READ_CONTROL, 0, nullptr, OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
                if (pipe != INVALID_HANDLE_VALUE) break;
                if (::GetLastError() != ERROR_PIPE_BUSY || Clock::now() >= deadline) break;
                auto [ec] = co_await corosio::delay(std::min(deadline, Clock::now() + retry));
                if (ec) break;
                retry = std::min(50ms, retry * 2);
            }
            if (pipe == INVALID_HANDLE_VALUE) {
                co_return std::unexpected(std::pair{1, std::string("open control named pipe failed")});
            }
            struct PipeGuard { HANDLE h; ~PipeGuard() { if (h != INVALID_HANDLE_VALUE) ::CloseHandle(h); } } guard{pipe};
            if (!verify_pipe_server_owner(pipe)) {
                co_return std::unexpected(std::pair{1, std::string("control named pipe owner verification failed")});
            }
            DWORD mode = PIPE_READMODE_MESSAGE;
            (void)::SetNamedPipeHandleState(pipe, &mode, nullptr, nullptr);
            corosio::win_object_handle event(io);
            HANDLE ev = ::CreateEventW(nullptr, TRUE, FALSE, nullptr);
            if (!ev) co_return std::unexpected(std::pair{1, std::string("create control pipe event failed")});
            if (auto ec = event.assign(from_handle(ev))) {
                ::CloseHandle(ev);
                co_return std::unexpected(std::pair{1, "register control pipe event: " + ec.message()});
            }
            OVERLAPPED ov{};
            ov.hEvent = ev;
            auto reply = std::make_unique_for_overwrite<char[]>(kAsyncPipeMaxReply);
            DWORD got = 0;
            BOOL ok = ::TransactNamedPipe(pipe, req.data(), static_cast<DWORD>(req.size()),
                reply.get(), static_cast<DWORD>(kAsyncPipeMaxReply), &got, &ov);
            if (!ok) {
                if (::GetLastError() != ERROR_IO_PENDING)
                    co_return std::unexpected(std::pair{1, std::string("call control named pipe failed")});
                // The operation owns addresses in this frame until completion, even after CancelIoEx.
                struct Pending {
                    HANDLE pipe;
                    OVERLAPPED& op;
                    ~Pending() {
                        if (HasOverlappedIoCompleted(&op)) return;
                        (void)::CancelIoEx(pipe, &op);
                        DWORD discarded;
                        (void)::GetOverlappedResult(pipe, &op, &discarded, TRUE);
                    }
                } pending{pipe, ov};
                auto [ec] = co_await corosio::timeout(event.wait(), deadline);
                if (ec) {
                    (void)::CancelIoEx(pipe, &ov);
                    if (!HasOverlappedIoCompleted(&ov)) (void)co_await event.wait();
                    co_return std::unexpected(std::pair{1, "wait for control named pipe: " + ec.message()});
                }
            }
            if (!::GetOverlappedResult(pipe, &ov, &got, FALSE))
                co_return std::unexpected(std::pair{1, std::string("call control named pipe failed")});
            std::string_view const wire(reply.get(), got);
            if (wire.starts_with("NEXUS/1 OK\n")) co_return std::string(wire.substr(11));
            if (wire.starts_with("NEXUS/1 ERROR\n")) co_return std::unexpected(std::pair{1, std::string(wire.substr(14))});
            co_return std::unexpected(std::pair{1, std::string("unsupported control reply")});
        }
#endif
    }

    LocalControl::LocalControl() noexcept = default;
    LocalControl::~LocalControl() { stop(); }

    auto LocalControl::start(std::string_view path, std::optional<std::uint32_t>) -> std::expected<void, std::string> {
        stop();
        auto norm = platform::normalize_windows_pipe_name(path);
        if (!norm) return std::unexpected("invalid Windows control pipe name");
        auto wide = to_wide(*norm);
        struct Rollback {
            LocalControl& self;
            bool committed = false;
            ~Rollback() { if (!committed) self.stop(); }
        } rollback{*this};
        pipe_utf8_ = std::move(*norm);
        instance_ = generate_control_instance_id(static_cast<std::uint64_t>(::GetCurrentProcessId()));
        pipe_wide_ = std::move(wide);
        engine_ = AsyncPipeEngine(kPipeSlots, std::chrono::milliseconds(2000));
        for (std::size_t i = 0; i < kPipeSlots; ++i) {
            slots_[i].pipe = create_owner_pipe(pipe_wide_, i == 0);
            if (!valid_handle(slots_[i].pipe)) return std::unexpected("create control named pipe failed");
            slots_[i].event = from_handle(::CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!valid_handle(slots_[i].event)) return std::unexpected("create pipe event failed");
        }
        WinPipeOpsView ops{slots_};
        if (!engine_.init(ops)) return std::unexpected("listen control named pipe failed");
        active_ = true;
        rollback.committed = true;
        return {};
    }

    auto LocalControl::poll(ControlHandler handler) -> void {
        if (!active_) return;
        WinPipeOpsView ops{slots_};
        engine_.poll(ops, AsyncPipeEngine::Clock::now(), handler);
    }

    auto LocalControl::stop() noexcept -> void {
        for (std::size_t i = 0; i < kPipeSlots; ++i) {
            auto& s = slots_[i];
            if (valid_handle(s.pipe)) {
                HANDLE const pipe = to_handle(s.pipe);
                (void)::CancelIoEx(pipe, nullptr);
                if (engine_.slot_pending(i)) {
                    DWORD dummy = 0;
                    (void)::GetOverlappedResult(pipe, reinterpret_cast<OVERLAPPED*>(s.overlapped.data()), &dummy, TRUE);
                }
                (void)::DisconnectNamedPipe(pipe);
            }
            close_handle(s.pipe);
            close_handle(s.event);
            s.overlapped.fill(0);
        }
        engine_ = AsyncPipeEngine(kPipeSlots, std::chrono::milliseconds(2000));
        pipe_utf8_.clear();
        instance_.clear();
        pipe_wide_.clear();
        active_ = false;
    }

    auto LocalControl::active() const noexcept -> bool { return active_ && valid_handle(slots_[0].pipe); }
    auto LocalControl::listen_native_fd() const noexcept -> int { return -1; }
    auto LocalControl::next_poll_delay() const noexcept -> std::optional<std::chrono::milliseconds> {
        if (!active_) return std::nullopt;
        WinPipeOpsView ops{slots_};
        return engine_.next_poll_delay(ops);
    }
    auto LocalControl::instance() const noexcept -> std::string_view {
        return active_ ? std::string_view(instance_) : std::string_view{};
    }
    auto LocalControl::diagnostics() const noexcept -> ControlDiagnostics {
        return active_ ? engine_.diagnostics() : ControlDiagnostics{};
    }

#if defined(MCPP_FEATURE_MANAGEMENT) && !defined(MCPP_FEATURE_RUNTIME_ONLY)
    auto run_control(int argc, char** argv) -> int {
        if (argc < 3 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
            std::cerr << "usage: " << cli::management_binary << " control <pipe> status|mode|connections|connection show <id>|close|close-any|close-all|select|probe|probe-outbound|probe-result|probe-batch <tag>...|group-health|user-usage|reload|clear-cache|network-change|operation|events|diagnostics|log-level|logs [arguments]\n";
            return argc == 2 && std::string_view(argv[1]) == "--help" ? 0 : 2;
        }
        auto pipe = platform::normalize_windows_pipe_name(argv[1]);
        if (!pipe) {
            std::cerr << "invalid Windows control pipe name\n";
            return 2;
        }
        int first = 2;
        if (std::string_view(argv[2]) == "--server-uid") {
            if (argc < 5) { std::cerr << "expected --server-uid UID followed by a command\n"; return 2; }
            first = 4;
        }
        std::vector<std::string> tokens;
        auto const cmd = std::string_view(argv[first]);
        corosio::io_context io;
        if (cmd == "probe-batch") {
            auto request = [&](std::span<std::string const> args) { return send_pipe_once(io, *pipe, args); };
            return control_detail::run_probe_batch(io, std::span(argv, argc).subspan(first + 1), request);
        }
        if (cmd == "connection" && first + 2 < argc && std::string_view(argv[first + 1]) == "show" && first + 3 == argc) {
            tokens = {"connection", argv[first + 2]};
        } else {
            for (int i = first; i < argc; ++i) tokens.emplace_back(argv[i]);
        }
        auto once = [&]() -> capy::task<int> {
            auto res = co_await send_pipe_once(io, *pipe, tokens);
            if (!res) {
                std::cerr << res.error().second << (res.error().second.ends_with('\n') ? "" : "\n");
                co_return res.error().first;
            }
            std::cout << *res;
            co_return 0;
        };
        return control_detail::run_control_job(io, once());
    }
#endif
}
