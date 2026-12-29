module;
#ifdef NEXUS_CONTROL_SEQPACKET
#include <cerrno>
#include <cstddef>
#include <sys/socket.h>
#include <sys/un.h>
#endif
#include <unistd.h>

module cli.local_control;
import std;
import cli.commands;
import cli.control_probe_batch;
import capy;
import corosio;
import cli.control_types;
#ifdef NEXUS_CONTROL_SEQPACKET
import platform.unique_fd;
#endif

namespace cli {
#ifdef NEXUS_CONTROL_SEQPACKET
    namespace control_detail {
        using ControlReply = std::expected<std::string, std::pair<int, std::string>>;
        using ControlClock = std::chrono::steady_clock;

        static auto request_error(std::string message) {
            return std::unexpected(std::pair{1, std::move(message)});
        }

        // Keep the 64 KiB packet buffer out of the suspended coroutine frame.
        // No value means the socket was not ready. Never retry a consumed packet.
        static auto receive_control_packet(int fd) -> std::optional<ControlReply> {
            std::array<char, kControlMaxReply> bytes;
            auto received = ::recv(fd, bytes.data(), bytes.size(), MSG_TRUNC | MSG_DONTWAIT);
            if (received < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK))
                return std::nullopt;
            if (received <= 0 || static_cast<std::size_t>(received) > bytes.size())
                return ControlReply(request_error("missing or oversized control reply"));
            return decode_control_reply(std::string_view(bytes.data(), static_cast<std::size_t>(received)));
        }

        // The descriptor owns the socket after assign. Its readiness waits and
        // the asynchronous backlog retry inherit the caller's cancellation token.
        static auto exchange_control_packet(corosio::io_context& io, std::string_view path,
            std::uint32_t owner_uid, std::span<std::string const> tokens,
            ControlClock::time_point deadline = {}) -> capy::task<ControlReply> {
            using namespace std::chrono_literals;
            if (deadline == ControlClock::time_point{}) deadline = ControlClock::now() + 3s;
            auto stop = co_await capy::this_coro::stop_token;
            if (stop.stop_requested()) co_return request_error("control request canceled");
            if (!validate_control_socket_path(path))
                co_return std::unexpected(std::pair{2, std::string("invalid control socket path")});
            auto request = encode_control_request(tokens);
            if (!request) co_return std::unexpected(std::move(request.error()));

            sockaddr_un address{};
            address.sun_family = AF_UNIX;
            std::ranges::copy(path, address.sun_path);
            auto length = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + path.size() + 1);
            platform::UniqueFd socket(::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
            if (!socket) co_return request_error(control_system_error("connect control socket", errno));
            corosio::posix_stream_descriptor descriptor(io);
            if (auto ec = descriptor.assign(socket.get()))
                co_return request_error("register control socket: " + ec.message());
            auto const fd = socket.release();

            auto failure = [&](std::string_view action, std::error_code ec = {}) {
                if (stop.stop_requested() || ec == capy::cond::canceled)
                    return request_error("control request canceled");
                if (!ec || capy::is_timeout(ec) || ControlClock::now() >= deadline)
                    return request_error("control request timed out");
                return request_error(std::string(action) + ": " + ec.message());
            };
            auto expired = [&] { return stop.stop_requested() || ControlClock::now() >= deadline; };

            auto retry = 2ms;
            for (;;) {
                if (expired()) co_return failure("connect control socket");
                if (::connect(fd, reinterpret_cast<sockaddr const*>(&address), length) == 0) break;
                int err = errno;
                if (err == EISCONN) break;
                if (err == EINTR) continue;
                if (err == EAGAIN) {
                    // A full AF_UNIX listen queue leaves no connect in flight.
                    // Waiting for writability here would spin on an unconnected fd.
                    auto [ec] = co_await corosio::delay(std::min(deadline, ControlClock::now() + retry));
                    if (ec) co_return failure("connect control socket", ec);
                    retry = std::min(50ms, retry * 2);
                    continue;
                }
                if (err != EINPROGRESS && err != EALREADY)
                    co_return request_error(control_system_error("connect control socket", err));
                auto [ec] = co_await corosio::timeout(descriptor.wait(corosio::wait_type::write), deadline);
                if (ec || expired()) co_return failure("connect control socket", ec);
                socklen_t size = sizeof(err);
                if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &size) < 0) err = errno;
                if (err) co_return request_error(control_system_error("connect control socket", err));
                break;
            }
            if (control_peer_uid(fd) != owner_uid) co_return request_error("unexpected control server UID");
            for (;;) {
                if (expired()) co_return failure("send control request");
                auto sent = ::send(fd, request->data(), request->size(), MSG_NOSIGNAL | MSG_DONTWAIT);
                if (sent == static_cast<ssize_t>(request->size())) break;
                // Never split or replay a partially accepted command.
                if (sent >= 0) co_return request_error("send control request: short write");
                int err = errno;
                if (err == EINTR) continue;
                if (err != EAGAIN && err != EWOULDBLOCK)
                    co_return request_error(control_system_error("send control request", err));
                auto [ec] = co_await corosio::timeout(descriptor.wait(corosio::wait_type::write), deadline);
                if (ec) co_return failure("send control request", ec);
            }
            for (;;) {
                if (expired()) co_return failure("receive control reply");
                if (auto reply = receive_control_packet(fd)) co_return std::move(*reply);
                auto [ec] = co_await corosio::timeout(descriptor.wait(corosio::wait_type::read), deadline);
                if (ec) co_return failure("receive control reply", ec);
            }
        }

        static auto send_control_once(std::string_view path, std::uint32_t owner_uid,
            std::span<std::string const> tokens, std::stop_token stop = {}, ControlClock::time_point deadline = {}) -> ControlReply {
            if (stop.stop_requested()) return request_error("control request canceled");
            ControlReply result = request_error("control request failed");
            try {
                // Keep the default locking mode. The stop request may arrive
                // from the signal bridge on a different thread.
                corosio::io_context io;
                capy::run_async(io.get_executor(), stop,
                    [&](ControlReply reply) noexcept { result = std::move(reply); },
                    [](std::exception_ptr) noexcept {})(exchange_control_packet(io, path, owner_uid, tokens, deadline));
                io.run();
            } catch (std::system_error const& e) {
                return request_error(std::string("control socket: ") + e.what());
            }
            return result;
        }
    }

    auto request_local_control(std::string_view path, std::optional<std::uint32_t> server_uid,
        std::span<std::string const> tokens, std::stop_token stop,
        std::chrono::steady_clock::time_point deadline) -> std::expected<std::string, std::string> {
        auto owner = server_uid ? *server_uid : static_cast<std::uint32_t>(::geteuid());
        if (owner == static_cast<std::uint32_t>(-1)) return std::unexpected("invalid control server UID");
        auto result = control_detail::send_control_once(path, owner, tokens, stop, deadline);
        if (!result) return std::unexpected(std::move(result.error().second));
        return std::move(*result);
    }
#else
    namespace control_detail {
        static auto exchange_control_packet(corosio::io_context& io, std::string_view path,
            std::uint32_t owner_uid, std::span<std::string const> tokens) -> capy::task<ProbeReply> {
            auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
            auto request = encode_control_request(tokens);
            if (!request) co_return std::unexpected(std::move(request.error()));
            auto [invalid, ep] = corosio::make_local_endpoint(path);
            if (invalid) co_return std::unexpected(std::pair{2, std::string("invalid control socket path")});
            corosio::local_stream_socket socket(io);
            auto [ec] = co_await corosio::timeout(socket.connect(ep), deadline);
            if (ec) co_return std::unexpected(std::pair{1, "connect control socket: " + ec.message()});
            if (control_peer_uid(socket.native_handle()) != owner_uid)
                co_return std::unexpected(std::pair{1, std::string("unexpected control server UID")});
            auto [err, n] = co_await corosio::timeout(
                capy::write(socket, capy::const_buffer(request->data(), request->size())), deadline);
            if (err || n != request->size() || socket.shutdown(corosio::shutdown_send))
                co_return std::unexpected(std::pair{1, std::string("send control request failed")});
            std::string wire;
            std::array<char, 4096> chunk;
            for (;;) {
                auto [read_error, got] = co_await corosio::timeout(
                    socket.read_some(capy::mutable_buffer(chunk.data(), chunk.size())), deadline);
                if ((read_error && !capy::is_eof(read_error)) || got > kControlMaxReply - wire.size())
                    co_return std::unexpected(std::pair{1, std::string("missing or oversized control reply")});
                wire.append(chunk.data(), got);
                if (!got || read_error) co_return decode_control_reply(wire);
            }
        }
    }
#endif

    auto run_control(int argc, char** argv) -> int {
        if (argc < 3 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
            std::cerr << "usage: " << cli::management_binary << " control <socket> [--server-uid UID] status|mode|connections|connection show <id>|close|close-any|close-all|select|probe|probe-outbound|probe-result|probe-batch <tag>...|group-health|user-usage|reload|clear-cache|network-change|operation|events|diagnostics|log-level|logs [arguments]\n";
            return argc == 2 && std::string_view(argv[1]) == "--help" ? 0 : 2;
        }
        std::string_view const socket_path(argv[1]);
        if (!control_detail::validate_control_socket_path(socket_path)) {
            std::cerr << "invalid control socket path\n";
            return 2;
        }
        auto owner = static_cast<std::uint32_t>(::geteuid());
        int first = 2;
        if (std::string_view(argv[2]) == "--server-uid") {
            if (argc < 5) { std::cerr << "expected --server-uid UID followed by a command\n"; return 2; }
            auto const uid = std::string_view(argv[3]);
            auto [end, error] = std::from_chars(uid.data(), uid.data() + uid.size(), owner);
            if (error != std::errc{} || end != uid.data() + uid.size() || owner == static_cast<std::uint32_t>(-1)) {
                std::cerr << "invalid control server UID\n";
                return 2;
            }
            first = 4;
        }
        auto const cmd = std::string_view(argv[first]);
        if (cmd == "probe-batch") {
            corosio::io_context io;
            auto request = [&](std::span<std::string const> tokens) -> capy::task<control_detail::ProbeReply> {
                return control_detail::exchange_control_packet(io, socket_path, owner, tokens);
            };
            return control_detail::run_probe_batch(io, std::span(argv, argc).subspan(first + 1), request);
        }
        if (cmd == "connection" && first + 2 < argc && std::string_view(argv[first + 1]) == "show" && first + 3 == argc) {
            std::array<std::string, 2> tokens{"connection", argv[first + 2]};
            auto res = control_detail::send_control_once(socket_path, owner, tokens);
            if (!res) { std::cerr << res.error().second << (res.error().second.ends_with('\n') ? "" : "\n"); return res.error().first; }
            std::cout << *res;
            return 0;
        }
        if (cmd == "logs") {
            bool follow = false;
            std::string since = "0";
            std::vector<std::string> filters;
            for (int i = first + 1; i < argc; ++i) {
                auto const arg = std::string_view(argv[i]);
                if (arg == "-f" || arg == "--follow") { follow = true; continue; }
                auto next_val = [&](std::string_view flag) -> std::optional<std::string_view> {
                    if (arg == flag && i + 1 < argc) return std::string_view(argv[++i]);
                    if (arg.starts_with(std::string(flag) + "=")) return arg.substr(flag.size() + 1);
                    return std::nullopt;
                };
                if (auto v = next_val("--level")) filters.push_back("level=" + std::string(*v));
                else if (auto v = next_val("--domain")) filters.push_back("domain=" + std::string(*v));
                else if (auto v = next_val("--search")) filters.push_back("search=" + std::string(*v));
                else if (auto v = next_val("--limit")) filters.push_back("limit=" + std::string(*v));
                else if (auto v = next_val("--since")) since = std::string(*v);
                else filters.push_back(std::string(arg));
            }
            corosio::io_context io;
            auto read_logs = [&]() -> capy::task<int> {
                for (;;) {
                    std::vector<std::string> tokens{"logs", "since=" + since};
                    tokens.insert(tokens.end(), filters.begin(), filters.end());
                    auto res = co_await control_detail::exchange_control_packet(io, socket_path, owner, tokens);
                    if (!res) { std::cerr << res.error().second << (res.error().second.ends_with('\n') ? "" : "\n"); co_return res.error().first; }
                    auto const nl = res->find('\n');
                    auto const body = nl == std::string::npos ? std::string_view{} : std::string_view(*res).substr(nl + 1);
                    since = advance_control_logs_cursor(since, *res);
                    if (!follow) { std::cout << *res; co_return 0; }
                    if (!body.empty()) std::cout << body << std::flush;
                    auto [error] = co_await corosio::delay(std::chrono::milliseconds(150));
                    if (error) co_return 1;
                }
            };
            return control_detail::run_control_job(io, read_logs());
        }
        std::vector<std::string> tokens;
        for (int i = first; i < argc; ++i) tokens.emplace_back(argv[i]);
        auto res = control_detail::send_control_once(socket_path, owner, tokens);
        if (!res) { std::cerr << res.error().second << (res.error().second.ends_with('\n') ? "" : "\n"); return res.error().first; }
        std::cout << *res;
        return 0;
    }
}
