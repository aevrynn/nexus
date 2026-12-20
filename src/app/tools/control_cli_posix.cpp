module;
#include <sys/un.h>
#include <unistd.h>

module cli.local_control;
import std;
import capy;
import corosio;
import cli.control_types;

namespace cli {
    namespace control_detail {
        constexpr std::string_view kVersion = "NEXUS/1";

        auto validate_control_socket_path(std::string_view path) noexcept -> bool {
            return path.starts_with('/') && path.size() < sizeof(sockaddr_un{}.sun_path) &&
                !path.ends_with('/') && !path.contains('\0');
        }

        auto dispatch_control_request(std::string_view wire, ControlRole role, ControlHandler handler)
            -> std::expected<std::string, std::string> {
            std::array<std::string_view, 8> arguments;
            std::size_t count = 0;
            auto const split = wire.find(' ');
            if (split == wire.npos || wire.substr(0, split) != kVersion)
                return std::unexpected("unsupported-version");
            wire.remove_prefix(split + 1);
            while (!wire.empty()) {
                auto const end = wire.find('\0');
                auto const token = wire.substr(0, end);
                if (count == arguments.size() || token.empty()) return std::unexpected("invalid-request");
                arguments[count++] = token;
                if (end == wire.npos) break;
                wire.remove_prefix(end + 1);
                if (wire.empty()) return std::unexpected("invalid-request");
            }
            if (!count) return std::unexpected("invalid-request");
            return handler(role, std::span(arguments).first(count));
        }
    }

    auto run_control(int argc, char** argv) -> int {
        if (argc < 3 || (argc == 2 && std::string_view(argv[1]) == "--help")) {
            std::cerr << "usage: nexus control <socket> [--server-uid UID] status|mode|connections|connection show <id>|close|close-any|close-all|select|probe|group-health|user-usage|reload|clear-cache|network-change|operation|events|diagnostics|log-level|logs [arguments]\n";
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
            auto read_logs = [&]() -> capy::task<int> {
                for (;;) {
                    std::vector<std::string> tokens{"logs", "since=" + since};
                    tokens.insert(tokens.end(), filters.begin(), filters.end());
                    auto res = control_detail::send_control_once(socket_path, owner, tokens);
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
            corosio::io_context io;
            int result = 1;
            capy::run_async(io.get_executor(), [&](int code) noexcept { result = code; },
                [](std::exception_ptr) noexcept {})(read_logs());
            io.run();
            return result;
        }
        std::vector<std::string> tokens;
        for (int i = first; i < argc; ++i) tokens.emplace_back(argv[i]);
        auto res = control_detail::send_control_once(socket_path, owner, tokens);
        if (!res) { std::cerr << res.error().second << (res.error().second.ends_with('\n') ? "" : "\n"); return res.error().first; }
        std::cout << *res;
        return 0;
    }
}
