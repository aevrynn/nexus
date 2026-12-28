module;
#include <cerrno>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <unistd.h>

module cli.local_control;
import std;
import cli.control_types;
import platform.unique_fd;

namespace cli {
    namespace control_detail {
        auto validate_control_socket_path(std::string_view path) noexcept -> bool {
            return path.starts_with('/') && path.size() < sizeof(sockaddr_un{}.sun_path) &&
                !path.ends_with('/') && !path.contains('\0');
        }

        auto dispatch_control_request(std::string_view wire, ControlRole role, ControlHandler handler)
            -> std::expected<std::string, std::string> {
            std::array<std::string_view, 8> arguments;
            std::size_t count = 0;
            auto const split = wire.find(' ');
            if (split == wire.npos || wire.substr(0, split) != kControlVersion)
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

        auto control_system_error(std::string_view action, int err) -> std::string {
            return std::string(action) + ": " + std::error_code(err, std::generic_category()).message();
        }

        auto format_control_response(std::string_view req, bool oversized, ControlRole role, ControlHandler handler)
            -> std::string {
            try {
                auto parsed = oversized
                    ? std::expected<std::string, std::string>(std::unexpected("request-too-large"))
                    : dispatch_control_request(req, role, handler);
                auto response = parsed
                    ? std::format("{} OK\n{}", kControlVersion, *parsed)
                    : std::format("{} ERROR\n{}\n", kControlVersion, parsed.error());
                return response.size() > kControlMaxReply
                    ? std::string("NEXUS/1 ERROR\nreply-too-large\n")
                    : response;
            } catch (std::bad_alloc const&) {
                return "NEXUS/1 ERROR\nresource-exhausted\n";
            } catch (std::system_error const&) {
                return "NEXUS/1 ERROR\noperation-failed\n";
            }
        }

        auto encode_control_request(std::span<std::string const> tokens)
            -> std::expected<std::string, std::pair<int, std::string>> {
            std::string request(kControlVersion);
            for (std::size_t i = 0; i < tokens.size(); ++i) {
                auto const& argument = tokens[i];
                if (argument.empty() || argument.contains('\0') || request.size() + argument.size() + 1 > kControlMaxRequest)
                    return std::unexpected(std::pair{2, std::string("invalid control argument")});
                request += i == 0 ? ' ' : '\0';
                request += argument;
            }
            return request;
        }

        auto decode_control_reply(std::string_view wire)
            -> std::expected<std::string, std::pair<int, std::string>> {
            if (wire.starts_with("NEXUS/1 OK\n")) return std::string(wire.substr(11));
            if (wire.starts_with("NEXUS/1 ERROR\n")) return std::unexpected(std::pair{1, std::string(wire.substr(14))});
            return std::unexpected(std::pair{1, std::string("unsupported control reply")});
        }

        auto prepare_control_directory(std::string_view path, bool shared_reader,
                                       platform::UniqueFd& directory, std::string& entry, std::string& instance)
            -> std::expected<void, std::string> {
            auto const slash = path.rfind('/');
            auto const parent = std::string(path.substr(0, slash == 0 ? 1 : slash));
            entry = path.substr(slash + 1);
            directory = platform::UniqueFd(::open(parent.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW));
            struct stat base{};
            auto const disallowed = shared_reader ? 022 : 077;
            if (!directory || ::fstat(directory.get(), &base) < 0 || base.st_uid != ::geteuid() ||
                (base.st_mode & disallowed) != 0)
                return std::unexpected(shared_reader
                    ? "control socket directory must be owned by the process user and writable only by its owner"
                    : "control socket directory must be owned by the process user and private");
            std::array<std::uint8_t, 16> random{};
            if (!fill_control_random(random))
                return std::unexpected("cannot create control instance ID");
            instance.clear();
            instance.reserve(32);
            for (auto byte : random) std::format_to(std::back_inserter(instance), "{:02x}", byte);
            return {};
        }

        auto publish_control_socket(int directory_fd, std::string const& entry, int listener_fd, bool shared_reader,
                                    std::uint64_t& device, std::uint64_t& inode) -> std::expected<void, std::string> {
            struct stat info{};
            if (::fstatat(directory_fd, entry.c_str(), &info, AT_SYMLINK_NOFOLLOW) < 0 || !S_ISSOCK(info.st_mode))
                return std::unexpected(control_system_error("inspect control socket", errno));
            device = static_cast<std::uint64_t>(info.st_dev);
            inode = static_cast<std::uint64_t>(info.st_ino);
            if (::fchmodat(directory_fd, entry.c_str(), shared_reader ? 0666 : 0600, 0) < 0 ||
                ::listen(listener_fd, 32) < 0)
                return std::unexpected(control_system_error("publish control socket", errno));
            return {};
        }
    }

    LocalControl::LocalControl() noexcept = default;
    LocalControl::~LocalControl() { stop(); }

    auto LocalControl::stop() noexcept -> void {
        struct stat current{};
        if (directory_ && inode_ && ::fstatat(directory_.get(), entry_.c_str(), &current, AT_SYMLINK_NOFOLLOW) == 0 &&
            S_ISSOCK(current.st_mode) && static_cast<std::uint64_t>(current.st_dev) == device_ &&
            static_cast<std::uint64_t>(current.st_ino) == inode_) {
            (void)::unlinkat(directory_.get(), entry_.c_str(), 0);
        }
        peers_.clear();
        listener_.reset();
        directory_.reset();
        entry_.clear();
        instance_.clear();
        diagnostics_ = {};
        device_ = 0;
        inode_ = 0;
        reader_.reset();
        active_ = false;
    }

    auto LocalControl::active() const noexcept -> bool { return active_; }
    auto LocalControl::listen_native_fd() const noexcept -> int {
        return active_ && listener_ ? listener_.get() : -1;
    }
    auto LocalControl::next_poll_delay() const noexcept -> std::optional<std::chrono::milliseconds> {
        return (active_ && !peers_.empty()) ? std::optional(std::chrono::milliseconds(5)) : std::nullopt;
    }
    auto LocalControl::instance() const noexcept -> std::string_view {
        return active_ ? std::string_view(instance_) : std::string_view{};
    }
    auto LocalControl::diagnostics() const noexcept -> ControlDiagnostics {
        return active_ ? diagnostics_ : ControlDiagnostics{};
    }
}
