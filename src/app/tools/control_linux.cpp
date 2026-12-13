module;
#include <cerrno>
#include <cstddef>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>
#include <unistd.h>

module cli.local_control;
import std;
import cli.control_types;
import platform.unique_fd;

namespace cli {
    namespace {
        using ControlFd = platform::UniqueFd;

        auto socket_address(std::string_view path) -> std::optional<sockaddr_un> {
            sockaddr_un address{};
            if (!path.starts_with('/') || path.size() >= sizeof(address.sun_path) ||
                path.ends_with('/') || path.contains('\0')) return {};
            address.sun_family = AF_UNIX;
            std::ranges::copy(path, address.sun_path);
            return address;
        }

        auto socket_size(sockaddr_un const& address) noexcept -> socklen_t {
            return static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) +
                std::char_traits<char>::length(address.sun_path) + 1);
        }
    }

    namespace control_detail {
        auto control_peer_uid(int fd) noexcept -> std::optional<std::uint32_t> {
            ucred peer{};
            socklen_t size = sizeof(peer);
            if (::getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &size) != 0 ||
                size != sizeof(peer) || peer.uid == static_cast<uid_t>(-1)) return {};
            return static_cast<std::uint32_t>(peer.uid);
        }

        auto fill_control_random(std::span<std::uint8_t> out) noexcept -> bool {
            ssize_t size;
            do {
                size = ::getrandom(out.data(), out.size(), 0);
            } while (size < 0 && errno == EINTR);
            return size == static_cast<ssize_t>(out.size());
        }
    }

    auto LocalControl::start(std::string_view path, std::optional<std::uint32_t> read_uid)
        -> std::expected<void, std::string> {
        if (active_) return std::unexpected("control socket already started");
        struct Rollback {
            LocalControl& self;
            bool committed = false;
            ~Rollback() { if (!committed) self.stop(); }
        } rollback{*this};

        if (read_uid) {
            if (*read_uid == ::geteuid())
                return std::unexpected("control read-uid must differ from the process UID");
            // An unmapped peer appears as the kernel overflow UID in this namespace.
            std::ifstream sysctl("/proc/sys/kernel/overflowuid");
            uid_t overflow;
            if (!(sysctl >> overflow) || *read_uid == overflow || ::geteuid() == overflow)
                return std::unexpected("shared control socket requires unambiguous UIDs");
            reader_ = *read_uid;
        }
        auto address = socket_address(path);
        if (!address) return std::unexpected("control socket path must be an absolute Unix socket path");
        if (auto ok = control_detail::prepare_control_directory(path, reader_.has_value(), directory_, entry_, instance_); !ok)
            return ok;
        auto const anchored = std::format("/proc/self/fd/{}/{}", directory_.get(), entry_);
        auto bound = socket_address(anchored);
        if (!bound) return std::unexpected("control socket filename is too long");
        peers_.reserve(32);
        listener_ = ControlFd(::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0));
        if (!listener_) return std::unexpected(control_detail::control_system_error("control socket", errno));
        if (::bind(listener_.get(), reinterpret_cast<sockaddr const*>(&*bound), socket_size(*bound)) < 0)
            return std::unexpected(control_detail::control_system_error("bind control socket", errno));
        if (auto ok = control_detail::publish_control_socket(
                directory_.get(), entry_, listener_.get(), reader_.has_value(), device_, inode_); !ok)
            return ok;
        active_ = true;
        rollback.committed = true;
        return {};
    }

    auto LocalControl::poll(ControlHandler handler) -> void {
        if (!active_) return;
        auto const now = Clock::now();
        auto const self_uid = static_cast<std::uint32_t>(::geteuid());
        for (unsigned attempt = 0; attempt < 32 && peers_.size() < 32; ++attempt) {
            ControlFd socket(::accept4(listener_.get(), nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC));
            if (!socket) break;
            auto uid = control_detail::control_peer_uid(socket.get());
            if (!uid || (*uid != self_uid && uid != reader_)) {
                ++diagnostics_.unauthorized;
                continue;
            }
            ++diagnostics_.authorized;
            auto const role = *uid == self_uid ? ControlRole::administrator : ControlRole::reader;
            peers_.push_back(Peer{std::move(socket), now + std::chrono::seconds(2), role});
        }
        std::array<char, control_detail::kControlMaxRequest> buffer;
        std::erase_if(peers_, [&](Peer& peer) {
            if (now >= peer.expiry) {
                ++diagnostics_.expired;
                return true;
            }
            auto const size = ::recv(peer.fd.get(), buffer.data(), buffer.size(), MSG_TRUNC);
            if (size < 0 && (errno == EAGAIN || errno == EINTR)) return false;
            if (size <= 0) return true;
            auto const response = control_detail::format_control_response(
                std::string_view(buffer.data(), std::min(static_cast<std::size_t>(size), buffer.size())),
                static_cast<std::size_t>(size) > buffer.size(), peer.role, handler);
            if (::send(peer.fd.get(), response.data(), response.size(), MSG_NOSIGNAL) !=
                static_cast<ssize_t>(response.size())) ++diagnostics_.reply_failed;
            return true;
        });
    }

    namespace control_detail {
        auto send_control_once(std::string_view path, std::uint32_t owner_uid, std::span<std::string const> tokens)
            -> std::expected<std::string, std::pair<int, std::string>> {
            auto address = socket_address(path);
            if (!address) return std::unexpected(std::pair{2, std::string("invalid control socket path")});
            auto request = encode_control_request(tokens);
            if (!request) return std::unexpected(request.error());
            ControlFd socket(::socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0));
            timeval timeout{3, 0};
            if (!socket || ::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
                ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
                ::connect(socket.get(), reinterpret_cast<sockaddr const*>(&*address), socket_size(*address)) < 0)
                return std::unexpected(std::pair{1, control_system_error("connect control socket", errno)});
            if (control_peer_uid(socket.get()) != owner_uid)
                return std::unexpected(std::pair{1, std::string("unexpected control server UID")});
            if (::send(socket.get(), request->data(), request->size(), MSG_NOSIGNAL) != static_cast<ssize_t>(request->size()))
                return std::unexpected(std::pair{1, control_system_error("send control request", errno)});
            std::array<char, kControlMaxReply> bytes;
            auto const received = ::recv(socket.get(), bytes.data(), bytes.size(), MSG_TRUNC);
            if (received <= 0 || static_cast<std::size_t>(received) > bytes.size())
                return std::unexpected(std::pair{1, std::string("missing or oversized control reply")});
            return decode_control_reply(std::string_view(bytes.data(), static_cast<std::size_t>(received)));
        }
    }
}
