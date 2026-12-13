module;
#include <cerrno>
#include <cstddef>
#include <fcntl.h>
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

        auto configure_stream_socket(int fd, bool nonblock) noexcept -> void {
            if (nonblock) {
                int const fl = ::fcntl(fd, F_GETFL, 0);
                if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
            }
            (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
#ifdef SO_NOSIGPIPE
            int one = 1;
            (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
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
            if (*read_uid == static_cast<std::uint32_t>(::geteuid()))
                return std::unexpected("control read-uid must differ from the process UID");
            reader_ = *read_uid;
        }
        auto address = socket_address(path);
        if (!address) return std::unexpected("control socket path must be an absolute Unix socket path");
        if (auto ok = control_detail::prepare_control_directory(path, reader_.has_value(), directory_, entry_, instance_); !ok)
            return ok;
        peers_.reserve(32);
        listener_ = ControlFd(::socket(AF_UNIX, SOCK_STREAM, 0));
        if (!listener_) return std::unexpected(control_detail::control_system_error("control socket", errno));
        configure_stream_socket(listener_.get(), true);
        if (::bind(listener_.get(), reinterpret_cast<sockaddr const*>(&*address), socket_size(*address)) < 0)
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
            ControlFd socket(::accept(listener_.get(), nullptr, nullptr));
            if (!socket) break;
            configure_stream_socket(socket.get(), true);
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
            if (!peer.writing) {
                for (;;) {
                    auto const n = ::recv(peer.fd.get(), buffer.data(), buffer.size(), 0);
                    if (n < 0) {
                        if (errno == EINTR) continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK) return false;
                        return true;
                    }
                    if (n == 0) {
                        if (peer.in.empty()) return true;
                        peer.out = control_detail::format_control_response(
                            peer.in, peer.in.size() > control_detail::kControlMaxRequest, peer.role, handler);
                        peer.writing = true;
                        break;
                    }
                    auto const take = std::min<std::size_t>(
                        static_cast<std::size_t>(n), (control_detail::kControlMaxRequest + 1) - peer.in.size());
                    peer.in.append(buffer.data(), take);
                    if (peer.in.size() > control_detail::kControlMaxRequest) {
                        peer.out = control_detail::format_control_response({}, true, peer.role, handler);
                        peer.writing = true;
                        break;
                    }
                }
            }
#ifdef MSG_NOSIGNAL
            constexpr int kFlags = MSG_NOSIGNAL;
#else
            constexpr int kFlags = 0;
#endif
            while (peer.out_offset < peer.out.size()) {
                auto const w = ::send(peer.fd.get(), peer.out.data() + peer.out_offset,
                    peer.out.size() - peer.out_offset, kFlags);
                if (w > 0) { peer.out_offset += static_cast<std::size_t>(w); continue; }
                if (w < 0 && errno == EINTR) continue;
                if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) return false;
                ++diagnostics_.reply_failed;
                return true;
            }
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
            ControlFd socket(::socket(AF_UNIX, SOCK_STREAM, 0));
            if (socket) configure_stream_socket(socket.get(), false);
            timeval timeout{3, 0};
            if (!socket || ::setsockopt(socket.get(), SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) < 0 ||
                ::setsockopt(socket.get(), SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) < 0 ||
                ::connect(socket.get(), reinterpret_cast<sockaddr const*>(&*address), socket_size(*address)) < 0)
                return std::unexpected(std::pair{1, control_system_error("connect control socket", errno)});
            if (control_peer_uid(socket.get()) != owner_uid)
                return std::unexpected(std::pair{1, std::string("unexpected control server UID")});
#ifdef MSG_NOSIGNAL
            constexpr int kSendFlags = MSG_NOSIGNAL;
#else
            constexpr int kSendFlags = 0;
#endif
            std::size_t sent_total = 0;
            while (sent_total < request->size()) {
                auto const w = ::send(socket.get(), request->data() + sent_total, request->size() - sent_total, kSendFlags);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    return std::unexpected(std::pair{1, control_system_error("send control request", errno)});
                }
                if (w == 0) return std::unexpected(std::pair{1, std::string("send control request: short write")});
                sent_total += static_cast<std::size_t>(w);
            }
            (void)::shutdown(socket.get(), SHUT_WR);
            std::string reply;
            std::array<char, 4096> chunk;
            for (;;) {
                auto const r = ::recv(socket.get(), chunk.data(), chunk.size(), 0);
                if (r < 0) {
                    if (errno == EINTR) continue;
                    return std::unexpected(std::pair{1, std::string("missing or oversized control reply")});
                }
                if (r == 0) break;
                if (static_cast<std::size_t>(r) > kControlMaxReply - reply.size())
                    return std::unexpected(std::pair{1, std::string("missing or oversized control reply")});
                reply.append(chunk.data(), static_cast<std::size_t>(r));
            }
            if (reply.empty())
                return std::unexpected(std::pair{1, std::string("missing or oversized control reply")});
            return decode_control_reply(reply);
        }
    }
}
