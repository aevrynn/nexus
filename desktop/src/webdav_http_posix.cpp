module;

#include <arpa/inet.h>
#include <cerrno>
#include <csignal>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

module desktop.workspace_sync;

import std;

#include "webdav_http_detail.hpp"

namespace desktop::webdav_detail {
    namespace {
        auto execute_loopback_http(
            ParsedDavUrl const& u, std::string_view method,
            std::string_view username, std::string_view password,
            std::span<std::pair<std::string, std::string> const> extra_headers,
            std::string_view body) -> WebDavResponse {
            WebDavResponse res{};
            struct addrinfo hints{};
            hints.ai_socktype = SOCK_STREAM;
            hints.ai_family = AF_UNSPEC;
            struct addrinfo* ai = nullptr;
            auto port_str = std::to_string(u.port);
            if (::getaddrinfo(u.host.c_str(), port_str.c_str(), &hints, &ai) != 0 || !ai) {
                res.error = "getaddrinfo failed for loopback WebDAV host";
                return res;
            }
            int fd = -1;
            for (auto* p = ai; p; p = p->ai_next) {
#ifdef SOCK_CLOEXEC
                fd = ::socket(p->ai_family, p->ai_socktype | SOCK_CLOEXEC, p->ai_protocol);
#else
                fd = ::socket(p->ai_family, p->ai_socktype, p->ai_protocol);
                if (fd >= 0) (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
#endif
                if (fd < 0) continue;
#ifdef SO_NOSIGPIPE
                int one = 1;
                (void)::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
#endif
                struct timeval tv{10, 0};
                (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
                (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
                if (::connect(fd, p->ai_addr, p->ai_addrlen) == 0) break;
                ::close(fd);
                fd = -1;
            }
            ::freeaddrinfo(ai);
            if (fd < 0) { res.error = "failed to connect to loopback WebDAV server"; return res; }

            std::string host_hdr = u.host.contains(':')
                ? std::format("[{}]:{}", u.host, u.port) : std::format("{}:{}", u.host, u.port);
            std::string req = std::format("{} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\nContent-Length: {}\r\n",
                                          method, u.path, host_hdr, body.size());
            struct WipeStr { std::string& s; ~WipeStr() { for (volatile char& ch : s) ch = 0; } };
            WipeStr wipe_req{req};
            if (!username.empty() || !password.empty()) {
                std::string raw_cred = std::string(username) + ":" + std::string(password);
                WipeStr wipe_cred{raw_cred};
                std::string b64 = base64_encode(raw_cred);
                WipeStr wipe_b64{b64};
                req += "Authorization: Basic " + b64 + "\r\n";
            }
            for (auto const& [k, v] : extra_headers) req += k + ": " + v + "\r\n";
            req += "\r\n";
            req.append(body.data(), body.size());

            int send_flags = 0;
#ifdef MSG_NOSIGNAL
            send_flags = MSG_NOSIGNAL;
#endif
            std::size_t off = 0;
            while (off < req.size()) {
                auto n = ::send(fd, req.data() + off, req.size() - off, send_flags);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) { ::close(fd); res.error = "send failed"; return res; }
                off += static_cast<std::size_t>(n);
            }
            std::string raw;
            char buf[4096];
            for (;;) {
                auto n = ::recv(fd, buf, sizeof(buf), 0);
                if (n < 0 && errno == EINTR) continue;
                if (n <= 0) break;
                if (raw.size() < kMaxDavResponseBytes) {
                    raw.append(buf, std::min<std::size_t>(static_cast<std::size_t>(n), kMaxDavResponseBytes - raw.size()));
                }
            }
            ::close(fd);
            auto sep = raw.find("\r\n\r\n");
            if (sep == std::string::npos) { res.error = "malformed HTTP response"; return res; }
            res.transport_ok = parse_http_headers(std::string_view(raw).substr(0, sep), res.status_code, res.etag);
            if (method != "HEAD") res.body = raw.substr(sep + 4);
            return res;
        }

        auto execute_https_curl(
            std::string_view method, std::string_view full_url,
            std::string_view username, std::string_view password,
            std::span<std::pair<std::string, std::string> const> extra_headers,
            std::string_view body) -> WebDavResponse {
            WebDavResponse res{};
            std::string curl_bin;
            std::error_code ec;
            for (char const* cand : {"/usr/bin/curl", "/usr/local/bin/curl", "/opt/homebrew/bin/curl"}) {
                if (std::filesystem::is_regular_file(cand, ec)) { curl_bin = cand; break; }
            }
            if (curl_bin.empty()) { res.error = "curl binary required for HTTPS WebDAV on POSIX"; return res; }

            auto tmp_dir = std::filesystem::temp_directory_path(ec);
            static std::atomic<std::uint64_t> seq{0};
            auto const n = seq.fetch_add(1, std::memory_order_relaxed);
            std::random_device rd;
            std::uint64_t const rnd = (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
            auto cfg_p = tmp_dir / std::format(".nexus-dav-cfg.{}.{:016x}.{}", ::getpid(), rnd, n);
            auto hdr_p = tmp_dir / std::format(".nexus-dav-hdr.{}.{:016x}.{}", ::getpid(), rnd, n);
            auto body_p = tmp_dir / std::format(".nexus-dav-body.{}.{:016x}.{}", ::getpid(), rnd, n);
            std::size_t cfg_len = 0;
            auto cleanup = [&] {
                std::error_code cec;
                if (int wfd = ::open(cfg_p.c_str(), O_WRONLY | O_NOFOLLOW | O_CLOEXEC); wfd >= 0) {
                    std::array<char, 512> zeros{};
                    std::size_t rem = std::max<std::size_t>(cfg_len, zeros.size());
                    while (rem > 0) {
                        auto w = ::write(wfd, zeros.data(), std::min(rem, zeros.size()));
                        if (w <= 0) break;
                        rem -= static_cast<std::size_t>(w);
                    }
                    (void)::ftruncate(wfd, 0);
                    ::close(wfd);
                }
                std::filesystem::remove(cfg_p, cec);
                std::filesystem::remove(hdr_p, cec);
                std::filesystem::remove(body_p, cec);
            };
            auto esc_cfg = [](std::string_view sv) -> std::string {
                std::string o;
                o.reserve(sv.size() + 4);
                for (char c : sv) {
                    if (c == '\r' || c == '\n' || c == '\0') continue;
                    if (c == '\\' || c == '"') o.push_back('\\');
                    o.push_back(c);
                }
                return o;
            };
            auto write_0600 = [](std::filesystem::path const& p, std::string_view data) -> bool {
                int fd = ::open(p.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd < 0) return false;
                if (::fchmod(fd, 0600) != 0) { ::close(fd); ::unlink(p.c_str()); return false; }
                std::size_t off = 0;
                while (off < data.size()) {
                    auto w = ::write(fd, data.data() + off, data.size() - off);
                    if (w < 0 && errno == EINTR) continue;
                    if (w <= 0) { ::close(fd); ::unlink(p.c_str()); return false; }
                    off += static_cast<std::size_t>(w);
                }
                return ::close(fd) == 0;
            };
            std::string cfg = std::format("url = \"{}\"\nrequest = \"{}\"\n", esc_cfg(full_url), esc_cfg(method));
            if (!username.empty() || !password.empty()) {
                std::string creds = std::string(username) + ":" + std::string(password);
                std::string b64 = base64_encode(creds);
                cfg += "header = \"Authorization: Basic " + b64 + "\"\n";
                for (volatile char& ch : creds) ch = '\0';
                for (volatile char& ch : b64) ch = '\0';
            }
            for (auto const& [k, v] : extra_headers) cfg += std::format("header = \"{}: {}\"\n", esc_cfg(k), esc_cfg(v));
            cfg_len = cfg.size();
            bool staged_ok = write_0600(cfg_p, cfg) && write_0600(hdr_p, "");
            for (volatile char& ch : cfg) ch = '\0';
            cfg.clear();
            if (!staged_ok) { cleanup(); res.error = "failed to stage curl files"; return res; }
            if (!body.empty() && !write_0600(body_p, body)) { cleanup(); res.error = "failed to stage request body"; return res; }

            std::vector<std::string> args{
                curl_bin, "-q", "-g", "--silent", "--show-error", "--proto", "=https", "--proto-redir", "=https",
                "--max-redirs", "0", "--connect-timeout", "10", "--max-time", "15", "-D", hdr_p.string(), "-K", cfg_p.string(),
            };
            if (method == "HEAD") args.push_back("--head");
            if (!body.empty()) { args.push_back("--data-binary"); args.push_back("@" + body_p.string()); }

            int pipefd[2]{-1, -1};
            if (::pipe(pipefd) != 0) { cleanup(); res.error = "pipe failed"; return res; }
            (void)::fcntl(pipefd[0], F_SETFD, FD_CLOEXEC);
            (void)::fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);
            std::vector<char*> argv;
            for (auto const& a : args) argv.push_back(const_cast<char*>(a.c_str()));
            argv.push_back(nullptr);
            int devnull = ::open("/dev/null", O_RDWR | O_CLOEXEC);
            pid_t child = ::fork();
            if (child < 0) {
                if (devnull >= 0) ::close(devnull);
                ::close(pipefd[0]);
                ::close(pipefd[1]);
                cleanup();
                res.error = "fork failed";
                return res;
            }
            if (child == 0) {
                ::close(pipefd[0]);
                if (devnull >= 0) {
                    if (devnull == STDIN_FILENO) (void)::fcntl(devnull, F_SETFD, 0); else (void)::dup2(devnull, STDIN_FILENO);
                    if (devnull == STDERR_FILENO) (void)::fcntl(devnull, F_SETFD, 0); else (void)::dup2(devnull, STDERR_FILENO);
                }
                if (pipefd[1] == STDOUT_FILENO) (void)::fcntl(pipefd[1], F_SETFD, 0); else (void)::dup2(pipefd[1], STDOUT_FILENO);
                ::execv(args[0].c_str(), argv.data());
                ::_exit(127);
            }
            if (devnull >= 0) ::close(devnull);
            ::close(pipefd[1]);
            int fl = ::fcntl(pipefd[0], F_GETFL, 0);
            if (fl >= 0) (void)::fcntl(pipefd[0], F_SETFL, fl | O_NONBLOCK);
            auto deadline = std::chrono::steady_clock::now() + kDavTimeout;
            char buf[4096];
            bool timed_out = false, eof = false;
            while (!eof) {
                if (std::chrono::steady_clock::now() >= deadline) { timed_out = true; break; }
                struct pollfd pfd{pipefd[0], POLLIN, 0};
                int pr = ::poll(&pfd, 1, 200);
                if (pr < 0 && errno == EINTR) continue;
                if (pr <= 0) continue;
                for (;;) {
                    auto rd_n = ::read(pipefd[0], buf, sizeof(buf));
                    if (rd_n > 0) {
                        if (res.body.size() < kMaxDavResponseBytes) {
                            res.body.append(buf, std::min<std::size_t>(static_cast<std::size_t>(rd_n), kMaxDavResponseBytes - res.body.size()));
                        }
                        continue;
                    }
                    if (rd_n == 0) { eof = true; break; }
                    if (errno == EINTR) continue;
                    if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                    eof = true;
                    break;
                }
                if (!eof && (pfd.revents & (POLLHUP | POLLERR | POLLNVAL))) eof = true;
            }
            ::close(pipefd[0]);
            int st = 0;
            bool reaped = false;
            if (!timed_out) {
                for (;;) {
                    pid_t w = ::waitpid(child, &st, WNOHANG);
                    if (w == child || (w < 0 && errno != EINTR)) { reaped = true; break; }
                    if (std::chrono::steady_clock::now() >= deadline) { timed_out = true; break; }
                    std::this_thread::sleep_for(std::chrono::milliseconds(10));
                }
            }
            if (timed_out) { (void)::kill(child, SIGKILL); }
            if (!reaped) while (::waitpid(child, &st, 0) < 0 && errno == EINTR) {}
            std::ifstream hin(hdr_p, std::ios::binary);
            std::ostringstream hss;
            if (hin) hss << hin.rdbuf();
            cleanup();
            if (timed_out) { res.body.clear(); res.error = "HTTPS WebDAV request timed out"; return res; }
            if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
                res.body.clear();
                res.error = std::format("HTTPS WebDAV transport failed (curl exit {})", WIFEXITED(st) ? WEXITSTATUS(st) : -1);
                return res;
            }
            res.transport_ok = parse_http_headers(hss.str(), res.status_code, res.etag);
            if (!res.transport_ok) { res.body.clear(); res.error = "HTTPS WebDAV request failed (TLS or network error)"; }
            return res;
        }
    }

    auto execute_http(
        ParsedDavUrl const& u, std::string_view method, std::string_view full_url,
        std::string_view username, std::string_view password,
        std::span<std::pair<std::string, std::string> const> extra_headers,
        std::string_view body) -> WebDavResponse {
        if (!u.is_https) return execute_loopback_http(u, method, username, password, extra_headers, body);
        return execute_https_curl(method, full_url, username, password, extra_headers, body);
    }
}
