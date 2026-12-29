#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <aclapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

import std;
import desktop.workspace_sync;

namespace {
#ifdef _WIN32
    auto user_private(std::filesystem::path const& path) -> bool {
        HANDLE token = nullptr;
        if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
        alignas(TOKEN_USER) std::byte storage[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]{};
        DWORD length = 0;
        auto read = ::GetTokenInformation(token, TokenUser, storage, sizeof(storage), &length);
        ::CloseHandle(token);
        if (!read) return false;
        auto user = reinterpret_cast<TOKEN_USER const*>(storage)->User.Sid;
        PSECURITY_DESCRIPTOR sd = nullptr;
        PACL acl = nullptr;
        PSID owner = nullptr;
        auto name = path.wstring();
        if (::GetNamedSecurityInfoW(name.data(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                    &owner, nullptr, &acl, nullptr, &sd) != ERROR_SUCCESS) return false;
        struct Guard { PSECURITY_DESCRIPTOR p; ~Guard() { ::LocalFree(p); } } guard{sd};
        SECURITY_DESCRIPTOR_CONTROL control{};
        DWORD revision = 0;
        void* raw = nullptr;
        if (!owner || !::EqualSid(user, owner) || !acl || acl->AceCount != 1 ||
            !::GetSecurityDescriptorControl(sd, &control, &revision) || !(control & SE_DACL_PROTECTED) ||
            !::GetAce(acl, 0, &raw)) return false;
        auto* ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        return ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && ::EqualSid(user, &ace->SidStart);
    }
    using SockFd = SOCKET;
    constexpr SockFd kInvalidSock = INVALID_SOCKET;
    auto close_sock(SockFd s) -> void { if (s != INVALID_SOCKET) ::closesocket(s); }
#else
    using SockFd = int;
    constexpr SockFd kInvalidSock = -1;
    auto close_sock(SockFd s) -> void { if (s >= 0) ::close(s); }
#endif

    // Local loopback HTTP/1.1 mock WebDAV server supporting HEAD/GET/PUT/MKCOL, Basic Auth, ETag & If-Match/If-None-Match.
    class MockWebDavServer {
        SockFd listen_fd_ = kInvalidSock;
        std::uint16_t port_ = 0;
        std::atomic<bool> stop_{false};
        std::thread thread_;

        struct BlobEntry {
            std::string etag;
            std::string body;
        };
        std::mutex mu_;
        std::string expected_auth_ = "Basic ZGF2dXNlcjpkYXZwYXNz"; // davuser:davpass
        std::unordered_map<std::string, BlobEntry> blobs_;
        std::string last_put_path_;
        std::string last_mkcol_path_;
        bool mkcol_seen_ = false;
        int put_seq_ = 0;
        bool force_next_put_412_ = false;
        bool omit_etag_ = false;
        bool fail_next_get_500_ = false;
        std::string replacement_after_put_;

        auto handle_client(SockFd cfd) -> void {
            std::string raw;
            char buf[4096];
            std::size_t hdr_end = std::string::npos;
            std::size_t content_len = 0;
            for (;;) {
                auto n = ::recv(cfd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                raw.append(buf, static_cast<std::size_t>(n));
                if (hdr_end == std::string::npos) {
                    hdr_end = raw.find("\r\n\r\n");
                    if (hdr_end != std::string::npos) {
                        auto h = std::string_view(raw).substr(0, hdr_end);
                        std::size_t p = 0;
                        while (p < h.size()) {
                            auto nl = h.find("\r\n", p);
                            auto line = (nl == std::string_view::npos) ? h.substr(p) : h.substr(p, nl - p);
                            p = (nl == std::string_view::npos) ? h.size() : nl + 2;
                            if (line.size() > 15) {
                                std::string low(line.substr(0, 15));
                                for (char& c : low) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
                                if (low == "content-length:") {
                                    auto v = line.substr(15);
                                    while (!v.empty() && v.front() == ' ') v.remove_prefix(1);
                                    (void)std::from_chars(v.data(), v.data() + v.size(), content_len);
                                }
                            }
                        }
                    }
                }
                if (hdr_end != std::string::npos && raw.size() >= hdr_end + 4 + content_len) break;
            }
            if (hdr_end == std::string::npos) { close_sock(cfd); return; }

            auto head_sv = std::string_view(raw).substr(0, hdr_end);
            auto req_body = raw.substr(hdr_end + 4, content_len);
            auto first_nl = head_sv.find("\r\n");
            auto req_line = first_nl == std::string_view::npos ? head_sv : head_sv.substr(0, first_nl);
            auto sp = req_line.find(' ');
            std::string method = sp == std::string_view::npos ? "" : std::string(req_line.substr(0, sp));
            auto sp2 = sp == std::string_view::npos ? std::string_view::npos : req_line.find(' ', sp + 1);
            std::string req_path = (sp != std::string_view::npos && sp2 != std::string_view::npos)
                ? std::string(req_line.substr(sp + 1, sp2 - sp - 1)) : std::string{"/dav/nexus-workspace-v2.enc"};

            std::string auth, if_match, if_none_match;
            std::size_t pos = first_nl == std::string_view::npos ? head_sv.size() : first_nl + 2;
            while (pos < head_sv.size()) {
                auto nl = head_sv.find("\r\n", pos);
                auto line = (nl == std::string_view::npos) ? head_sv.substr(pos) : head_sv.substr(pos, nl - pos);
                pos = (nl == std::string_view::npos) ? head_sv.size() : nl + 2;
                auto col = line.find(':');
                if (col == std::string_view::npos) continue;
                std::string k(line.substr(0, col));
                for (char& c : k) if (c >= 'A' && c <= 'Z') c = static_cast<char>(c + 32);
                auto v = line.substr(col + 1);
                while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
                if (k == "authorization") auth = std::string(v);
                else if (k == "if-match") if_match = std::string(v);
                else if (k == "if-none-match") if_none_match = std::string(v);
            }

            std::string resp;
            {
                std::lock_guard lk(mu_);
                auto it = blobs_.find(req_path);
                if (auth != expected_auth_) {
                    resp = "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                } else if (method == "MKCOL") {
                    mkcol_seen_ = true;
                    last_mkcol_path_ = req_path;
                    resp = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                } else if (method == "HEAD") {
                    if (it == blobs_.end()) resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    else if (omit_etag_) resp = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", it->second.body.size());
                    else resp = std::format("HTTP/1.1 200 OK\r\nETag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", it->second.etag, it->second.body.size());
                } else if (method == "GET") {
                    if (fail_next_get_500_) {
                        fail_next_get_500_ = false;
                        resp = "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    } else if (it == blobs_.end()) resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    else if (omit_etag_) resp = std::format("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", it->second.body.size(), it->second.body);
                    else resp = std::format("HTTP/1.1 200 OK\r\nETag: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", it->second.etag, it->second.body.size(), it->second.body);
                } else if (method == "PUT") {
                    bool precond_fail = force_next_put_412_;
                    force_next_put_412_ = false;
                    if (!precond_fail && if_none_match == "*" && it != blobs_.end()) precond_fail = true;
                    if (!precond_fail && !if_match.empty() && (it == blobs_.end() || if_match != it->second.etag)) precond_fail = true;
                    if (precond_fail) {
                        resp = "HTTP/1.1 412 Precondition Failed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    } else {
                        auto new_etag = std::format("\"etag-{}\"", ++put_seq_);
                        blobs_[req_path] = {new_etag, req_body};
                        last_put_path_ = req_path;
                        if (!replacement_after_put_.empty()) {
                            blobs_[req_path] = {"\"other-writer\"", std::exchange(replacement_after_put_, {})};
                            resp = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                        } else {
                            resp = std::format("HTTP/1.1 201 Created\r\nETag: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", new_etag);
                        }
                    }
                } else {
                    resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                }
            }
            (void)::send(cfd, resp.data(), static_cast<int>(resp.size()), 0);
            close_sock(cfd);
        }

    public:
        MockWebDavServer() {
#ifdef _WIN32
            WSADATA wd{};
            (void)::WSAStartup(MAKEWORD(2, 2), &wd);
#endif
            listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
            if (listen_fd_ == kInvalidSock) throw std::runtime_error("mock WebDAV socket creation");
            int one = 1;
            (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<char const*>(&one), sizeof(one));
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = 0;
            if (::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) throw std::runtime_error("mock WebDAV bind");
            if (::listen(listen_fd_, 16) != 0) throw std::runtime_error("mock WebDAV listen");
            socklen_t alen = sizeof(addr);
            if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &alen) != 0) throw std::runtime_error("mock WebDAV getsockname");
            port_ = ntohs(addr.sin_port);
            thread_ = std::thread([this, listener = listen_fd_] {
                while (!stop_.load(std::memory_order_acquire)) {
                    SockFd cfd = ::accept(listener, nullptr, nullptr);
                    if (cfd == kInvalidSock) continue;
                    if (stop_.load(std::memory_order_acquire)) { close_sock(cfd); break; }
                    handle_client(cfd);
                }
            });
        }

        ~MockWebDavServer() {
            stop_.store(true, std::memory_order_release);
            // A loopback connection wakes accept on Windows, Linux and macOS.
            auto wake = ::socket(AF_INET, SOCK_STREAM, 0);
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            addr.sin_port = htons(port_);
            if (::connect(wake, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
                close_sock(listen_fd_);
                listen_fd_ = kInvalidSock;
            }
            close_sock(wake);
            thread_.join();
            close_sock(listen_fd_);
#ifdef _WIN32
            ::WSACleanup();
#endif
        }

        auto base_url() const -> std::string { return std::format("http://127.0.0.1:{}/dav/", port_); }
        auto saw_mkcol() -> bool { std::lock_guard lk(mu_); return mkcol_seen_; }
        auto last_mkcol_path() -> std::string { std::lock_guard lk(mu_); return last_mkcol_path_; }
        auto last_put_path() -> std::string { std::lock_guard lk(mu_); return last_put_path_; }
        auto current_body(std::string const& p = "/dav/nexus-workspace-v2.enc") -> std::string {
            std::lock_guard lk(mu_); auto it = blobs_.find(p); return it == blobs_.end() ? std::string{} : it->second.body;
        }
        auto set_remote_state(std::string etag, std::string body, std::string path = "/dav/nexus-workspace-v2.enc") -> void {
            std::lock_guard lk(mu_); blobs_[std::move(path)] = {std::move(etag), std::move(body)};
        }
        auto erase_remote(std::string const& path) -> void { std::lock_guard lk(mu_); blobs_.erase(path); }
        auto set_omit_etag(bool on) -> void { std::lock_guard lk(mu_); omit_etag_ = on; }
        auto trigger_next_put_412() -> void { std::lock_guard lk(mu_); force_next_put_412_ = true; }
        auto replace_after_put(std::string body) -> void { std::lock_guard lk(mu_); replacement_after_put_ = std::move(body); }
        auto trigger_next_get_500() -> void { std::lock_guard lk(mu_); fail_next_get_500_ = true; }
    };

    auto expect(bool cond, std::string_view msg) -> void {
        if (!cond) throw std::runtime_error(std::string(msg));
    }

    auto make_temp_dir(std::string_view suffix) -> std::filesystem::path {
        auto dir = std::filesystem::temp_directory_path() / ("nexus-ws-sync-test-" + std::string(suffix));
        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
        std::filesystem::create_directories(dir, ec);
        return dir;
    }

    auto make_fake_envelope(std::int64_t rev, std::string_view device) -> std::string {
        return std::format(
            R"({{"format":"nexus-sync-v1","kdf":"scrypt","kdf_n":32768,"kdf_r":8,"kdf_p":1,"aead":"xchacha20-poly1305","salt_b64":"AAAA","nonce_b64":"BBBB","revision":{},"updated_at_ms":1764000000000,"device_label":"{}","plaintext_sha256":"{}","ciphertext_b64":"Q0lQSEVSVEVYVA=="}})",
            rev, device, std::string(64, 'a'));
    }

    auto test_webdav_push_conflict_412_and_pull_backup() -> void {
        MockWebDavServer srv;
        auto dir = make_temp_dir("webdav");
        constexpr std::string_view workspace = R"({"schema_version":2,"revision":3})";
        auto backups = dir / "backups";

        desktop::WebDavConfig cfg{srv.base_url(), "davuser", "davpass", "", 0};
        // 1. Initial push (404 -> MKCOL + PUT w/ If-None-Match: *) targets nexus-workspace-v2.enc!
        auto env_v3 = make_fake_envelope(3, "Desktop-Linux");
        auto p1 = desktop::webdav_push_envelope(cfg, env_v3, 3, false);
        expect(p1.status == desktop::WebDavSyncStatus::ok && p1.remote_etag == "\"etag-1\"" &&
               srv.saw_mkcol() && srv.last_put_path() == "/dav/nexus-workspace-v2.enc",
            "initial WebDAV push ran MKCOL and wrote nexus-workspace-v2.enc");
        cfg.last_etag = p1.remote_etag;
        cfg.last_revision = 3;

        // 2. Another device updates remote -> ETag & revision diverge -> push MUST detect conflict!
        auto env_remote_v5 = make_fake_envelope(5, "Android-Pixel");
        srv.set_remote_state("\"etag-remote-5\"", env_remote_v5);
        auto p_conflict = desktop::webdav_push_envelope(cfg, make_fake_envelope(4, "Desktop-Linux"), 4, false);
        expect(p_conflict.status == desktop::WebDavSyncStatus::conflict &&
               p_conflict.remote_etag == "\"etag-remote-5\"" &&
               p_conflict.remote_revision == 5 &&
               p_conflict.remote_device_label == "Android-Pixel",
            "ETag/revision divergence returns Conflict with remote metadata without overwriting");
        expect(srv.current_body() == env_remote_v5, "remote envelope untouched after conflict");

        // 3. Explicit force_overwrite succeeds!
        auto env_force_v6 = make_fake_envelope(6, "Desktop-Linux");
        auto p_force = desktop::webdav_push_envelope(cfg, env_force_v6, 6, true);
        expect(p_force.status == desktop::WebDavSyncStatus::ok && srv.current_body() == env_force_v6,
            "force_overwrite push succeeds");
        cfg.last_etag = p_force.remote_etag;
        cfg.last_revision = 6;

        // 4. Concurrent race: HEAD matches ETag, then PUT gets 412 Precondition Failed -> returns Conflict!
        srv.trigger_next_put_412();
        auto p_412 = desktop::webdav_push_envelope(cfg, make_fake_envelope(7, "Desktop-Linux"), 7, false);
        expect(p_412.status == desktop::WebDavSyncStatus::conflict, "HTTP 412 race returns Conflict cleanly");

        auto weak = cfg;
        weak.last_etag = "W/\"weak\"";
        srv.set_remote_state(weak.last_etag, env_force_v6);
        expect(desktop::webdav_push_envelope(weak, env_v3, 3).status == desktop::WebDavSyncStatus::conflict &&
               srv.current_body() == env_force_v6, "weak validators cannot authorize an overwrite");
        srv.replace_after_put(env_remote_v5);
        auto replaced = desktop::webdav_push_envelope(cfg, env_v3, 3, true);
        expect(replaced.remote_etag.empty() && srv.current_body() == env_remote_v5,
               "a later writer's ETag cannot be saved as the uploaded snapshot's validator");

        // 5. Pull conflict: BOTH higher remote rev AND equal-revision divergence (last=6, local=7, remote=7) MUST return Conflict!
        srv.set_remote_state("\"etag-remote-7\"", make_fake_envelope(7, "MacBook"));
        auto pull_eq_conflict = desktop::webdav_pull_envelope(cfg, 7, false);
        expect(pull_eq_conflict.status == desktop::WebDavSyncStatus::conflict && pull_eq_conflict.remote_revision == 7,
            "pull detects equal-revision post-sync divergence conflict");

        srv.set_remote_state("\"etag-remote-9\"", make_fake_envelope(9, "MacBook"));
        auto pull_conflict = desktop::webdav_pull_envelope(cfg, 8, false);
        expect(pull_conflict.status == desktop::WebDavSyncStatus::conflict && pull_conflict.remote_revision == 9,
            "pull detects local unsynced edit conflict");

        // A validated pull is backed up directly from the in-memory workspace.
        auto pull_ok = desktop::webdav_pull_envelope(cfg, 8, true);
        expect(pull_ok.status == desktop::WebDavSyncStatus::ok &&
               pull_ok.remote_device_label == "MacBook" && pull_ok.remote_revision == 9,
            "forced pull returns remote envelope");
        auto backup = desktop::backup_workspace_0600(workspace, backups);
        expect(!backup.empty(), "create private backup");
        std::filesystem::path bp(std::u8string_view(reinterpret_cast<char8_t const*>(backup.data()), backup.size()));
        std::string contents;
        std::ifstream(bp, std::ios::binary) >> contents;
        expect(contents == workspace, "pre-pull backup preserves the workspace");
        expect(desktop::backup_workspace_0600({}, backups).empty(), "reject empty workspace backup");
        expect(std::filesystem::is_regular_file(bp), "pre-pull backup file exists on disk");
#ifdef _WIN32
        expect(user_private(backups) && user_private(bp), "backup directory and file use the user SID and protected DACL");
#else
        struct stat st{};
        expect(::stat(bp.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600, "pre-pull backup written with 0600 mode");
#endif
        auto other = backups / "workspace-backup-notes.json";
        std::ofstream(other) << "unrelated";
#ifndef _WIN32
        auto elsewhere = dir / "elsewhere";
        std::filesystem::create_directory(elsewhere);
        std::filesystem::create_directory_symlink(elsewhere, dir / "linked-backups");
        expect(desktop::backup_workspace_0600(workspace, dir / "linked-backups").empty() &&
               std::filesystem::is_empty(elsewhere), "backup refuses to follow a directory symlink");
        expect(::stat(backups.c_str(), &st) == 0 && (st.st_mode & 0777) == 0700, "private backup directory");
#endif
        for (int i = 0; i < 7; ++i) expect(!desktop::backup_workspace_0600(workspace, backups, 5).empty(), "backup rotation write");
        std::size_t bcount = 0;
        for (auto const& _ : std::filesystem::directory_iterator(backups)) ++bcount;
        expect(bcount == 6 && std::filesystem::is_regular_file(other),
               "rotate only the five newest generated backups, leaving unrelated JSON alone");

        // 7. P1 #2: Fail-closed on missing ETag, corrupt remote, and failed GET (HTTP 500 -> error, NOT conflict!)
        srv.set_remote_state("\"etag-x\"", make_fake_envelope(6, "Phone"));
        srv.set_omit_etag(true);
        auto p_no_etag = desktop::webdav_push_envelope(cfg, make_fake_envelope(7, "Desktop-Linux"), 7, false);
        expect(p_no_etag.status == desktop::WebDavSyncStatus::conflict, "missing ETag with non-empty last_etag fails closed as conflict");

        srv.set_remote_state("", "CORRUPT-NON-JSON-REMOTE");
        desktop::WebDavConfig no_etag_cfg{srv.base_url(), "davuser", "davpass", "", 6};
        auto p_corrupt = desktop::webdav_push_envelope(no_etag_cfg, make_fake_envelope(7, "Desktop-Linux"), 7, false);
        expect(p_corrupt.status == desktop::WebDavSyncStatus::conflict && srv.current_body() == "CORRUPT-NON-JSON-REMOTE",
            "corrupt remote file fails closed without overwrite");

        srv.trigger_next_get_500();
        auto p_get_err = desktop::webdav_push_envelope(cfg, make_fake_envelope(7, "Desktop-Linux"), 7, false);
        expect(p_get_err.status == desktop::WebDavSyncStatus::error && p_get_err.message.contains("500"),
            "failed GET during conflict check returns error (not bogus conflict)");
        srv.set_omit_etag(false);

        // 8. P2: Pull first-time pristine (rev=1, last=0 -> ok), first-time dirty (rev=3, last=0 -> conflict), and rollback (meta<local -> conflict)
        srv.set_remote_state("\"etag-rb-4\"", make_fake_envelope(4, "OldDevice"));
        desktop::WebDavConfig fresh_cfg{srv.base_url(), "davuser", "davpass", "", 0};
        expect(desktop::webdav_pull_envelope(fresh_cfg, 1, false).status == desktop::WebDavSyncStatus::ok,
            "pristine rev=1 workspace pulls cleanly without conflict");
        expect(desktop::webdav_pull_envelope(fresh_cfg, 3, false).status == desktop::WebDavSyncStatus::conflict,
            "unsynced first-time rev=3 workspace prompts conflict before pull overwrite");
        expect(desktop::webdav_pull_envelope(cfg, 6, false).status == desktop::WebDavSyncStatus::conflict,
            "remote rollback (meta.rev 4 < local 6) prompts conflict");

        // 9. Missing nexus-workspace-v2.enc returns not_found cleanly (never falls back to v1.enc)
        srv.erase_remote("/dav/nexus-workspace-v2.enc");
        srv.set_remote_state("\"etag-v1\"", make_fake_envelope(5, "Old-Host"), "/dav/nexus-workspace-v1.enc");
        auto pull_missing = desktop::webdav_pull_envelope(fresh_cfg, 1, false);
        expect(pull_missing.status == desktop::WebDavSyncStatus::not_found,
            "WebDAV pull strictly reads nexus-workspace-v2.enc and returns not_found on 404");

        // 10. Wrong credentials fail with HTTP 401
        desktop::WebDavConfig bad_cfg{srv.base_url(), "davuser", "wrongpass", "", 0};
        auto p_unauth = desktop::webdav_push_envelope(bad_cfg, env_v3, 3, false);
        expect(p_unauth.status == desktop::WebDavSyncStatus::error && p_unauth.message.contains("401"),
            "wrong WebDAV password returns 401 auth error");

        // 11. P3A-M6: Explicit nexus-workspace-v1.enc rejected in both push and pull.
        desktop::WebDavConfig v1_cfg{srv.base_url() + "nexus-workspace-v1.enc", "davuser", "davpass", "", 0};
        expect(desktop::webdav_push_envelope(v1_cfg, env_v3, 3, false).status == desktop::WebDavSyncStatus::error,
            "push rejects explicit nexus-workspace-v1.enc");
        expect(desktop::webdav_pull_envelope(v1_cfg, 1, false).status == desktop::WebDavSyncStatus::error,
            "pull rejects explicit nexus-workspace-v1.enc");

        // 12. P3A-M7: Query strings (e.g. signed/token URLs) are preserved on MKCOL, PUT, and GET!
        desktop::WebDavConfig query_cfg{srv.base_url() + "?token=sig123#frag", "davuser", "davpass", "", 0};
        auto pq = desktop::webdav_push_envelope(query_cfg, make_fake_envelope(10, "QueryHost"), 10, false);
        expect(pq.status == desktop::WebDavSyncStatus::ok &&
               srv.last_mkcol_path() == "/dav/?token=sig123" &&
               srv.last_put_path() == "/dav/nexus-workspace-v2.enc?token=sig123",
            "directory WebDAV URL preserves ?query string across MKCOL and PUT");
        auto gq = desktop::webdav_pull_envelope(query_cfg, 1, false);
        expect(gq.status == desktop::WebDavSyncStatus::ok && gq.remote_revision == 10,
            "directory WebDAV URL preserves ?query string on GET pull");

        desktop::WebDavConfig enc_query_cfg{srv.base_url() + "custom.enc?sig=abc", "davuser", "davpass", "", 0};
        auto peq = desktop::webdav_push_envelope(enc_query_cfg, make_fake_envelope(11, "EncQuery"), 11, false);
        expect(peq.status == desktop::WebDavSyncStatus::ok &&
               srv.last_put_path() == "/dav/custom.enc?sig=abc",
            "explicit .enc WebDAV URL preserves ?query string on PUT");

        std::error_code ec;
        std::filesystem::remove_all(dir, ec);
    }
}

auto main() -> int {
    try {
        test_webdav_push_conflict_412_and_pull_backup();
        std::println("nexus-desktop-webdav-tests: ALL PASSED");
        return 0;
    } catch (std::exception const& e) {
        std::println(std::cerr, "FAIL: {}", e.what());
        return 1;
    }
}
