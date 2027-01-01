module;
#include <nexus/protocol_plugin.h>
export module fixture.tcp;
import std;
import fixture.worker;

namespace fixture {
    struct Tcp : Worker {
        using Worker::Worker;
        nx_tcp_v1 const* api{};
        std::array<nx_block_lease, 4> blocks{};
        std::array<Id, 4> ids{};
        Id listener{}, accepting{}, dial{}, client{}, server{};
        Id read{}, write{}, eof{}, pending{}, fin{}, opening{}, cancelled{};
        std::size_t sent{}, received{};
        Port tls_port{};
        bool carrier{}, route{}, reject{}, protect{}, timeout{}, reset{}, exact{}, short_read{}, cancelled_seen{};
        static constexpr Text payload = "abcdef";

        auto prepare(nx_host_v1 const& host, Text mode) noexcept -> bool {
            api = rt.tcp;
            if (!nx_tcp_has_exact_io(api) || !nx_tcp_has_reuse(api) || !rt.pool || rt.pool->version != NX_POOL_ABI ||
                rt.pool->size < sizeof(*rt.pool) || !rt.udp || rt.udp->size < sizeof(*rt.udp)) return false;
            auto short_api = *api;
            short_api.size = offsetof(nx_tcp_v1, write_all);
            check(!nx_tcp_has_exact_io(&short_api) && nx_tcp_has_reuse(&short_api));
            short_api.size = offsetof(nx_tcp_v1, discard);
            check(!nx_tcp_has_reuse(&short_api));

            carrier = mode == "carrier";
            if (carrier) {
                auto* auth = host.auth;
                if (!auth || auth->version != NX_AUTH_ABI || auth->size < sizeof(*auth)) return false;
                auto verify = [auth](char const* candidate) {
                    return auth->verify(auth->context, reinterpret_cast<Byte const*>(candidate), 7);
                };
                check(verify("fixture") && !verify("fixtura") && !verify(nullptr));
            }
            timeout = mode == "timeout";
            protect = timeout || mode == "protect" || mode == "deny";
            reject = timeout || mode == "block" || mode == "deny";
            if (mode.starts_with("tls:") && mode.size() > 5) {
                auto port = parse_port(mode.substr(5));
                if (!port || !*port) return false;
                tls_port = *port;
                reject = mode[4] != '+';
                timeout = mode[4] == '!';
                reset = mode[4] == '~';
            } else if (!carrier && !protect && !reject && mode != "exact" && mode != "short" &&
                       mode != "stream" && mode != "route") return false;
            short_read = mode == "short";
            exact = short_read || carrier || tls_port || mode == "exact";
            route = tls_port || carrier || mode == "route" || (reject && !protect);
            return true;
        }

        auto borrow() noexcept -> void {
            auto& pool = *rt.pool;
            std::array<std::size_t, 4> sizes{3, 3, 3, 0};
            check(!pool.borrow(scope, sizes.data(), blocks.data(), sizes.size()));
            check(!pool.borrow(scope, sizes.data(), blocks.data(), 0));
            check(!pool.borrow(scope, sizes.data(), blocks.data(), NX_POOL_BATCH_MAX + 1));
            sizes.back() = short_read ? 4 : 3;
            check(pool.borrow(scope, sizes.data(), blocks.data(), sizes.size()));
            for (std::size_t i = 0; i < blocks.size(); ++i) {
                auto& b = blocks[i].buffer;
                ids[i] = blocks[i].lease;
                check(nx_buffer_valid(&b) && b.capacity >= sizes[i] && !b.length && ids[i]);
                b.offset = b.capacity - sizes[i];
                if (i < 2) std::memcpy(nx_buffer_append(&b, 3), payload.data() + 3 * i, 3);
            }
            std::array duplicate{ids[0], ids[0]};
            check(!pool.release(scope, duplicate.data(), duplicate.size()));
        }

        static auto opened(void* context, Id task, Id epoch, int status, Id socket, Port port) noexcept -> void {
            auto& s = *static_cast<Tcp*>(context);
            check(task == s.opening && epoch == 1);
            if (s.reject) check(!socket && !port && status == (s.timeout ? NX_TASK_TIMEOUT : NX_TASK_FAILED));
            else check(status == NX_TASK_OK && port && socket && s.rt.udp->close(s.scope, socket));
            s.flags |= 8;
        }

        auto start() noexcept -> void {
            borrow();
            auto local = loopback();
            check(!api->listen(scope, 2, &local, nullptr));
            check(!api->dial(scope, 1, &local, 3000, done, this));
            listener = api->listen(scope, 1, &local, &local.port);
            check(listener && local.port);
            nx_socket_address invalid{.ip = {.family = 4}, .port = local.port};
            check(!api->dial(scope, 1, &invalid, 3000, done, this));
            invalid.ip.family = 6;
            invalid.ip.bytes[10] = invalid.ip.bytes[11] = 255;
            check(!api->dial(scope, 1, &invalid, 3000, done, this));
            cancelled = api->dial(scope, 1, &local, 3000, done, this);
            check(cancelled && rt.cancel(scope, cancelled) && !rt.cancel(scope, cancelled) && !cancelled_seen);
            if (protect) {
                check(!rt.udp->open(scope, 1, 4, 0, nullptr));
                opening = rt.udp->open_async(scope, 1, 4, nullptr, 0, 3000, opened, this);
                check(opening);
            }
            if (reject) pending = api->accept(scope, 1, listener, 60000, done, this);
            else if (!tls_port) accepting = api->accept(scope, 1, listener, 3000, done, this);
            nx_destination dst{.network = NX_TCP, .family = 4, .length = 4,
                               .host = {127, 0, 0, 1}, .port = tls_port ? tls_port : local.port};
            if (tls_port) {
                check(!api->connect(scope, 1, &dst, 3000, done, this));
                dial = api->connect_tls(scope, 1, &dst, timeout ? 200 : 3000, done, this);
                check(dial && (!reject || pending));
                return;
            }
            if (route) {
                check(!api->connect_tls(scope, 1, &dst, 3000, done, this));
                if (!carrier) check(!api->connect(scope, 1, &dst, 3000, done, this));
                dial = (carrier ? api->connect : api->route)(scope, 1, &dst, 3000, done, this);
                dst.length = 1;
                check(!api->route(scope, 1, &dst, 3000, done, this));
            } else {
                dial = api->dial(scope, 1, &local, 3000, done, this);
            }
            check(dial && (accepting || pending) && !api->accept(scope, 1, listener, 3000, done, this));
        }

        auto transfer(bool writing) noexcept -> Id {
            auto progress = writing ? sent : received;
            auto batch = std::span(blocks).subspan(writing ? 0 : 2, 2).subspan(progress >= 3);
            if (exact) check(!progress);
            auto submit = writing ? (exact ? api->write_all : api->write) : (exact ? api->read_exact : api->read);
            return submit(scope, 1, writing ? client : server, batch.data(), batch.size(), 3000, done, this);
        }

        auto connected(Id task, Id stream) noexcept -> void {
            check(!api->park(scope, 1, stream, 0, nullptr, nullptr) && !api->park(scope, 2, stream, 5000, nullptr, nullptr));
            check(!api->park(scope, 1, listener, 5000, nullptr, nullptr));
            auto ticket = api->park(scope, 1, stream, 5000, nullptr, nullptr);
            check(ticket && !api->close(scope, stream) && !api->resume(scope, 2, ticket) && !api->discard(scope, 2, ticket));
            auto fresh = api->resume(scope, 1, ticket);
            check(fresh && fresh != stream && !api->resume(scope, 1, ticket) &&
                  !api->discard(scope, 1, ticket) && !api->close(scope, stream));
            (task == accepting ? server : client) = fresh;
            Byte const* alpn{};
            std::size_t length{};
            if (tls_port) {
                check(api->alpn(scope, fresh, &alpn, &length) && length == 10 &&
                      !std::memcmp(alpn, "nx-fixture", length) && !api->shutdown_write(scope, fresh));
                server = fresh;
            } else check(!api->alpn(scope, fresh, &alpn, &length));
            if (!server || !client) return;
            read = transfer(false);
            write = transfer(true);
            check(read && write && !transfer(false) && !transfer(true));
            check(!api->park(scope, 1, server, 5000, nullptr, nullptr) &&
                  !api->park(scope, 1, client, 5000, nullptr, nullptr) && !api->shutdown_write(scope, client));
            check(!rt.pool->release(scope, ids.data(), ids.size()));
        }

        auto transferred(bool writing, Id stream, std::size_t n) noexcept -> void {
            auto& progress = writing ? sent : received;
            check(n && stream == (writing ? client : server) && n <= payload.size() - progress);
            if (exact) check(n == payload.size());
            while (n) {
                auto& b = blocks[(writing ? 0 : 2) + (progress >= 3)].buffer;
                auto count = std::min(n, 3 - progress % 3);
                if (writing) check(nx_buffer_consume(&b, count));
                else {
                    check(std::memcmp(nx_buffer_data(&b) + b.length, payload.data() + progress, count) == 0);
                    b.length += count;
                }
                progress += count;
                n -= count;
            }
            auto stats = snapshot();
            check(stats.tcp_read == received && stats.tcp_written == sent &&
                  stats.tcp_handles == (tls_port ? 2u : 3u) && !stats.udp_handles);
            if (progress < payload.size()) {
                auto next = transfer(writing);
                check(next);
                (writing ? write : read) = next;
                return;
            }
            // Wait for the peer's application data before TLS close_notify.
            if (tls_port && (sent < payload.size() || received < payload.size())) return;
            if (route && (writing || tls_port)) {
                fin = api->finish_write(scope, 1, stream, 3000, done, this);
                check(fin && !api->finish_write(scope, 1, stream, 3000, done, this));
                if (!tls_port) return;
            } else if (writing) {
                check(api->shutdown_write(scope, stream) && !api->shutdown_write(scope, stream));
                flags |= 1;
                return;
            }
            blocks[2].buffer.length = 0;
            eof = api->read(scope, 1, stream, &blocks[2], 1, 3000, done, this);
            pending = api->accept(scope, 1, listener, 60000, done, this);
            check(eof && pending);
        }

        static auto done(void* context, Id task, Id epoch, int status, Id stream, std::size_t count) noexcept -> void {
            auto& s = *static_cast<Tcp*>(context);
            check(task && !s.rt.cancel(s.scope, task) && epoch == 1);
            if (task == s.cancelled) {
                check(!std::exchange(s.cancelled_seen, true) && status == NX_TASK_CANCELLED && !stream && !count);
            } else if (task == s.dial && s.reject) {
                auto expected = s.reset ? NX_TASK_STALE : s.timeout ? NX_TASK_TIMEOUT : NX_TASK_FAILED;
                check(status == expected && !stream && !count);
                s.flags |= 3;
            } else if (task == s.fin) {
                check(status == NX_TASK_OK && stream == s.client && !count && !s.api->shutdown_write(s.scope, stream));
                s.flags |= 1;
            } else if (task == s.pending) {
                check(status == NX_TASK_STALE && !stream && !count);
                s.flags |= 4;
            } else if (task == s.eof) {
                check(status == NX_TASK_EOF && !count && stream == s.server &&
                      !s.api->park(s.scope, epoch, stream, 5000, nullptr, nullptr));
                s.flags |= 2;
            } else if (task == s.accepting || task == s.dial) {
                check(status == NX_TASK_OK && stream && !count);
                s.connected(task, stream);
            } else {
                check(task == s.write || task == s.read);
                check(status == (s.short_read && task == s.read ? NX_TASK_EOF : NX_TASK_OK));
                s.transferred(task == s.write, stream, count);
            }
        }

        auto changed() noexcept -> void {
            check(generation == 2 && !api->close(scope, listener) && !api->close(scope, server) && !api->close(scope, client));
        }
        auto stop() noexcept -> void {
            check(rt.pool->release(scope, ids.data(), ids.size()) && !rt.pool->release(scope, ids.data(), ids.size()));
        }
        auto finish() noexcept -> void {
            check(cancelled_seen && flags == (protect ? 15u : 7u));
        }
    };
}

NX_PLUGIN_ENTRY(tcp) {
    static constexpr auto descriptor = fixture::Runtime<fixture::Tcp>::descriptor(
        "test-tcp", NX_HOST_STREAM | NX_HOST_AUTH | NX_HOST_TLS);
    return &descriptor;
}
