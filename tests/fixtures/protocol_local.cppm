module;
#include <nexus/protocol_plugin.h>
export module fixture.local;
import std;
import fixture.worker;

namespace fixture {
    struct Local : Worker {
        using Worker::Worker;
        unsigned live = 0, parked = 0;

        auto prepare(nx_host_v1 const&, Text options) const noexcept -> bool {
            return options == "server" && nx_tcp_has_reuse(rt.tcp) && rt.pool &&
                   rt.pool->version == NX_POOL_ABI && rt.pool->size >= sizeof(nx_pool_v1);
        }
        auto start() noexcept -> void {}
        auto changed() noexcept -> void { check(!parked); }
        auto stop() noexcept -> void {}
        auto finish() noexcept -> void { check(!live && !parked); }

        static auto retire(void* context, Id ticket) noexcept -> void {
            auto& w = *static_cast<Local*>(context);
            nx_scope_stats_v1 stats;
            check(ticket && w.parked && !w.rt.snapshot(w.scope, &stats));
            --w.parked;
        }

        struct Request {
            Local& owner;
            Id stream;
            nx_block_lease data{};
            Id task = 0;

            ~Request() {
                check(owner.rt.pool->release(owner.scope, &data.lease, 1));
                owner.rt.tcp->close(owner.scope, stream);
                check(owner.live);
                --owner.live;
            }

            static auto sent(void* context, Id task, Id epoch, int status, Id stream, std::size_t size) noexcept -> void {
                std::unique_ptr<Request> r(static_cast<Request*>(context));
                check(task && task == r->task && stream == r->stream);
                if (status == NX_TASK_OK) check(epoch == r->owner.generation && size == 1);
            }

            static auto received(void* context, Id task, Id epoch, int status, Id stream, std::size_t size) noexcept -> void {
                std::unique_ptr<Request> r(static_cast<Request*>(context));
                check(task && task == r->task && stream == r->stream);
                if (status != NX_TASK_OK) return;
                auto& w = r->owner;
                auto& tcp = *w.rt.tcp;
                check(epoch == w.generation && size == 1);
                auto& b = r->data.buffer;
                b.length = size;
                auto& command = *nx_buffer_data(&b);
                auto delay = command == 'E' ? 1u : 60000u;
                auto ticket = tcp.park(w.scope, epoch, stream, delay, retire, &w);
                check(ticket);
                ++w.parked;
                switch (command) {
                case 'D':
                    check(tcp.discard(w.scope, epoch, ticket));
                    check(!tcp.discard(w.scope, epoch, ticket) && !tcp.resume(w.scope, epoch, ticket));
                    return;
                case 'E': case 'N': return;
                default: break;
                }
                r->stream = tcp.resume(w.scope, epoch, ticket);
                check(r->stream && r->stream != stream && w.parked);
                --w.parked;
                command ^= static_cast<Byte>(epoch);
                r->task = tcp.write(w.scope, epoch, r->stream, &r->data, 1, 3000, sent, r.get());
                check(r->task);
                r.release();
            }
        };

        static auto accept(void* cfg, Scope* scope, Id gen, Id stream) noexcept -> int {
            auto& w = *static_cast<Local*>(cfg);
            check(scope == w.scope && gen == w.generation && stream && !w.stopping);
            auto request = std::unique_ptr<Request>(new Request{w, stream});
            ++w.live;
            std::size_t capacity = 1;
            check(w.rt.pool->borrow(scope, &capacity, &request->data, 1));
            auto& b = request->data.buffer;
            b.offset = b.capacity - 1;
            // The ownership transfer is provisional until accept returns.
            check(!w.rt.tcp->park(scope, gen, stream, 10000, nullptr, nullptr));
            request->task = w.rt.tcp->read(scope, gen, stream, &request->data, 1, 3000, Request::received, request.get());
            check(request->task);
            request.release();
            return NX_READY;
        }
    };
}

NX_PLUGIN_ENTRY(local) {
    using Runtime = fixture::Runtime<fixture::Local>;
    static constexpr nx_transport_v1 transport{
        .version = NX_TRANSPORT_ABI, .size = sizeof(nx_transport_v1), .accept_local = fixture::Local::accept,
    };
    static constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4), .capabilities = NX_INBOUND | NX_LOCAL_SERVICE,
        .release = Runtime::release, .lifecycle = &Runtime::life, .transport = &transport,
        .extensions = &Runtime::factory_entry, .extension_count = 1, .name = "test-local",
    };
    return &descriptor;
}
