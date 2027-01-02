module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_services.h>
export module plugin.sntp;
import std;
import plugin.sntp.wire;

namespace sntp {
    namespace {
        using Clock = std::chrono::steady_clock;

        auto wall_ms() noexcept -> std::int64_t {
            using namespace std::chrono;
            return duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
        }

        auto remaining_ms(Clock::time_point deadline) noexcept -> std::uint32_t {
            using namespace std::chrono;
            auto left = ceil<milliseconds>(deadline - Clock::now()).count();
            return left > 0 ? static_cast<std::uint32_t>(left) : 0;
        }

        struct Service {
            nx_host_v1 const& host;
            nx_task_scope* scope{};
            nx_service_emit emit{};
            void* log_context{};
            std::string server;
            nx_ip_address literal{};
            std::uint16_t port = 123;
            std::uint32_t interval = 3'600'000, timeout = 3000;

            std::uint64_t generation{}, socket{};
            std::array<nx_ip_address, 8> addresses{};
            std::size_t next{}, count{};
            nx_udp_packet packet{};
            Nonce origin{};
            Clock::time_point deadline{}, peer_deadline{}, sent{};
            std::int64_t sent_wall{};
            bool reported_failure = false;

            explicit Service(nx_host_v1 const& h) noexcept : host(h) {}

            auto bind(nx_task_scope* worker, std::uint64_t epoch) noexcept -> int {
                if (!host.runtime->publish_wall_offset(worker, epoch, 0, 0)) return -1;
                scope = worker;
                return NX_READY;
            }

            auto start(std::uint64_t epoch) noexcept -> void {
                generation = epoch;
                socket = 0;
                packet = {};
                schedule(0);
            }

            auto schedule(std::uint32_t delay) noexcept -> void {
                auto task = host.runtime->schedule(scope, generation, delay,
                    [](void* data, std::uint64_t, std::uint64_t, int status, nx_ip_address const*, std::size_t) noexcept {
                        if (status == NX_TASK_OK) static_cast<Service*>(data)->sample();
                    }, this);
                if (!task && emit) emit(log_context, NX_LOG_ERROR, 4, 0);
            }

            auto sample() noexcept -> void {
                deadline = Clock::now() + std::chrono::milliseconds(timeout);
                next = count = 0;
                if (literal.family) {
                    addresses[count++] = literal;
                    return dial_next();
                }
                auto task = host.runtime->resolve(scope, generation, server.data(), server.size(), timeout,
                    [](void* data, std::uint64_t, std::uint64_t, int status, nx_ip_address const* peers, std::size_t size) noexcept {
                        auto& self = *static_cast<Service*>(data);
                        if (status == NX_TASK_STALE || status == NX_TASK_CANCELLED) return;
                        if (status == NX_TASK_OK) {
                            for (auto const& peer : std::span(peers, size)) {
                                if (peer.family != 4 && peer.family != 6) continue;
                                self.addresses[self.count++] = peer;
                                if (self.count == self.addresses.size()) break;
                            }
                        }
                        self.dial_next();
                    }, this);
                if (!task) complete({});
            }

            auto retire() noexcept -> void {
                if (auto lease = std::exchange(packet.lease, 0)) host.runtime->udp->release(scope, lease);
                if (auto id = std::exchange(socket, 0)) host.runtime->udp->close(scope, id);
            }

            auto dial_next() noexcept -> void {
                retire();
                while (next < count) {
                    auto left = remaining_ms(deadline);
                    if (!left) break;
                    left = std::max(1u, left / static_cast<std::uint32_t>(count - next));
                    peer_deadline = Clock::now() + std::chrono::milliseconds(left);
                    nx_socket_address peer{addresses[next++], port, 0};
                    auto task = host.runtime->udp->dial(scope, generation, &peer, nullptr, 0, left,
                        [](void* data, std::uint64_t, std::uint64_t, int status, std::uint64_t id, std::uint16_t) noexcept {
                            auto& self = *static_cast<Service*>(data);
                            if (status == NX_TASK_STALE || status == NX_TASK_CANCELLED) return;
                            if (status != NX_TASK_OK) return self.dial_next();
                            self.socket = id;
                            self.send();
                        }, this);
                    if (task) return;
                }
                complete({});
            }

            auto send() noexcept -> void {
                auto left = remaining_ms(peer_deadline);
                if (!left || host.secure_random(origin.data(), origin.size()) != 0 ||
                    std::ranges::all_of(origin, [](auto b) { return b == 0; }) ||
                    !host.runtime->udp->borrow(scope, 4096, &packet)) return dial_next();
                request(std::span<std::uint8_t, packet_size>(nx_buffer_data(&packet.buffer), packet_size), origin);
                packet.buffer.length = packet_size;
                sent = Clock::now();
                sent_wall = wall_ms();
                auto task = host.runtime->udp->send(scope, generation, socket, &packet, 1, left,
                    [](void* data, std::uint64_t, std::uint64_t, int status, nx_udp_packet const*, std::size_t n) noexcept {
                        auto& self = *static_cast<Service*>(data);
                        if (status == NX_TASK_STALE || status == NX_TASK_CANCELLED) return self.retire();
                        if (status == NX_TASK_OK && n == 1) return self.receive();
                        self.dial_next();
                    }, this);
                if (!task) dial_next();
            }

            auto receive() noexcept -> void {
                auto left = remaining_ms(peer_deadline);
                if (!left) return dial_next();
                packet.buffer.length = 0;
                auto task = host.runtime->udp->receive(scope, generation, socket, &packet, 1, left,
                    [](void* data, std::uint64_t, std::uint64_t, int status, nx_udp_packet const* incoming, std::size_t n) noexcept {
                        auto& self = *static_cast<Service*>(data);
                        if (status == NX_TASK_STALE || status == NX_TASK_CANCELLED) return self.retire();
                        if (status != NX_TASK_OK || n != 1) return self.dial_next();
                        auto const& bytes = incoming->buffer;
                        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - self.sent).count();
                        auto result = response({nx_buffer_data(&bytes), bytes.length}, self.origin, self.sent_wall,
                                               elapsed, wall_ms(), NX_WALL_OFFSET_MAX_MS);
                        if (result) return self.complete(result);
                        self.receive();
                    }, this);
                if (!task) dial_next();
            }

            auto complete(std::optional<Sample> result) noexcept -> void {
                retire();
                if (result && !result->stratum) {
                    if (emit) emit(log_context, NX_LOG_WARN, 3, 0);
                    return schedule(std::max(interval, 300'000u));
                }
                if (result && host.runtime->publish_wall_offset(scope, generation, static_cast<std::int32_t>(result->offset_ms),
                                                                interval * 2)) {
                    if (emit) emit(log_context, NX_LOG_INFO, 1, result->stratum);
                    reported_failure = false;
                    return schedule(interval);
                }
                if (!std::exchange(reported_failure, true) && emit) emit(log_context, NX_LOG_WARN, 2, 0);
                schedule(std::min(interval, 60'000u));
            }
        };

        auto configure(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options) noexcept -> void* try {
            auto* keys = nx_host_keys(host);
            if (!keys || role != NX_SERVICE || !nx_options_valid(options) || options->passwords || !host->secure_random)
                return nullptr;
            auto* runtime = host->runtime;
            if (!runtime || runtime->version != NX_RUNTIME_ABI || runtime->size < sizeof(nx_runtime_v1) ||
                !runtime->resolve || !runtime->schedule || !runtime->publish_wall_offset || !runtime->udp) return nullptr;
            auto& udp = *runtime->udp;
            if (udp.version != NX_UDP_ABI || udp.size < sizeof(nx_udp_v1) || !udp.dial || !udp.close || !udp.borrow ||
                !udp.release || !udp.send || !udp.receive) return nullptr;

            auto reject = [options](std::string_view field) -> void* {
                (void)nx_options_error_at(options, {field.data(), field.size()});
                return nullptr;
            };
            auto service = std::make_unique<Service>(*host);
            constexpr std::array<std::string_view, 4> names{"server", "port", "interval-ms", "timeout-ms"};
            std::array<bool, names.size()> seen{};
            for (auto const& node : std::span(options->nodes, options->count)) {
                auto name = std::string_view(node.name.data, node.name.size);
                auto pos = std::ranges::find(names, name);
                if (pos == names.end()) return reject("options");
                auto idx = static_cast<std::size_t>(pos - names.begin());
                if (std::exchange(seen[idx], true) || node.tag.data || node.argument_count != 1 ||
                    !node.arguments || node.property_count || node.child_count) return reject(*pos);
                auto const& arg = node.arguments[0];
                if (arg.tag.data || arg.file != NX_OPTION_NO_FILE) return reject(*pos);
                if (!idx) {
                    if (arg.kind != NX_OPTION_STRING || !arg.text.size || arg.text.size > 253) return reject(*pos);
                    std::string_view text{arg.text.data, arg.text.size};
                    if (text.find_first_of("\r\n\t ") != text.npos || text.find('\0') != text.npos) return reject(*pos);
                    auto family = keys->parse_ip(text.data(), text.size(), service->literal.bytes);
                    if (family == 4 || family == 6) service->literal.family = static_cast<std::uint8_t>(family);
                    else service->server = text;
                    continue;
                }
                auto number = arg.kind == NX_OPTION_UINT ? arg.u64 :
                    arg.kind == NX_OPTION_INT && arg.i64 >= 0 ? static_cast<std::uint64_t>(arg.i64) : 0;
                if (idx == 1 && number > 0 && number <= UINT16_MAX) service->port = static_cast<std::uint16_t>(number);
                else if (idx == 2 && number >= 10'000 && number <= NX_WALL_OFFSET_MAX_VALID_MS / 2)
                    service->interval = static_cast<std::uint32_t>(number);
                else if (idx == 3 && number >= 50 && number <= 30'000) service->timeout = static_cast<std::uint32_t>(number);
                else return reject(*pos);
            }
            if (!seen[0]) return reject("server");
            return service.release();
        } catch (...) { return nullptr; }

        constexpr nx_service_active_v1 active{
            NX_SERVICE_ACTIVE_ABI, sizeof(nx_service_active_v1),
            [](void* data, nx_task_scope* scope, std::uint64_t generation) noexcept {
                return static_cast<Service*>(data)->bind(scope, generation);
            }, NX_SERVICE_NEEDS_CLOCK_SOURCE | NX_SERVICE_NEEDS_LOCAL_DNS,
        };
        constexpr nx_service_v1 service{
            .version = NX_SERVICE_ABI, .size = sizeof(nx_service_v1),
            .start = [](void* data, void* context, nx_service_emit emit) noexcept {
                auto& state = *static_cast<Service*>(data);
                state.emit = emit;
                state.log_context = context;
                return NX_READY;
            },
            .stop = [](void* data) noexcept { static_cast<Service*>(data)->emit = nullptr; },
            .active = &active,
        };
        constexpr nx_lifecycle_v1 lifecycle{
            NX_RUNTIME_ABI, sizeof(nx_lifecycle_v1),
            [](void* data, nx_task_scope*, std::uint64_t epoch) noexcept { static_cast<Service*>(data)->start(epoch); },
            [](void* data, nx_task_scope*, std::uint64_t epoch) noexcept { static_cast<Service*>(data)->start(epoch); },
            [](void*, nx_task_scope*) noexcept {},
            [](void* data, nx_task_scope*) noexcept { static_cast<Service*>(data)->scope = nullptr; }
        };
        constexpr nx_configure_v1 settings{NX_CONFIGURE_ABI, sizeof(nx_configure_v1), configure};
        constexpr nx_extension extensions[]{{NX_CONFIGURE_EXTENSION, &settings}};
        constexpr nx_protocol_v4 descriptor{
            .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4), .capabilities = NX_SERVICE,
            .release = [](void* data) noexcept { delete static_cast<Service*>(data); },
            .lifecycle = &lifecycle, .service = &service,
            .extensions = extensions, .extension_count = std::size(extensions), .name = "sntp",
        };
    }
}

NX_PLUGIN_ENTRY(sntp) { return &sntp::descriptor; }
