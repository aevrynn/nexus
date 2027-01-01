module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_services.h>
export module plugin.derp;
import std;
import plugin.sdk.stun;
import plugin.derp.auth;
import plugin.derp.relay;

namespace derp {
    namespace {
        struct Service {
            Options const options;
            std::vector<nx_option_text> destinations, peer_endpoints;
            ServerKey server;
            Relay relay;
            nx_service_channel_v1 const* channel{};
            bool started{};

            Service(Options opts, nx_key_services_v1 const& keys)
                : options(std::move(opts)), server(keys) {
                destinations.reserve(options.urls.size());
                for (auto const& url : options.urls) destinations.push_back(text(url));
                peer_endpoints.reserve(options.endpoints.size());
                for (auto const& endpoint : options.endpoints) peer_endpoints.push_back(text(endpoint));
            }

            [[nodiscard]] auto now(this Service const& self) noexcept -> std::uint64_t {
                return self.server.keys.host->monotonic_ms();
            }
        };

        struct Session {
            Service& service;
            Channel channel;
            Peer peer;
            Decoder decoder;
            std::unique_ptr<Verification> pending;

            Session(Service& owner, std::uint64_t id) noexcept
                : service(owner), channel{*owner.channel}, peer{.id = id} {}

            ~Session() { service.relay.disconnect(channel, peer); }

            [[nodiscard]] auto join(this Session& self, Login const& login) -> int {
                auto& service = self.service;
                if (!service.relay.join(self.channel, self.peer, login.client, service.now(), service.options.limit))
                    return -1;
                return self.channel.send(self.peer.id, Type::server_info, login.nonce, login.sealed) ? NX_READY : -1;
            }

            [[nodiscard]] auto step(this Session& self, Bytes& data, nx_http_message const* response,
                                    nx_service_request& request) -> int {
                auto& service = self.service;
                auto const& options = service.options;
                if (response) {
                    if (!self.pending) return -1;
                    if (!Verification::accepts(self.channel, *response)) return self.pending->next(options, request);
                    auto authorized = std::move(self.pending);
                    return self.join(authorized->login);
                }
                // One arrival time per read, including coalesced packets.
                auto received = service.now();
                while (!data.empty()) {
                    auto frame = self.decoder.next(data);
                    if (!frame) return -1;
                    if (!*frame) break;
                    auto const& message = **frame;
                    if (message.type != Type::client_info) {
                        if (!service.relay.handle(self.channel, self.peer, message, received)) return -1;
                        continue;
                    }
                    // A local denial needs no expensive key exchange. Before
                    // any HTTP lookup, require proof of key possession.
                    Key key;
                    std::copy_n(message.payload.data(), key.size(), key.data());
                    auto local = permitted(options, self.channel, key);
                    if (!local && options.urls.empty()) return -1;
                    auto login = service.server.authenticate(self.channel, key, message.payload);
                    if (!login) return -1;
                    if (local) {
                        if (self.join(*login) != NX_READY) return -1;
                    } else {
                        self.pending = std::make_unique<Verification>(*login);
                        return self.pending->next(options, request);
                    }
                }
                return NX_READY;
            }
        };

        auto prepare(nx_host_v1 const* host, nx_options_v1 const* input) noexcept -> void* {
            auto keys = nx_host_keys(host);
            if (!keys || !keys->host->monotonic_ms || !nx_options_valid(input)) return nullptr;
            auto options = parse(*keys, *input);
            if (!options) {
                nx_options_error_at(input, text(options.error()));
                return nullptr;
            }
            return new Service(std::move(*options), *keys);
        }

        auto service(void* configuration) noexcept -> Service& {
            return *static_cast<Service*>(configuration);
        }

        auto route(void const*, nx_http_message const* request) noexcept -> int {
            if (request->version != 1) return 400;
            std::string_view method(request->method.data, request->method.size);
            std::string_view path(request->target.data, request->target.size);
            // Captive portal checks append a cache-busting query.
            path = path.substr(0, path.find('?'));
            if (path == "/derp/probe" || path == "/derp/latency-check")
                return method == "GET" || method == "HEAD" ? 200 : 404;
            if (method != "GET") return 404;
            if (path == "/generate_204") return 204;
            return path == "/derp" ? 101 : 404;
        }

        auto datagram(void*, nx_socket_address const* source, std::uint8_t const* input, std::size_t size,
                      nx_buffer* reply) noexcept -> int {
            auto transaction = nexus::stun::parse_binding_request({input, size}, std::nullopt);
            if (!transaction) return 0;
            auto message = nexus::stun::encode_response(*transaction,
                {source->ip.family, std::to_array(source->ip.bytes), source->port});
            if (!message) return 0;
            auto output = nx_buffer_append(reply, message->size);
            if (!output) return 0;
            std::ranges::copy(message->view(), output);
            return 1;
        }

        auto open(void* configuration, std::uint64_t id) noexcept -> void* {
            auto& owner = service(configuration);
            constexpr std::array<std::uint8_t, 8> magic{'D', 'E', 'R', 'P', 0xf0, 0x9f, 0x94, 0x91};
            if (!Channel{*owner.channel}.send(id, Type::server_key, magic, owner.server.pub)) return nullptr;
            return new Session(owner, id);
        }

        constexpr nx_service_listener_v2 listener{
            .version = NX_SERVICE_LISTENER_ABI, .size = sizeof(nx_service_listener_v2),
            .prepare = prepare,
            .plan = [](void const* state, nx_service_plan* out) noexcept {
                auto const& owner = *static_cast<Service const*>(state);
                *out = owner.options.plan(owner.destinations);
                out->peer_endpoints=owner.peer_endpoints.data();
                out->peer_endpoint_count=owner.peer_endpoints.size();
                return NX_READY;
            },
            .attach = [](void* state, nx_service_channel_v1 const* channel, nx_option_text file,
                         nx_service_identity* identity) noexcept {
                auto& owner = service(state);
                if (!owner.started || owner.channel || !channel || channel->version != NX_SERVICE_CHANNEL_ABI ||
                    channel->size < sizeof(*channel) || !channel->json || !channel->send ||
                    (!owner.options.endpoints.empty() && !channel->known_peer)) return -1;
                if (!owner.server.load({*channel}, file, !owner.options.state_file.empty(), *identity)) return -1;
                owner.channel = channel;
                return NX_READY;
            },
            .attached = [](void* state) noexcept { service(state).server.erase_initial(); },
            .route = route, .open = open,
            .step = [](void* state, std::uint8_t const* input, std::size_t size, std::size_t* consumed,
                       nx_http_message const* response, nx_service_request* request) noexcept {
                Bytes data{input, size};
                auto rc = static_cast<Session*>(state)->step(data, response, *request);
                *consumed = size - data.size();
                return rc;
            },
            .close = [](void* state) noexcept { delete static_cast<Session*>(state); },
            .timer = [](void* state, std::uint64_t now) noexcept {
                auto& owner = service(state);
                owner.relay.tick({*owner.channel}, now, owner.options.idle);
            },
            .datagram = datagram,
            .snapshot = [](void const* state, nx_service_metrics* out) noexcept {
                auto stats = static_cast<Service const*>(state)->relay.stats();
                *out = {stats.connected, stats.forwarded, stats.dropped, stats.pings};
            }
        };

        constexpr nx_service_v1 lifecycle{
            .version = NX_SERVICE_ABI, .size = sizeof(nx_service_v1),
            .start = [](void* state, void*, nx_service_emit) noexcept {
                return std::exchange(service(state).started, true) ? -1 : NX_READY;
            },
            .stop = [](void* state) noexcept {
                auto& owner = service(state);
                owner.started = false;
                owner.channel = nullptr;
                owner.server.clear();
                owner.relay = {};
            },
            .listener = &listener
        };

        constexpr nx_protocol_v4 descriptor{
            .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
            .capabilities = NX_SERVICE,
            .release = [](void* state) noexcept { delete static_cast<Service*>(state); },
            .service = &lifecycle, .name = "derp"
        };
    }
}

NX_PLUGIN_ENTRY(derp) { return &derp::descriptor; }
