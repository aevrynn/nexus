module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_services.h>
export module plugin.reversetunnel;
import std;
import plugin.reversetunnel.state;
import plugin.reversetunnel.wire;

namespace reverse_tunnel {
    namespace {
        constexpr auto fields = std::to_array<std::string_view>({
            "mode", "token", "control-host", "expose-host", "target-host", "control-port",
            "expose-port", "target-port", "heartbeat-timeout-ms", "max-streams"
        });

        auto text(nx_option_text view) noexcept -> std::string_view {
            return view.size ? std::string_view(view.data, view.size) : std::string_view{};
        }

        auto number(nx_option_value const& value) noexcept -> std::optional<std::uint64_t> {
            if (value.kind == NX_OPTION_UINT) return value.u64;
            if (value.kind == NX_OPTION_INT && value.i64 >= 0) return static_cast<std::uint64_t>(value.i64);
            return {};
        }

        auto endpoint(nx_key_services_v1 const& keys, std::string_view ip, nx_socket_address& out) noexcept -> bool {
            auto family = keys.parse_ip(ip.data(), ip.size(), out.ip.bytes);
            if (family != 4 && family != 6) return false;
            out.ip.family = static_cast<std::uint8_t>(family);
            return true;
        }

        auto configure(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options) noexcept -> void* try {
            auto* keys = nx_host_keys(host);
            if (!keys || role != NX_SERVICE || !nx_options_valid(options) || options->passwords) return nullptr;
            auto* runtime = host->runtime;
            if (!runtime || runtime->version != NX_RUNTIME_ABI ||
                runtime->size < offsetof(nx_runtime_v1, tcp) + sizeof(runtime->tcp) ||
                !runtime->schedule || !runtime->cancel || !runtime->pool ||
                runtime->pool->version != NX_POOL_ABI || runtime->pool->size < sizeof(nx_pool_v1) ||
                !runtime->pool->borrow || !runtime->pool->release || !nx_tcp_has_exact_io(runtime->tcp) ||
                !runtime->tcp->listen || !runtime->tcp->accept || !runtime->tcp->dial ||
                !runtime->tcp->read || !runtime->tcp->shutdown_write || !runtime->tcp->close) return nullptr;

            auto reject = [&](std::string_view field) -> void* {
                (void)nx_options_error_at(options, {field.data(), field.size()});
                return nullptr;
            };
            std::array<bool, fields.size()> seen{};
            auto state = std::make_unique<State>(*keys, *runtime);
            auto& settings = state->settings;
            for (auto* address : {&settings.control, &settings.expose, &settings.target})
                (void)endpoint(*keys, "127.0.0.1", *address);
            auto addresses = std::array{&settings.control, &settings.expose, &settings.target};

            for (auto const& node : std::span{options->nodes, options->count}) {
                auto name = text(node.name);
                auto found = std::ranges::find(fields, name);
                if (found == fields.end()) return reject("options");
                auto index = static_cast<std::size_t>(found - fields.begin());
                if (std::exchange(seen[index], true) || node.tag.data || node.argument_count != 1 ||
                    !node.arguments || node.property_count || node.child_count) return reject(*found);
                auto const& value = node.arguments[0];
                if (value.tag.data || value.file != NX_OPTION_NO_FILE) return reject(*found);
                if (index < 5) {
                    if (value.kind != NX_OPTION_STRING) return reject(*found);
                    auto setting = text(value.text);
                    if (index == 0) {
                        if (setting != "server" && setting != "client") return reject(*found);
                        settings.server = setting == "server";
                    } else if (index == 1) {
                        if (setting.empty() || setting.size() > token_limit) return reject(*found);
                        settings.token = setting;
                    } else if (!endpoint(*keys, setting, *addresses[index - 2])) return reject(*found);
                    continue;
                }
                auto setting = number(value);
                if (!setting) return reject(*found);
                if (index < 8) {
                    if (*setting > UINT16_MAX) return reject(*found);
                    addresses[index - 5]->port = static_cast<std::uint16_t>(*setting);
                } else if (index == 8) {
                    if (!*setting || *setting > 86400000) return reject(*found);
                    settings.heartbeat_ms = static_cast<std::uint32_t>(*setting);
                } else {
                    if (*setting > SIZE_MAX) return reject(*found);
                    settings.max_streams = static_cast<std::size_t>(*setting);
                }
            }
            if (!seen[1]) return reject("token");
            if (!settings.server) {
                if (!settings.control.port) return reject("control-port");
                if (!settings.target.port) return reject("target-port");
            } else {
                auto* bytes = reinterpret_cast<std::uint8_t*>(settings.token.data());
                auto& digest = state->token_digest;
                auto rc = keys->digest(NX_SHA256, {bytes, settings.token.size()}, {}, digest.data(), digest.size());
                keys->host->crypto->cleanse(bytes, settings.token.size());
                settings.token.clear();
                if (rc) return nullptr;
            }
            return state.release();
        } catch (...) { return nullptr; }

        constexpr nx_service_active_v1 active{
            NX_SERVICE_ACTIVE_ABI, sizeof(nx_service_active_v1),
            [](void* ptr, nx_task_scope* scope, std::uint64_t generation) noexcept {
                return static_cast<State*>(ptr)->bind(scope, generation);
            }, 0,
        };

        constexpr nx_service_v1 service{
            .version = NX_SERVICE_ABI, .size = sizeof(nx_service_v1),
            .start = [](void* ptr, void* context, nx_service_emit emit) noexcept {
                auto& state = *static_cast<State*>(ptr);
                state.context = context;
                state.emit = emit;
                return NX_READY;
            },
            .stop = [](void* ptr) noexcept { static_cast<State*>(ptr)->emit = nullptr; },
            .active = &active,
        };

        constexpr nx_lifecycle_v1 lifecycle{
            NX_RUNTIME_ABI, sizeof(nx_lifecycle_v1),
            [](void* ptr, nx_task_scope*, std::uint64_t generation) noexcept { static_cast<State*>(ptr)->start(generation); },
            [](void* ptr, nx_task_scope*, std::uint64_t generation) noexcept { static_cast<State*>(ptr)->start(generation); },
            [](void* ptr, nx_task_scope*) noexcept { static_cast<State*>(ptr)->stop(); },
            [](void* ptr, nx_task_scope*) noexcept { static_cast<State*>(ptr)->io.scope = nullptr; }
        };

        constexpr nx_configure_v1 settings{NX_CONFIGURE_ABI, sizeof(nx_configure_v1), configure};
        constexpr nx_extension extensions[]{{NX_CONFIGURE_EXTENSION, &settings}};
        constexpr nx_protocol_v4 descriptor{
            .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4), .capabilities = NX_SERVICE,
            .release = [](void* ptr) noexcept { delete static_cast<State*>(ptr); },
            .lifecycle = &lifecycle, .service = &service,
            .extensions = extensions, .extension_count = std::size(extensions), .name = "reversetunnel"
        };
    }
}

NX_PLUGIN_ENTRY(reversetunnel) { return &reverse_tunnel::descriptor; }
