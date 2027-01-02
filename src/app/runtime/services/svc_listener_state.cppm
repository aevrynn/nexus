module;
#include "../../../../include/nexus/protocol_services.h"
#include "../../../../include/nexus/protocol_websocket.h"
#include "../../../../include/nexus/protocol_websocket_upgrade.h"
export module cli.svc_listener_state;
import std;
import cli.svc_json;
import http.header;
import rulefile;
import relay.module_loader;
import websocket.frame;
import websocket.handshake;
import platform.os_fs;
import tls.profiles;
import tls.server_credential;
export import cli.svc_listener_http;

export namespace cli::service_listener {
    using service_json::json_fields;

    [[nodiscard]] inline auto valid(nx_service_plan const& plan, nx_service_listener_v2 const& api) noexcept -> bool {
        auto host = [](nx_socket_address const& address) {
            return (address.ip.family == 4 || address.ip.family == 6) && address.scope_id == 0;
        };
        auto clean = [](nx_option_text field) { return !field.size || (field.data && !view(field).contains('\0')); };
        if (!host(plan.stream) || !plan.handshake_ms ||
            (bool(plan.datagram.ip.family) != bool(plan.datagram_bytes)) ||
            (plan.datagram.ip.family && (!host(plan.datagram) || !api.datagram)) ||
            (plan.timer_ms && !api.timer) || (plan.url_count && !plan.urls) ||
            (plan.flags & ~(NX_SERVICE_WEBSOCKET | NX_SERVICE_TEXT_FRAMES | NX_SERVICE_PEER_DIRECTORY))) return false;
        if (bool(plan.certificate.size) != bool(plan.private_key.size)) return false;
        for (auto path : {plan.certificate, plan.private_key, plan.state_file})
            if (path.size && (!clean(path) || !std::filesystem::path(view(path)).is_absolute())) return false;
        if (plan.upgrade.size && !api.route) return false;
        if ((plan.flags & NX_SERVICE_WEBSOCKET) && !plan.upgrade.size) return false;
        for (auto token : {plan.upgrade, plan.subprotocol})
            if (token.size && (!clean(token) || !std::ranges::all_of(view(token), http::header_token))) return false;
        for (auto dest : std::span(plan.urls, plan.url_count))
            if (!clean(dest)) return false;
        if (bool(plan.flags & NX_SERVICE_PEER_DIRECTORY)!=bool(plan.peer_endpoint_count) ||
            plan.peer_endpoint_count>1024 || (plan.peer_endpoint_count && !plan.peer_endpoints)) return false;
        for (auto endpoint : std::span(plan.peer_endpoints,plan.peer_endpoint_count))
            if (!endpoint.size || endpoint.size>256 || !clean(endpoint)) return false;
        return true;
    }

    // Both startup and a trusted preflight use the same plan. Preparation
    // loads TLS credentials and validates every destination without binding,
    // creating a key file or starting the service.
    struct Binding {
        nx_service_plan plan{};
        websocket::Frames const* frames = nullptr;
        websocket::Handshake const* handshake = nullptr;
        std::optional<tls::ServerCredential> credential;
        std::vector<Destination> destinations;

        [[nodiscard]] static auto prepare(nx_service_listener_v2 const& api, void const* configuration)
            -> std::expected<Binding, std::string> {
            Binding result;
            auto& plan = result.plan;
            if (!nx_service_listener_valid(&api) || api.plan(configuration, &plan) != NX_READY ||
                !valid(plan, api)) return std::unexpected("invalid service listener plan");
            if (plan.flags & NX_SERVICE_WEBSOCKET) {
                auto module = relay::plugin_descriptor("module:websocket", {}, NX_TRANSPORT);
                if (!module) return std::unexpected(std::move(module.error()));
                result.frames = nx_protocol_websocket(*module);
                result.handshake = nx_protocol_websocket_upgrade(*module);
                if (!nx_websocket_valid(result.frames) || !nx_websocket_upgrade_valid(result.handshake))
                    return std::unexpected("missing WebSocket roles");
            }
#ifndef MCPP_FEATURE_MESH_ENDPOINT
            if (plan.flags & NX_SERVICE_PEER_DIRECTORY)
                return std::unexpected("endpoint peer directory unavailable in this build");
#endif
            if (plan.certificate.size) {
                auto credential = tls::load_server_credential(view(plan.certificate), view(plan.private_key));
                if (!credential) return std::unexpected("listener credentials: " + credential.error());
                result.credential.emplace(std::move(*credential));
            }
            result.destinations.reserve(plan.url_count);
            for (auto url : std::span(plan.urls, plan.url_count)) {
                auto dest = Destination::create(view(url));
                if (!dest) return std::unexpected(std::move(dest.error()));
                result.destinations.push_back(std::move(*dest));
            }
            return result;
        }
    };

    [[nodiscard]] inline auto attach(nx_service_listener_v2 const& api, void* configuration,
                                     nx_service_channel_v1 const& channel, std::string_view path)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::optional<rulefile::PrivateFile> existing;
        nx_option_text input{};
        if (!path.empty()) {
            std::error_code error;
            auto status = std::filesystem::symlink_status(path, error);
            if (error && error != std::errc::no_such_file_or_directory)
                return std::unexpected("cannot inspect service state file");
            if (std::filesystem::exists(status)) {
                auto file = rulefile::read_private_file(path);
                if (!file) return std::unexpected(std::move(file.error()));
                existing.emplace(std::move(*file));
                input = {existing->bytes().data(), existing->bytes().size()};
            }
        }
        struct Finish {
            nx_service_listener_v2 const& api;
            void* configuration;
            ~Finish() { api.attached(configuration); }
        } finish{api, configuration};
        nx_service_identity identity{};
        if (api.attach(configuration, &channel, input, &identity) != NX_READY)
            return std::unexpected("service rejected private state or listener capabilities");
        if (identity.key_size && !identity.public_key) return std::unexpected("missing service public key");
        if (identity.initial_state.size) {
            if (existing || path.empty() || !identity.initial_state.data)
                return std::unexpected("invalid initial service state");
            auto parent = std::filesystem::path(path).parent_path();
            if (auto made = platform::ensure_private_directory(parent); !made)
                return std::unexpected(std::move(made.error()));
            // A concurrent publisher cannot be overwritten. An absent file
            // and an inaccessible private file are deliberately distinct.
            if (auto saved = rulefile::publish_new_file(path, view(identity.initial_state)); !saved)
                return std::unexpected(std::move(saved.error()));
        }
        std::vector<std::uint8_t> key;
        if (identity.key_size) key.assign(identity.public_key, identity.public_key + identity.key_size);
        return key;
    }
}
