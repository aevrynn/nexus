module;
#include "../../../include/nexus/protocol_control_http.h"
module control_api.plugin_routes;

import std;
import cli.svc_json;
import config.service_types;
import control_api.listener_user_cache;
import control_api.http_extra_routes;
import control_api.http_format;
import control_api.http_stream;
import relay;
import relay.module_loader;
import relay.plugin_options;

namespace control_api {
    namespace {
        using namespace http_detail;
        using Directory = relay::ListenerUserDirectory;
        using Account = relay::ListenerAccount;

        struct Handler {
            nx_control_http_v1 const* api;
            std::unique_ptr<void, void (*)(void*)> options;
        };

        // Preflight and startup both check the grant before calling prepare.
        // The host retains its cache path, bearer token and HTTP socket.
        auto prepare(config::PluginService const& service) -> std::expected<Handler, std::string> {
            auto const& spec = service.spec;
            if (spec.host || spec.native_datagrams)
                return std::unexpected("control-http cannot use stream, credential or packet settings");
            auto descriptor = relay::plugin_descriptor(spec.library, spec.protocol, NX_SERVICE);
            if (!descriptor) return std::unexpected(std::move(descriptor.error()));
            auto* api = nx_protocol_control_http(*descriptor);
            if (!nx_control_http_valid(api))
                return std::unexpected("service does not implement control-http");
            if (service.users != bool(api->flags & NX_CONTROL_HTTP_USERS))
                return std::unexpected(service.users ? "service does not accept users" : "service requires users=#true");
            Handler result{api, {nullptr, (*descriptor)->release}};
            if (!api->prepare) {
                if (!spec.options.empty() || spec.structured_options)
                    return std::unexpected("control-http service does not accept options");
            } else {
                relay::plugin::Options options;
                if (auto ok = options.assign(spec); !ok) return std::unexpected(std::move(ok.error()));
                result.options.reset(api->prepare(options.get()));
                if (!result.options) {
                    auto field = options.error();
                    return std::unexpected(field.empty() ? std::string("invalid control-http options")
                                                        : "invalid control-http option: " + field);
                }
            }
            return result;
        }

        auto text(std::string_view view) noexcept -> nx_option_text { return {view.data(), view.size()}; }
        auto view(nx_option_text field) noexcept -> std::string_view {
            if (!field.size || !field.data || field.size > PTRDIFF_MAX ||
                field.size > UINTPTR_MAX - reinterpret_cast<std::uintptr_t>(field.data)) return {};
            return {field.data, field.size};
        }
        auto reason(std::uint32_t status) noexcept -> std::string_view {
            switch (status) {
            case 200: return "OK";
            case 201: return "Created";
            case 202: return "Accepted";
            case 204: return "No Content";
            case 400: return "Bad Request";
            case 403: return "Forbidden";
            case 404: return "Not Found";
            case 405: return "Method Not Allowed";
            case 409: return "Conflict";
            case 413: return "Content Too Large";
            case 429: return "Too Many Requests";
            case 500: return "Internal Server Error";
            case 503: return "Service Unavailable";
            default: return {};
            }
        }

        // One synchronous request. The control thread is the directory's only
        // writer. Traffic may advance while the visitor renders its response.
        struct Exchange {
            Directory* directory;
            std::string_view origin;
            std::size_t limit;
            std::string response;
            std::uint32_t status{};
            bool visiting{}, clearing{}, failed{};
            std::vector<std::pair<Account const*, Account::StatDelta>> staged;

            [[nodiscard]] auto writable() const noexcept -> bool {
                return directory && !visiting && !clearing && !failed && !status;
            }
            static auto upsert(void* ctx, nx_option_text user, std::uint8_t const* key, std::size_t length,
                               int enabled, std::uint64_t quota, std::uint32_t mode) noexcept -> int {
                auto& self = *static_cast<Exchange*>(ctx);
                auto name = view(user);
                if (!self.writable() || !key || !length || length > 32 ||
                    length > UINTPTR_MAX - reinterpret_cast<std::uintptr_t>(key) ||
                    (enabled != 0 && enabled != 1)) return -1;
                auto action = Directory::Write::upsert;
                if (mode == NX_USER_CREATE) action = Directory::Write::create;
                else if (mode) {
                    if ((mode & ~(NX_USER_KEEP_ENABLED | NX_USER_KEEP_QUOTA)) != NX_USER_UPDATE) return -1;
                    action = Directory::Write::update;
                }
                try {
                    std::optional<bool> active;
                    std::optional<std::uint64_t> byte_limit;
                    if (!(mode & NX_USER_KEEP_ENABLED)) active = enabled != 0;
                    if (!(mode & NX_USER_KEEP_QUOTA)) byte_limit = quota;
                    switch (self.directory->upsert(name, {key, length}, active, byte_limit, action)) {
                    case Directory::Result::ok: return 0;
                    case Directory::Result::exists: return NX_USER_EXISTS;
                    case Directory::Result::missing: return NX_USER_NOT_FOUND;
                    default: return -1;
                    }
                } catch (...) { return -1; }
            }

            static auto remove(void* ctx, nx_option_text user) noexcept -> int {
                auto& self = *static_cast<Exchange*>(ctx);
                auto name = view(user);
                if (!self.writable() || !Directory::valid_username(name)) return -1;
                try { return self.directory->remove(name) ? 0 : NX_USER_NOT_FOUND; }
                catch (...) { return -1; }
            }

            static auto scan(void* ctx, nx_option_text user, int clear, void* visitor, nx_user_visit visit) noexcept -> int {
                auto& self = *static_cast<Exchange*>(ctx);
                auto name = view(user);
                if (!self.writable() || (user.size && !Directory::valid_username(name)) || !visit) return -1;
                struct Guard {
                    bool& visiting;
                    ~Guard() { visiting = false; }
                } guard{self.visiting};
                self.visiting = true;
                auto emit = [&](Account const& account) {
                    auto stats = account.stats();
                    nx_user_snapshot snapshot{
                        text(account.username), account.byte_quota.load(std::memory_order_relaxed),
                        stats.up_bytes, stats.down_bytes, stats.up_packets, stats.down_packets,
                        stats.tcp_sessions, stats.udp_sessions, account.enabled.load(std::memory_order_relaxed)
                    };
                    if (visit(visitor, &snapshot)) return false;
                    if (clear) self.staged.emplace_back(&account, stats);
                    return true;
                };
                try {
                    if (!name.empty()) {
                        auto account = self.directory->find(name);
                        if (!account) return NX_USER_NOT_FOUND;
                        if (!emit(*account)) return -1;
                    } else {
                        auto users = self.directory->snapshot();
                        for (auto const& account : *users)
                            if (!emit(*account)) { self.staged.clear(); return -1; }
                    }
                    self.clearing = clear != 0;
                    return 0;
                } catch (...) {
                    self.staged.clear();
                    return -1;
                }
            }

            static auto reply(void* ctx, std::uint32_t code, nx_option_text body) noexcept -> int {
                auto& self = *static_cast<Exchange*>(ctx);
                auto json = view(body);
                if (self.visiting || self.failed || self.status || json.size() != body.size ||
                    code < 200 || (code >= 300 && code < 400) || code >= 600 ||
                    (code == 204 && body.size) || (self.limit && body.size > self.limit)) {
                    self.failed = true;
                    return -1;
                }
                try {
                    self.response = inject_cors_headers(build_http_response(static_cast<int>(code),
                        reason(code), "application/json", json), self.origin);
                    if (!self.limit || self.response.size() <= self.limit) {
                        self.status = code;
                        return 0;
                    }
                } catch (...) {}
                self.failed = true;
                return -1;
            }
        };
    }

    struct PluginRoutes::State {
        Users users;
        ListenerUserCache cache;
        std::vector<Handler> handlers;
        std::vector<Route> routes;
    };

    PluginRoutes::PluginRoutes() noexcept = default;
    PluginRoutes::~PluginRoutes() = default;
    PluginRoutes::PluginRoutes(PluginRoutes&&) noexcept = default;
    auto PluginRoutes::operator=(PluginRoutes&&) noexcept -> PluginRoutes& = default;

    auto PluginRoutes::validate(config::PluginService const& service) -> std::expected<void, std::string> {
        if (auto handler = prepare(service); !handler) return std::unexpected(std::move(handler.error()));
        return {};
    }

    auto PluginRoutes::mount(config::ServicesConfig const& settings) -> std::expected<Users, std::string> {
        if (state_) return std::unexpected("control services already mounted");
        std::unique_ptr<State> next;
        bool users = false;
        for (auto const& service : settings.plugins) {
            if (service.control_http.empty()) continue;
            if (!next) next = std::make_unique<State>();
            auto handler = prepare(service);
            if (!handler) return std::unexpected(service.name + ": " + handler.error());
            users |= service.users;
            for (auto const& prefix : service.control_http) {
                if (!config::PluginService::valid_prefix(prefix))
                    return std::unexpected("invalid control service prefix");
                next->routes.push_back({prefix, next->handlers.size()});
            }
            next->handlers.push_back(std::move(*handler));
        }
        if (users != settings.listener_users.has_value())
            return std::unexpected("listener-users and service grants must be configured together");
        if (!next) return Users{};
        if (auto const& cfg = settings.listener_users) {
            next->users = std::make_shared<Directory>();
            auto loaded = next->cache.open(next->users, cfg->cache_path, cfg->cache_save_interval_ms);
            if (!loaded) return std::unexpected(std::move(loaded.error()));
        }
        state_ = std::move(next);
        return state_->users;
    }

    auto PluginRoutes::match(std::string_view path) const noexcept -> Route const* {
        if (state_) for (auto const& route : state_->routes)
            if (config::PluginService::matches(route.prefix, path)) return &route;
        return nullptr;
    }

    auto PluginRoutes::dispatch(Route const& route, http_detail::ParsedHttpRequest const& request,
                                std::string_view origin, std::size_t limit) const -> std::string {
        auto const& handler = state_->handlers[route.handler];
        auto path = request.path.substr(route.prefix.size());
        auto* directory = (handler.api->flags & NX_CONTROL_HTTP_USERS) ? state_->users.get() : nullptr;
        Exchange call{.directory = directory, .origin = origin, .limit = limit};
        nx_listener_users_v1 users{NX_LISTENER_USERS_ABI, sizeof(nx_listener_users_v1), &call,
                                   Exchange::upsert, Exchange::remove, Exchange::scan};
        nx_control_http_request args{
            NX_CONTROL_HTTP_ABI, sizeof(nx_control_http_request), text(request.method),
            text(path.empty() ? "/" : path), text(request.query), text(request.body),
            directory ? &users : nullptr, cli::service_json::strict_json_fields, &call, Exchange::reply, limit
        };
        if (handler.api->dispatch(handler.options.get(), &args) || !call.status || call.failed)
            return http_detail::inject_cors_headers(http_detail::json_error(500, "Internal Server Error", "service-failed",
                                                   "control service failed"), origin);
        if (call.clearing && call.status < 300)
            for (auto const& [account, reported] : call.staged) account->clear_stats(reported);
        return std::move(call.response);
    }

    auto PluginRoutes::poll(Time now) noexcept -> void {
        if (state_) state_->cache.poll(now);
    }

    auto PluginRoutes::next_poll_delay(Time now) const noexcept -> std::optional<std::chrono::milliseconds> {
        return state_ ? state_->cache.next_poll_delay(now) : std::nullopt;
    }
}
