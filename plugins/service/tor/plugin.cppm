module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_control.h>
export module plugin.tor;
import std;
import plugin.tor.socks;
import plugin.tor.control;

namespace tor {
    using Configuration = std::variant<socks::Policy, control::Service>;

    auto text(nx_option_text value) noexcept -> std::string_view {
        return value.size ? std::string_view{value.data, value.size} : std::string_view{};
    }
    auto view(std::string_view value) noexcept -> nx_option_text { return {value.data(), value.size()}; }

    auto prepare_outbound(nx_host_v1 const*, nx_options_v1 const* options) noexcept -> void* try {
        if (!nx_options_valid(options)) return nullptr;
        auto reject = [&](char const* field) -> void* {
            nx_options_error(options, field);
            return nullptr;
        };
        if (options->passwords) return reject("options");
        if (!nx_options_has_server(options)) return reject("server");
        auto host = text(options->server_host);
        if (host.contains('\0') || host.find_first_of("\r\n") != host.npos) return reject("server");
        std::optional<bool> isolate, remote;
        for (auto const& node : std::span{options->nodes, options->count}) {
            if (!node.name.data) return reject("options");
            auto name = text(node.name);
            if (name != "isolate-streams" && name != "allow-remote-socks") return reject("options");
            auto& setting = name == "isolate-streams" ? isolate : remote;
            if (setting || node.tag.data || node.argument_count != 1 || !node.arguments ||
                node.property_count || node.child_count || node.arguments->tag.data ||
                node.arguments->kind != NX_OPTION_BOOL || node.arguments->boolean > 1 ||
                node.arguments->file != NX_OPTION_NO_FILE)
                return reject(name == "isolate-streams" ? "isolate-streams" : "allow-remote-socks");
            setting = node.arguments->boolean != 0;
        }
        if (!remote.value_or(false) && host != "127.0.0.1" && host != "::1" && host != "localhost")
            return reject("allow-remote-socks");
        auto isolation = isolate.value_or(true) ? socks::Isolation::per_stream : socks::Isolation::shared;
        return std::make_unique<Configuration>(std::in_place_type<socks::Policy>, isolation).release();
    } catch (...) { return nullptr; }

    auto setup_step(void const* configuration, std::uint64_t* scratch, nx_destination const* target,
                    std::uint8_t* buffer, std::size_t capacity, std::size_t received, std::size_t* count) noexcept
        -> int {
        auto policy = std::get_if<socks::Policy>(static_cast<Configuration const*>(configuration));
        if (!policy || !scratch || !target || target->network != NX_TCP || !buffer || !count ||
            capacity < socks::capacity || received > capacity) return -1;
        socks::Destination destination{static_cast<socks::Family>(target->family),
                                       {target->host, target->length}, target->port};
        auto step = policy->advance(std::span<std::uint64_t, socks::words>{scratch, socks::words},
                                    destination, {buffer, capacity}, received);
        if (!step) return -1;
        *count = step->size;
        switch (step->action) {
        case socks::Action::read: return NX_READ;
        case socks::Action::write: return NX_WRITE;
        case socks::Action::ready: return NX_READY;
        }
        std::unreachable();
    }

    // Control consumes only its own KDL fields. A standalone SOCKS profile
    // never creates a service or retains any ControlPort credentials.
    [[nodiscard]] auto parse_settings(nx_options_v1 const& options) noexcept
        -> std::expected<control::Settings, control::Field> {
        using control::Field;
        auto const& fields = control::field_names;
        std::array<bool, control::field_names.size()> seen{};
        control::Settings result;
        for (auto const& node : std::span{options.nodes, options.count}) {
            if (!node.name.data) return std::unexpected(Field::options);
            auto found = std::ranges::find(fields, text(node.name));
            if (found == fields.end()) return std::unexpected(Field::options);
            auto index = static_cast<std::size_t>(found - fields.begin());
            auto field = static_cast<Field>(index);
            if (std::exchange(seen[index], true) || node.tag.data || node.argument_count != 1 ||
                !node.arguments || node.property_count || node.child_count || field == Field::options)
                return std::unexpected(field);
            auto const& argument = *node.arguments;
            if (argument.tag.data) return std::unexpected(field);
            if (field == Field::port) {
                if (argument.file != NX_OPTION_NO_FILE) return std::unexpected(field);
                std::uint64_t number;
                if (argument.kind == NX_OPTION_UINT) number = argument.u64;
                else if (argument.kind == NX_OPTION_INT && argument.i64 > 0)
                    number = static_cast<std::uint64_t>(argument.i64);
                else return std::unexpected(field);
                if (!number || number > UINT16_MAX) return std::unexpected(field);
                result.port = static_cast<std::uint16_t>(number);
            } else {
                if (argument.kind != NX_OPTION_STRING || !argument.text.data || !argument.text.size)
                    return std::unexpected(field);
                if (field == Field::host) {
                    if (argument.file != NX_OPTION_NO_FILE) return std::unexpected(field);
                    result.host = text(argument.text);
                    continue;
                }
                if (!result.password.empty() || !result.cookie.empty()) return std::unexpected(field);
                nx_option_text file{};
                if (nx_options_file(&options, &argument, &file) || !file.data || !file.size)
                    return std::unexpected(field);
                if (field == Field::cookie) result.cookie = text(file);
                else {
                    result.password = text(file);
                    if (result.password.ends_with('\n')) {
                        result.password.remove_suffix(1);
                        if (result.password.ends_with('\r')) result.password.remove_suffix(1);
                    }
                    if (result.password.empty()) return std::unexpected(field);
                }
            }
        }
        if (auto ok = result.validate(); !ok) return std::unexpected(ok.error());
        return result;
    }

    auto prepare_service(nx_options_v1 const* options, void** configuration) noexcept -> int try {
        if (!configuration) return -1;
        *configuration = nullptr;
        if (!nx_options_valid(options)) return -1;
        auto settings = parse_settings(*options);
        if (!settings) return nx_options_error(options, control::name(settings.error()));
        if (options->passwords && (options->passwords->count != 1 ||
            (settings->password.empty() && settings->cookie.empty()))) return nx_options_error(options, "options");
        *configuration = std::make_unique<Configuration>(std::in_place_type<control::Service>, *settings).release();
        return NX_READY;
    } catch (...) { return -1; }

    auto start(void* configuration, void*, nx_service_emit) noexcept -> int {
        auto service = std::get_if<control::Service>(static_cast<Configuration*>(configuration));
        return service && service->start() ? NX_READY : -1;
    }

    auto stop(void* configuration) noexcept -> void {
        if (auto service = std::get_if<control::Service>(static_cast<Configuration*>(configuration))) service->stop();
    }

    auto open_control(void const* config, std::uint32_t action, nx_option_text key,
                      nx_control_stream* stream) noexcept -> char const* {
        auto service = std::get_if<control::Service>(static_cast<Configuration const*>(config));
        if (!stream || !service || (!key.data && key.size)) return "invalid Tor control operation";
        *stream = {};
        control::Operation operation;
        switch (action) {
        case NX_CONTROL_QUERY_STATUS: operation = control::Operation::query; break;
        case NX_CONTROL_REFRESH_IDENTITY: operation = control::Operation::refresh; break;
        default: return "unsupported Tor control operation";
        }
        auto exchange = control::Exchange::open(*service, operation, text(key));
        if (!exchange) return control::diagnostic(exchange.error());
        *stream = {exchange->release(), view(service->host()), service->port()};
        return nullptr;
    }

    auto control_step(void* session, nx_option_text prefix, int eof, nx_control_result* result) noexcept -> int {
        if (!result) return -1;
        *result = {};
        if (!session || (prefix.size && !prefix.data) || prefix.size > control::max_reply) {
            result->error = control::diagnostic(control::Error::state);
            return -1;
        }
        auto& exchange = *static_cast<control::Exchange*>(session);
        auto step = exchange.advance(text(prefix), eof != 0);
        if (!step) {
            result->code = step.error().code;
            result->error = control::diagnostic(step.error().reason);
            return -1;
        }
        if (auto output = std::get_if<std::string_view>(&*step)) {
            result->output = view(*output);
            return NX_WRITE;
        }
        if (auto status = std::get_if<control::Status>(&*step)) {
            result->code = status->code;
            if (status->progress) {
                result->flags = NX_CONTROL_PROGRESS;
                result->progress = *status->progress;
            }
            return NX_READY;
        }
        return NX_READ_PREFIX;
    }

    constexpr nx_setup_v2 setup{
        NX_SETUP_ABI, sizeof(nx_setup_v2), socks::words, NX_SETUP_REMOTE_DOMAIN, prepare_outbound, setup_step
    };
    constexpr nx_service_v1 lifecycle{NX_SERVICE_ABI, sizeof(nx_service_v1), start, nullptr, stop};
    constexpr nx_control_v1 commands{
        NX_CONTROL_ABI, sizeof(nx_control_v1), NX_CONTROL_QUERY_STATUS | NX_CONTROL_REFRESH_IDENTITY,
        control::max_reply, prepare_service, open_control, control_step,
        [](void* session) noexcept { delete static_cast<control::Exchange*>(session); }
    };
    constexpr std::array extensions{
        nx_extension{NX_SETUP_EXTENSION, &setup},
        nx_extension{NX_CONTROL_EXTENSION, &commands}
    };
    constexpr nx_protocol_v4 descriptor{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_SERVICE | NX_OUTBOUND,
        .release = [](void* config) noexcept { delete static_cast<Configuration*>(config); },
        .handshake_capacity = socks::capacity,
        .service = &lifecycle,
        .extensions = extensions.data(), .extension_count = extensions.size(),
        .name = "tor"
    };
}

NX_PLUGIN_ENTRY(tor) { return &tor::descriptor; }
