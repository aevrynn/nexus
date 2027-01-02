module;
#include <nexus/protocol_http2_stream.h>
#include <nexus/protocol_multiplex.h>
export module plugin.h2mux.profile;
import std;

export namespace nexus::h2mux {
    struct Profile {
        nx_host_v1 const& host;
        nx_http2_stream_host_v1 const& h2;
        bool client, padding = false;
        nx_http2_stream_plan plan{.stream_window = 256 * 1024, .memory_bytes = 16 * 1024 * 1024, .max_write = 32768};
    };
    auto prepare(nx_host_v1 const*, nx_http2_stream_host_v1 const*, std::uint32_t, nx_options_v1 const*,
                 nx_multiplex_policy*) noexcept -> void*;
    auto release(void*) noexcept -> void;
}

module :private;

namespace nexus::h2mux {
    auto prepare(nx_host_v1 const* host, nx_http2_stream_host_v1 const* h2, std::uint32_t role,
                 nx_options_v1 const* options, nx_multiplex_policy* policy) noexcept -> void* {
        if (!host || host->version != NX_HOST_ABI || host->size < offsetof(nx_host_v1, secure_random) +
            sizeof(host->secure_random) || !host->secure_random || !nx_http2_stream_host_valid(h2) ||
            !nx_options_valid(options) || !policy || (role != NX_INBOUND && role != NX_OUTBOUND)) return nullptr;
        try {
            auto result = std::make_unique<Profile>(Profile{*host, *h2, role == NX_OUTBOUND});
            *policy = {.max_sessions = 4, .idle_timeout_ms = 120000, .check_interval_ms = 2000,
                       .open_timeout_ms = 10000, .write_timeout_ms = 10000};
            bool padding = false, streams = false, sessions = false;
            for (auto const& option : std::span(options->nodes, options->count)) {
                if (option.tag.data || option.argument_count != 1 || !option.arguments ||
                    option.arguments->tag.data || option.property_count || option.child_count || !option.name.data)
                    return nx_options_error_at(options, option.name), nullptr;
                auto name = std::string_view(option.name.data, option.name.size);
                auto const& value = *option.arguments;
                auto number = value.kind == NX_OPTION_UINT ? value.u64 :
                    (value.kind == NX_OPTION_INT && value.i64 >= 0) ? static_cast<std::uint64_t>(value.i64) : UINT64_MAX;
                if (name == "padding" && value.kind == NX_OPTION_BOOL && !std::exchange(padding, true))
                    result->padding = value.boolean;
                else if (name == "max-streams" && number <= UINT32_MAX && !std::exchange(streams, true))
                    policy->max_streams = result->plan.max_streams = static_cast<std::uint32_t>(number);
                else if (name == "max-connections" && number && number <= UINT32_MAX && !std::exchange(sessions, true))
                    policy->max_sessions = static_cast<std::size_t>(number);
                else return nx_options_error_at(options, option.name), nullptr;
            }
            return result.release();
        } catch (...) { return nullptr; }
    }

    auto release(void* config) noexcept -> void { delete static_cast<Profile*>(config); }
}
