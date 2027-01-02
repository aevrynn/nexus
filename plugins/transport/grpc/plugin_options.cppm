module;
#include <nexus/protocol_http_record.h>
export module plugin.grpc.options;
import std;
import plugin.grpc.headers;
import plugin.grpc.message;

export namespace nexus::grpc_wire {
    inline constexpr std::uint32_t lite_response = 1;

    auto configure(nx_options_v1 const* options, nx_http_tunnel_bind const* bind, nx_http_tunnel_plan* output)
        noexcept -> void* {
        constexpr std::size_t max_budget = 64 * 1024 * 1024;
        nx_http_tunnel_plan plan{
            .input_window = 2 * 1024 * 1024,
            .output_bytes = 2 * 1024 * 1024,
            .library_bytes = 4 * 1024 * 1024,
            .record_bytes = max_hunk_bytes + 64,
            .payload_bytes = max_hunk_bytes,
        };
        if (!nx_options_valid(options) || !bind || !output || options->count > 24 ||
            (!bind->default_authority.data && bind->default_authority.size)) return nullptr;

        std::string_view service, authority;
        std::array<std::string_view, 24> names;
        std::size_t count = 0;
        for (auto const& node : std::span(options->nodes, options->count)) {
            auto invalid = [&] {
                nx_options_error_at(options, node.name);
                return nullptr;
            };
            if (!node.name.data || !node.name.size || node.tag.data || node.property_count || node.child_count ||
                node.argument_count != 1 || !node.arguments || node.arguments[0].tag.data)
                return invalid();
            auto key = std::string_view(node.name.data, node.name.size);
            if (std::ranges::contains(std::span(names).first(count), key)) return invalid();
            names[count++] = key;
            auto const& value = node.arguments[0];
            if (key == "service-name" || key == "authority" || key == "response-policy") {
                if (value.kind != NX_OPTION_STRING || !value.text.data) return invalid();
                auto text = std::string_view(value.text.data, value.text.size);
                if (key == "service-name") service = text;
                else if (key == "authority") {
                    if (text.empty()) return invalid();
                    authority = text;
                } else {
                    if (!bind->client || (text != "standard" && text != "sing-box-lite")) return invalid();
                    if (text == "sing-box-lite") plan.response_flags |= lite_response;
                }
                continue;
            }
            if (key == "permit-without-stream") {
                if (value.kind != NX_OPTION_BOOL || value.boolean > 1) return invalid();
                plan.permit_without_stream = static_cast<std::uint8_t>(value.boolean);
                continue;
            }

            std::uint64_t number = 0;
            if (value.kind == NX_OPTION_UINT) number = value.u64;
            else if (value.kind == NX_OPTION_INT && value.i64 >= 0) number = static_cast<std::uint64_t>(value.i64);
            else return invalid();
            if (key == "idle-timeout-ms" || key == "ping-timeout-ms") {
                if (number > 3600000) return invalid();
                auto& timeout = key == "idle-timeout-ms" ? plan.idle_timeout_ms : plan.ping_timeout_ms;
                timeout = static_cast<std::uint32_t>(number);
            } else if (key == "max-concurrent-streams") {
                if (number > std::numeric_limits<std::uint32_t>::max()) return invalid();
                plan.max_concurrent_streams = static_cast<std::uint32_t>(number);
            } else if (key == "max-sessions") {
                if (!bind->client || number > std::numeric_limits<std::size_t>::max()) return invalid();
                plan.max_sessions = static_cast<std::size_t>(number);
            } else {
                constexpr std::array<std::pair<std::string_view, std::size_t nx_http_tunnel_plan::*>, 5> sizes{{
                    {"input-window", &nx_http_tunnel_plan::input_window},
                    {"message-bytes", &nx_http_tunnel_plan::record_bytes},
                    {"hunk-bytes", &nx_http_tunnel_plan::payload_bytes},
                    {"output-bytes", &nx_http_tunnel_plan::output_bytes},
                    {"library-bytes", &nx_http_tunnel_plan::library_bytes},
                }};
                auto member = std::ranges::find(sizes, key, &decltype(sizes)::value_type::first);
                if (member == sizes.end() || !number || number > std::numeric_limits<std::int32_t>::max()) return invalid();
                plan.*member->second = static_cast<std::size_t>(number);
            }
        }
        auto invalid = [&](char const* key) {
            nx_options_error(options, key);
            return nullptr;
        };
        if (plan.payload_bytes > max_hunk_bytes) return invalid("hunk-bytes");
        if (plan.record_bytes > max_message_bytes || plan.record_bytes < plan.payload_bytes + 4)
            return invalid("message-bytes");
        if (plan.input_window < plan.record_bytes + 5) return invalid("input-window");
        if (plan.library_bytes > max_budget) return invalid("library-bytes");
        if (plan.output_bytes < 8 || plan.output_bytes > max_budget) return invalid("output-bytes");

        auto const out = plan.output_bytes;
        auto payload = out >= 16384 + 9 ? out - 9 :
            out >= 128 + 8 ? std::min<std::size_t>(16383, out - 8) :
            std::min<std::size_t>(127, out - 7);
        plan.output_payload = std::min(plan.payload_bytes, payload);

        if (authority.empty() && bind->client && bind->default_authority.data)
            authority = {bind->default_authority.data, bind->default_authority.size};
        try {
            std::string bracketed;
            if (!authority.empty() && authority.front() != '[' && std::ranges::count(authority, ':') > 1) {
                bracketed.reserve(authority.size() + 2);
                bracketed.append("[").append(authority).append("]");
                authority = bracketed;
            }
            auto profile = RequestProfile::create(service, authority, bind->secure != 0);
            if (!profile) return invalid(profile.error() == HeaderStatus::path ? "service-name" : "authority");
            auto* result = new RequestProfile(std::move(*profile));
            *output = plan;
            return result;
        } catch (...) { return nullptr; }
    }
}
