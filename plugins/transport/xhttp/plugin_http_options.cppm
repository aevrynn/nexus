module;
#include <nexus/protocol_http_channel.h>
export module plugin.xhttp.http_options;
import std;
import plugin.xhttp.http_state;

namespace nexus::xhttp::channel {
    [[nodiscard]] auto view(nx_option_text text) noexcept -> std::string_view {
        return text.data ? std::string_view(text.data, text.size) : std::string_view{};
    }

    [[nodiscard]] auto set_path(nx_http_text input, std::string& path) -> bool {
        if (!input.data || !input.size || input.size > 1024 || input.data[0] != '/') return false;
        auto value = std::string_view(input.data, input.size);
        auto rest = value.substr(1);
        while (!rest.empty()) {
            auto split = rest.find('/');
            auto segment = rest.substr(0, split);
            if (segment.empty() || segment == "." || segment == ".." ||
                !std::ranges::all_of(segment, [](char c) {
                    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                        (c >= '0' && c <= '9') || std::string_view("-_.~").contains(c);
                })) return false;
            if (split == rest.npos) break;
            rest.remove_prefix(split + 1);
        }
        path.assign(value);
        if (path.back() != '/') path.push_back('/');
        return true;
    }
    [[nodiscard]] auto field(nx_option_node const& node) noexcept -> nx_option_value const* {
        if (node.tag.data || node.argument_count != 1 || node.property_count || node.child_count ||
            !node.arguments || node.arguments->tag.data) return nullptr;
        return node.arguments;
    }
    [[nodiscard]] auto number(nx_option_value const& arg) noexcept -> std::optional<std::uint32_t> {
        if (arg.kind == NX_OPTION_UINT && std::in_range<std::uint32_t>(arg.u64)) return arg.u64;
        if (arg.kind == NX_OPTION_INT && std::in_range<std::uint32_t>(arg.i64)) return arg.i64;
        return {};
    }
    [[nodiscard]] auto size(std::string_view text) noexcept -> std::optional<std::uint16_t> {
        if (text.empty()) return {};
        std::uint16_t result;
        auto last = text.data() + text.size();
        auto parsed = std::from_chars(text.data(), last, result);
        if (parsed.ec != std::errc{} || parsed.ptr != last || result > Policy::max_padding) return {};
        return result;
    }
    [[nodiscard]] auto range(Policy& policy, nx_option_value const& arg) noexcept -> bool {
        if (auto integer = number(arg); integer && *integer <= Policy::max_padding) {
            policy.minimum = policy.maximum = static_cast<std::uint16_t>(*integer);
            return true;
        }
        if (arg.kind != NX_OPTION_STRING) return false;
        auto s = view(arg.text);
        auto pos = s.find('-');
        if (pos == s.npos) return false;
        auto lo = size(s.substr(0, pos)), hi = size(s.substr(pos + 1));
        if (!lo || !hi || *lo > *hi) return false;
        policy.minimum = *lo;
        policy.maximum = *hi;
        return true;
    }
    [[nodiscard]] auto valid_header(std::string_view name) noexcept -> bool {
        constexpr std::array<std::string_view, 14> reserved{
            "host", "connection", "transfer-encoding", "content-length", "upgrade", "keep-alive",
            "proxy-connection", "te", "trailer", "referer", "x-accel-buffering", "cache-control",
            "content-type", ":authority"
        };
        return !name.empty() && name.size() <= 64 && !std::ranges::contains(reserved, name) &&
            std::ranges::all_of(name, [](char c) {
                return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
                       std::string_view("!#$%&'*+-.^_`|~").contains(c);
            });
    }

    [[nodiscard]] auto pool(PoolLimits& limits, nx_option_node const& node) -> bool {
        if (node.tag.data || node.argument_count || node.property_count || (node.child_count && !node.children))
            return false;
        std::set<std::string_view> seen;
        std::uint64_t lifetime = 0, reusable = 0;
        for (auto const& child : std::span(node.children, node.child_count)) {
            auto name = view(child.name);
            auto* arg = field(child);
            auto n = arg ? number(*arg) : std::nullopt;
            if (!n || !seen.insert(name).second) return false;
            if (name == "max-concurrency" && *n && *n <= 256) limits.concurrency = *n;
            else if (name == "max-connections" && *n && *n <= 64) limits.slots = *n;
            else if (name == "c-max-reuse-times" && *n <= 1000000) limits.reuses = *n;
            else if (name == "c-max-lifetime-ms" && *n <= 86400000) lifetime = std::uint64_t{*n} * 1000000;
            else if (name == "h-max-request-times" && *n <= 10000000) limits.requests = *n;
            else if (name == "h-max-reusable-secs" && *n <= 86400) reusable = std::uint64_t{*n} * 1000000000;
            else return false;
        }
        limits.lifetime_ns = lifetime && reusable ? std::min(lifetime, reusable) : lifetime + reusable;
        return true;
    }

    [[nodiscard]] auto option(Policy& policy, nx_channel_plan& plan, nx_option_node const& node, bool client)
        -> bool {
        auto name = view(node.name);
        if (client && name == "xmux") return pool(policy.pool, node);
        auto* arg = field(node);
        if (!arg) return false;
        auto text = arg->kind == NX_OPTION_STRING ? view(arg->text) : std::string_view{};
        if (name == "path" || (name == "download-path" && client)) {
            if (arg->kind != NX_OPTION_STRING) return false;
            auto& path = name == "path" ? policy.upload_path : policy.download_path;
            return set_path({arg->text.data, arg->text.size}, path);
        }
        if (name == "mode") {
            if (text == "auto") policy.mode = Mode::automatic;
            else if (text == "stream-one") policy.mode = Mode::duplex;
            else if (text == "packet-up") policy.mode = Mode::packet;
            else if (text == "stream-up") policy.mode = Mode::split;
            else return false;
        } else if (name == "no-grpc-header" && arg->kind == NX_OPTION_BOOL) {
            policy.no_grpc = bool(arg->boolean);
        } else if (name == "x-padding-bytes") return range(policy, *arg);
        else if (name == "x-padding-placement") {
            if (text == "referer") policy.placement = Placement::referer;
            else if (text == "query") policy.placement = Placement::query;
            else if (text == "header") policy.placement = Placement::header;
            else return false;
        } else if (name == "x-padding-header" && valid_header(text)) policy.field = text;
        else {
            auto n = number(*arg);
            if (!n) return false;
            if (name == "sc-max-each-post-bytes" && *n && *n <= 8 * 1024 * 1024) policy.max_body = *n;
            else if (name == "sc-max-buffered-posts" && *n && *n <= 256) plan.window = *n;
            else if (name == "max-sessions" && *n && *n <= 1024) plan.sessions = *n;
            else if (name == "buffer-bytes" && *n && *n <= 64 * 1024 * 1024) plan.buffer_bytes = *n;
            else if (name == "sc-min-posts-interval-ms" && *n <= 1000) plan.interval_ms = *n;
            else if (name == "pair-timeout-ms" && *n >= 100 && *n <= 120000) plan.pair_timeout_ms = *n;
            else return false;
        }
        return true;
    }
}

export namespace nexus::xhttp::channel {
    [[nodiscard]] auto prepare(nx_channel_config const* cfg, nx_channel_plan* plan) noexcept -> int try {
        if (!cfg || !plan || !nx_options_valid(cfg->options) || cfg->options->passwords ||
            (cfg->count && !cfg->headers) || (cfg->role != NX_INBOUND && cfg->role != NX_OUTBOUND) ||
            !cfg->upload || cfg->upload > 3 || !cfg->download || cfg->download > 3) return -1;
        *plan = {.buffer_bytes = 8 * 1024 * 1024, .interval_ms = 30, .pair_timeout_ms = 30000,
                 .window = 30, .sessions = 64};
        bool client = cfg->role == NX_OUTBOUND;
        auto policy = std::make_unique<Policy>();
        policy->upload_path = "/";
        if (cfg->separate) {
            if (!client) return nx_options_error(cfg->options, "download-settings");
            policy->download_path = "/";
        }
        std::set<std::string_view> seen;
        for (auto const& node : std::span(cfg->options->nodes, cfg->options->count)) {
            auto name = view(node.name);
            if ((name == "download-path" && !cfg->separate) || !seen.insert(name).second ||
                !option(*policy, *plan, node, client))
                return nx_options_error_at(cfg->options, node.name);
        }
        if (policy->max_body > plan->buffer_bytes) return nx_options_error(cfg->options, "buffer-bytes");
        for (auto const& header : std::span(cfg->headers, cfg->count)) {
            if (!header.name.data) return -1;
            std::string_view name(header.name.data, header.name.size);
            if (!valid_header(name) || name == "x-padding" ||
                (policy->placement == Placement::header && policy->field == name))
                return nx_options_error(cfg->options, "header");
        }
        auto& mode = policy->mode;
        if (client && mode == Mode::automatic) {
            if (cfg->upload == 1 || !cfg->authenticated) mode = Mode::packet;
            else mode = cfg->separate ? Mode::split : Mode::duplex;
        }
        if ((mode == Mode::duplex && (cfg->separate || cfg->upload == 1)) ||
            (mode == Mode::split && (cfg->upload == 1 || cfg->download == 1)))
            return nx_options_error(cfg->options, "mode");
        plan->mode = static_cast<std::uint8_t>(mode);
        plan->max_body = policy->max_body;
        plan->connections = policy->pool.slots;
        plan->concurrency = policy->pool.concurrency;
        plan->connection_reuses = policy->pool.reuses;
        plan->connection_requests = policy->pool.requests;
        plan->connection_lifetime_ms = static_cast<std::uint32_t>(policy->pool.lifetime_ns / 1000000);
        plan->policy = policy.release();
        return NX_READY;
    } catch (...) {
        return -1;
    }
}
