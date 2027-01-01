module;
#include <nexus/protocol_http.h>
export module plugin.naive.options;
import std;
import plugin.naive.frames;

export namespace naive {
    constexpr auto text(std::string_view value) noexcept -> nx_http_text {
        return {value.data(), value.size()};
    }

    constexpr auto view(nx_http_text value) noexcept -> std::string_view {
        return value.size ? std::string_view{value.data, value.size} : std::string_view{};
    }

    constexpr auto lower(char c) noexcept -> char {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    }

    constexpr auto equal_header(std::string_view name, std::string_view lowercase) noexcept -> bool {
        return name.size() == lowercase.size() &&
               std::ranges::equal(name, lowercase, {}, lower);
    }

    struct Profile {
        decltype(nx_host_v1::secure_random) random;
        nx_http_basic basic;
        bool inbound, padding = true;
        std::uint16_t fallback_status = 404;
        std::vector<std::pair<std::string, std::string>> extra;
    };

    [[nodiscard]] auto prepare(nx_host_v1 const* host, nx_http_config const* config,
                               nx_http_plan* plan, void** instance) noexcept -> int;
}

namespace naive {
    namespace {
        constexpr auto value(nx_option_text t) noexcept -> std::string_view {
            return t.size ? std::string_view{t.data, t.size} : std::string_view{};
        }

        constexpr auto token(unsigned char c) noexcept -> bool {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                   std::string_view{"!#$%&'*+-.^_`|~"}.contains(static_cast<char>(c));
        }

        constexpr auto reserved(std::string_view name) noexcept -> bool {
            constexpr std::string_view fields[]{
                "host", "connection", "proxy-connection", "keep-alive", "transfer-encoding",
                "upgrade", "te", "proxy-authorization", "padding", "padding-type-request", "content-length"
            };
            return std::ranges::contains(fields, name);
        }

        constexpr auto integer(nx_option_value const& arg) noexcept -> std::optional<std::uint64_t> {
            if (arg.kind == NX_OPTION_UINT) return arg.u64;
            if (arg.kind == NX_OPTION_INT && arg.i64 >= 0) return static_cast<std::uint64_t>(arg.i64);
            return {};
        }

        struct Options {
            Profile& profile;
            nx_http_plan& plan;
            std::size_t header_bytes = 0;
            bool padding = false, status = false;

            [[nodiscard]] auto add_header(this Options& self, nx_option_value const& key,
                                          nx_option_value const& field) -> bool {
                if (key.kind != NX_OPTION_STRING || field.kind != NX_OPTION_STRING) return false;
                auto name = value(key.text), content = value(field.text);
                if (name.empty() || name.size() > 64 || !std::ranges::all_of(name, token) ||
                    content.size() > 4096 || std::ranges::any_of(content, [](unsigned char c) {
                        return (c < 32 && c != '\t') || c == 127;
                    })) return false;
                self.header_bytes += name.size() + content.size() + 32;
                if (self.header_bytes > 16384) return false;
                std::string normalized(name);
                std::ranges::transform(normalized, normalized.begin(), lower);
                if (reserved(normalized) || std::ranges::any_of(self.profile.extra, [&](auto const& item) {
                        return item.first == normalized;
                    })) return false;
                self.profile.extra.emplace_back(std::move(normalized), content);
                return true;
            }

            [[nodiscard]] auto consume(this Options& self, nx_option_node const& node) -> bool {
                auto name = value(node.name);
                auto extra = name == "extra-header";
                if (node.tag.data || node.property_count || node.child_count ||
                    node.argument_count != (extra ? 2u : 1u) || !node.arguments) return false;
                auto const& arg = node.arguments[0];
                if (arg.tag.data) return false;
                if (name == "padding") {
                    if (arg.kind != NX_OPTION_BOOL || std::exchange(self.padding, true)) return false;
                    self.profile.padding = arg.boolean;
                    return true;
                }
                if (self.profile.inbound) {
                    auto code = integer(arg);
                    if (name != "fallback-status" || !code || (*code != 200 && *code != 404) ||
                        std::exchange(self.status, true)) return false;
                    self.profile.fallback_status = static_cast<std::uint16_t>(*code);
                    return true;
                }
                if (extra) return !node.arguments[1].tag.data && self.add_header(arg, node.arguments[1]);
                if (name == "stream-receive-window" || name == "connection-receive-window") {
                    auto& target = name == "stream-receive-window" ? self.plan.stream_window : self.plan.connection_window;
                    auto n = integer(arg);
                    if (target || !n || *n < 65536 || *n > 64 * 1024 * 1024) return false;
                    target = static_cast<std::size_t>(*n);
                    return true;
                }
                return false;
            }
        };
    }

    auto prepare(nx_host_v1 const* host, nx_http_config const* config,
                 nx_http_plan* plan, void** instance) noexcept -> int {
        if (!host || host->version != NX_HOST_ABI || host->size < offsetof(nx_host_v1, secure_random) +
            sizeof(host->secure_random) || !host->secure_random ||
            !config || config->version != NX_HTTP_STREAM_ABI || config->size < sizeof(*config) ||
            !plan || !instance || !nx_options_valid(config->options)) return -1;
        bool inbound = config->role == NX_INBOUND;
        auto options = config->options;
        if ((!inbound && config->role != NX_OUTBOUND) || !config->versions ||
            (config->versions & ~(NX_HTTP_H2 | NX_HTTP_H3)) || (!inbound && !std::has_single_bit(config->versions)))
            return nx_options_error(options, "protocol");
        if (inbound ? !config->basic.verify : !config->basic.authorization.size)
            return nx_options_error(options, "authentication");
        auto profile = std::make_unique<Profile>(host->secure_random, config->basic, inbound);
        *plan = {.reused_open_ms = 3000, .handshake_ms = 10000,
                 .io_ms = 300000, .close_ms = 30000, .pool_idle_ms = 120000};
        if (inbound && (config->versions & NX_HTTP_H2)) plan->h1_prefix_bytes = 4096;
        plan->h3_datagrams = inbound && (config->versions & NX_HTTP_H3);
        Options parser{*profile, *plan};
        for (auto const& field : std::span(options->nodes, options->count))
            if (!parser.consume(field)) return nx_options_error_at(options, field.name);
        if (plan->stream_window > plan->connection_window || (plan->connection_window && !plan->stream_window))
            return nx_options_error(options, "stream-receive-window");
        if (config->versions == NX_HTTP_H3 && plan->connection_window &&
            plan->connection_window + 65536 > config->native_bytes)
            return nx_options_error(options, "native-bytes");
        // A listener can always return a two-field local response. Without
        // padding a client emits only its credential and configured fields.
        if (profile->padding) {
            plan->bytes = 32;
            plan->expansion = max_growth;
            plan->frame_bytes = payload_limit;
            plan->frame_overhead = frame_overhead;
        }
        auto base = profile->padding ? 3u : 1u;
        plan->fields = inbound ? 2u : base + static_cast<std::uint32_t>(profile->extra.size());
        *instance = profile.release();
        return NX_READY;
    }
}
