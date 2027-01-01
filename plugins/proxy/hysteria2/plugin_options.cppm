module;
#include <nexus/protocol_keyed.h>
#include <nexus/protocol_quic_profile.h>
export module plugin.hysteria2.options;
import std;
import plugin.hysteria2.wire;
import plugin.hysteria2.cover;
import plugin.hysteria2.profile;

namespace hy2_plugin {
    [[nodiscard]] auto read_cover(Cover& out, Node const& n) -> bool {
        if (n.tag.data || n.argument_count || n.property_count > 1) return false;
        std::set<Text> seen;
        std::optional<Text> type;
        if (n.property_count) {
            if (option(n.properties->name) != "type") return false;
            type = string(n.properties->value);
            if (!type) return false;
            seen.insert("type");
        }
        bool content_type = false;
        for (auto const& field : std::span(n.children, n.child_count)) {
            auto name = option(field.name);
            if (name == "header") {
                if (field.tag.data || field.property_count || field.child_count ||
                    field.argument_count != 2 || out.headers.size() >= 32) return false;
                auto key = string(field.arguments[0]), value = string(field.arguments[1]);
                if (!key || !value) return false;
                std::string normalized(*key);
                std::ranges::transform(normalized, normalized.begin(), lower);
                if (!allowed(normalized, *value, 128)) return false;
                content_type |= normalized == "content-type";
                out.headers.emplace_back(std::move(normalized), *value);
                continue;
            }
            auto* argument = scalar(field);
            if (!argument || !seen.insert(name).second) return false;
            if (name == "status") {
                auto value = number(*argument);
                if (!value || *value < 200 || *value > 599) return false;
                out.status = static_cast<std::uint16_t>(*value);
            } else if (name == "rewrite-host" && argument->kind == NX_OPTION_BOOL) {
                out.rewrite = argument->boolean;
            } else {
                auto value = string(*argument);
                if (!value) return false;
                if (name == "type") type = *value;
                else if (name == "content" && value->size() <= 1024 * 1024) out.content = *value;
                else if (name == "directory" && !value->contains('\0') &&
                         std::filesystem::path(*value).is_absolute()) out.root = *value;
                else if (name != "url" || !out.origin.parse(*value)) return false;
            }
        }
        if (type == "string") {
            if (seen.contains("directory") || seen.contains("url") || seen.contains("rewrite-host")) return false;
            out.kind = Cover::Kind::content;
            if (!content_type && out.status != 204 && out.status != 304)
                out.headers.emplace_back("content-type", "text/plain; charset=utf-8");
        } else {
            if (seen.contains("content") || seen.contains("status") || !out.headers.empty()) return false;
            if (type == "file" && seen.contains("directory") && !seen.contains("url") && !seen.contains("rewrite-host"))
                out.kind = Cover::Kind::file;
            else if (type == "proxy" && seen.contains("url") && !seen.contains("directory"))
                out.kind = Cover::Kind::proxy;
            else return false;
        }
        return true;
    }

    [[nodiscard]] auto read_transport(nx_options_v1 const& options, Profile& p, nx_quic_settings& s,
                                      Text name, Value const& input) -> bool {
        if (input.kind == NX_OPTION_BOOL) {
            if (name == "udp") p.udp = input.boolean;
            else if (name == "disable-loss-compensation") p.compensate = !input.boolean;
            else if (name == "ignore-client-bandwidth" && p.server) p.ignore = input.boolean;
            else if (name == "lazy-tcp-response" && !p.server) p.lazy = input.boolean;
            else if (name == "disable-path-mtu-discovery") {
                if (input.boolean) s.flags |= NX_QUIC_NO_PMTUD;
            } else if (name == "connection-reuse" && !p.server) {
                if (!input.boolean) s.flags &= ~NX_QUIC_POOL_TCP;
            } else return false;
            return true;
        }
        if (auto text = string(input)) {
            if (name == "salamander-password-file") {
                auto bytes = secret(options, input);
                if (!bytes) return false;
                p.mask.assign(bytes->begin(), bytes->end());
                s.prefix = 8;
            } else if (name == "ports" && !p.server) {
                if (!p.hop.parse(*text)) return false;
                s.path_selection = 1;
            } else if (name == "stateless-retry" && p.server) {
                if (*text == "always") s.retry = NX_QUIC_RETRY_ALWAYS;
                else if (*text == "off") s.retry = NX_QUIC_RETRY_OFF;
                else if (*text != "auto") return false;
            } else if (name == "congestion-control") {
                if (*text == "reno") s.congestion = NX_QUIC_RENO;
                else if (*text == "cubic") s.congestion = NX_QUIC_CUBIC;
                else if (*text != "bbr") return false;
            } else return false;
            return true;
        }
        auto value = number(input);
        if (!value) return false;
        auto v = *value;
        if (name == "send-bps" && v <= 1'000'000'000'000ULL) p.send = v;
        else if (name == "receive-bps" && v <= 1'000'000'000'000ULL) p.receive = v;
        else if (name == "handshake-timeout-ms" && v && v <= 3600000) s.handshake_ms = v;
        else if (name == "idle-timeout-ms" && v && v <= 86400000) s.idle_ms = v;
        else if (name == "native-bytes" && v >= 65536 && v <= 1024ULL * 1024 * 1024) s.native_bytes = v;
        else if (name == "max-udp-payload-size" && v >= 1200 && v <= 1500) s.max_payload = v;
        else if (!p.server && name == "hop-interval-ms" && v >= 500 && v <= 86400000) p.hop.minimum = v;
        else if (!p.server && name == "hop-interval-max-ms" && v >= 500 && v <= 86400000) p.hop.maximum = v;
        else if (!p.server && name == "max-streams-per-connection" && std::in_range<std::size_t>(v)) s.max_streams = v;
        else if (!p.server && name == "pool-idle-timeout-ms" && v >= 1000 && v <= 86400000) s.pool_idle_ms = v;
        else if (p.server && name == "max-sessions" && std::in_range<std::size_t>(v)) s.max_sessions = v;
        else if (p.server && name == "retry-burst" && v && v <= 10000) s.retry_burst = v;
        else if (p.server && name == "retry-rate-per-second" && v <= 100000) s.retry_rate = v;
        else if (v >= 65536 && v <= 64 * 1024 * 1024) {
            if (name == "init-stream-receive-window") s.initial_stream = v;
            else if (name == "max-stream-receive-window") s.max_stream = v;
            else if (name == "init-conn-receive-window") s.initial_connection = v;
            else if (name == "max-conn-receive-window") s.max_connection = v;
            else return false;
        } else return false;
        return true;
    }

    [[nodiscard]] auto bind(nx_options_v1 const& options, Profile& profile, nx_quic_settings& settings) -> bool {
        std::set<Text> seen;
        for (auto const& node : std::span(options.nodes, options.count)) {
            auto name = option(node.name);
            if (node.tag.data || !seen.insert(name).second) return false;
            if (name == "authentication") {
                if (!profile.load_users(options, node)) return false;
            } else if (name == "masquerade" && profile.server) {
                if (!read_cover(profile.cover, node)) return false;
                auto const& root = profile.cover.root;
                settings.document_root = {root.data(), root.size()};
            } else if (name == "quic" && !node.argument_count && !node.property_count) {
                std::set<Text> fields;
                for (auto const& field : std::span(node.children, node.child_count)) {
                    auto* value = scalar(field);
                    auto key = option(field.name);
                    if (!value || !fields.insert(key).second || !read_transport(options, profile, settings, key, *value)) {
                        nx_options_error_at(&options, field.name);
                        return false;
                    }
                }
            } else {
                nx_options_error_at(&options, node.name);
                return false;
            }
        }
        if (profile.users.empty()) return false;
        if (settings.retry_burst && !settings.retry_rate) return false;
        if (settings.max_payload && settings.max_payload < 1200 + settings.prefix) return false;
        auto& hop = profile.hop;
        if (hop.ranges.empty() && (hop.minimum || hop.maximum)) return false;
        if (!hop.minimum) hop.minimum = 30000;
        if (hop.maximum && hop.maximum < hop.minimum) return false;
        if (profile.udp) settings.flags |= NX_QUIC_DATAGRAMS;
        return true;
    }
}

export namespace hy2_plugin {
    auto prepare(nx_host_v1 const* host, std::uint32_t role, nx_options_v1 const* options,
                 nx_quic_settings* settings) noexcept -> void* try {
        auto* keys = nx_host_keys(host);
        if (!keys || !nx_options_valid(options) || !settings ||
            (role != NX_INBOUND && role != NX_OUTBOUND)) return nullptr;
        auto profile = std::make_unique<Profile>(*keys, role == NX_INBOUND);
        *settings = {
            .flags = NX_QUIC_STREAMS | NX_QUIC_HTTP3 | NX_QUIC_POOL_TCP,
            .congestion = NX_QUIC_BBR, .retry = NX_QUIC_RETRY_AUTO, .retry_rate = UINT32_MAX,
            .handshake_ms = 10000, .idle_ms = 30000, .keepalive_ms = 10000,
            .pool_idle_ms = 60000, .native_bytes = 8 * 1024 * 1024, .retry_threshold = 16, .alpn = {"h3", 2}, .queued_packets = 64
        };
        if (profile->server) settings->flags |= NX_QUIC_LISTENER;
        if (!bind(*options, *profile, *settings)) {
            nx_options_error(options, profile->users.empty() ? "authentication" : "quic");
            return nullptr;
        }
        return profile.release();
    } catch (std::filesystem::filesystem_error const&) {
        nx_options_error(options, "path");
        return nullptr;
    }
}
