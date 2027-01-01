// Map source-specific gRPC settings to the single Tun method supported by the host.
module provider;
import std;
import config.kdl_common;
import :detail;

namespace provider::detail {
    namespace {
        template<class Value>
        auto grpc_field(GrpcImport& grpc, std::string_view key, Value const& value)
            -> std::expected<void, std::string> {
            if (GrpcImport::multi_key(key)) return grpc.accept(key, value.as_str());
            if (!GrpcImport::service_key(key) && key != "path" && key != "mode")
                return provider_error("unsupported gRPC transport option");
            if constexpr (std::same_as<Value, YamlVal>) {
                if (value.kind == Value::Kind::int_v && key != "mode") return grpc.accept(key, value.as_str());
            }
            if (value.kind != Value::Kind::str_v) return provider_error("expected a gRPC string option");
            return grpc.accept(key, value.sval);
        }

        auto authority(ParsedProxy& proxy, std::string_view value) -> std::expected<void, std::string> {
            if (value.empty() || value.size() > 512 || std::ranges::any_of(value, [](unsigned char c) {
                return c < 33 || c > 126 || std::string_view("/?#@\\").contains(static_cast<char>(c));
            })) return provider_error("invalid gRPC authority");
            if (!proxy.host_header.empty() && proxy.host_header != value)
                return provider_error("conflicting gRPC authorities");
            proxy.host_header = value;
            return {};
        }

        auto json_authority(ParsedProxy& proxy, JsonVal const& input) -> std::expected<void, std::string> {
            auto const& value = input.kind == JsonVal::Kind::arr_v && input.arr.size() == 1
                ? input.arr.front() : input;
            if (value.kind != JsonVal::Kind::str_v) return provider_error("expected one gRPC authority");
            return authority(proxy, value.sval);
        }

        auto timeout(JsonVal const& input, std::uint32_t& result) -> std::expected<void, std::string> {
            if (input.kind != JsonVal::Kind::str_v) return provider_error("expected a gRPC duration string");
            auto const& text = input.sval;
            if (text == "0" || text == "0s" || text == "0ms" || text == "0m" || text == "0h") return {};
            auto ms = config::kdl::parse_duration_ms(text);
            if (!ms || *ms > 3600000) return provider_error("invalid gRPC duration (maximum 1h)");
            result = *ms;
            return {};
        }
    }

    auto parse_grpc_transport(JsonVal const& transport, ParsedProxy& proxy) -> std::expected<void, std::string> {
        GrpcImport grpc;
        std::set<std::string_view> seen;
        for (auto const& [key, value] : transport.obj) {
            if (!seen.insert(key).second) return provider_error("duplicate gRPC transport option");
            if (key == "type") continue;
            if (key == "idle_timeout" || key == "ping_timeout") {
                auto& ms = key == "idle_timeout" ? proxy.grpc_idle_timeout_ms : proxy.grpc_ping_timeout_ms;
                if (auto ok = timeout(value, ms); !ok) return ok;
            } else if (key == "permit_without_stream") {
                if (value.kind != JsonVal::Kind::bool_v) return provider_error("expected boolean gRPC permit_without_stream");
                proxy.grpc_permit_without_stream = value.bval;
            } else if (key == "authority" || key == "host") {
                if (auto ok = json_authority(proxy, value); !ok) return ok;
            } else if (key == "headers") {
                if (value.kind != JsonVal::Kind::obj_v) return provider_error("expected gRPC headers object");
                for (auto const& [name, field] : value.obj) {
                    if (!equals_lower_ascii(name, "host")) return provider_error("unsupported gRPC header");
                    if (auto ok = json_authority(proxy, field); !ok) return ok;
                }
            } else {
                // Both sing-box gRPC clients append /Tun to a literal service_name.
                if (GrpcImport::service_key(key) && value.sval.contains('/'))
                    return provider_error("sing-box gRPC service_name cannot contain a path");
                if (auto ok = grpc_field(grpc, key, value); !ok) return ok;
            }
        }
        proxy.service_name = std::move(grpc.service_name);
        return {};
    }

    auto parse_grpc_transport(YamlVal const& proxy_node, ParsedProxy& proxy) -> std::expected<void, std::string> {
        GrpcImport grpc;
        for (auto const& [raw, value] : proxy_node.map) {
            std::string_view key = raw;
            if (key.starts_with("grpc-")) key.remove_prefix(5);
            if (key != "mode" && key != "path" && !GrpcImport::multi_key(key) && !GrpcImport::service_key(key)) continue;
            if (value.repeated_key) return provider_error("duplicate Clash gRPC option");
            if (auto ok = grpc_field(grpc, key, value); !ok) return ok;
        }
        auto* options = proxy_node.get("grpc-opts");
        if (options && options->repeated_key) return provider_error("duplicate Clash grpc-opts");
        if (options && options->kind != YamlVal::Kind::map_v)
            return provider_error("expected a Clash grpc-opts mapping");
        if (options) for (auto const& [raw, value] : options->map) {
            if (value.repeated_key) return provider_error("duplicate Clash gRPC option");
            auto key = std::string_view(raw);
            if (key.starts_with("grpc-")) key.remove_prefix(5);
            if (key == "ping-interval") {
                auto seconds = value.as_int();
                if (!seconds || *seconds < 0 || *seconds > 3600)
                    return provider_error("invalid Clash gRPC ping-interval (expected 0..3600 seconds)");
                proxy.grpc_idle_timeout_ms = static_cast<std::uint32_t>(*seconds) * 1000;
            } else if (key == "authority" || key == "host") {
                if (auto ok = authority(proxy, value.sval); !ok) return ok;
            } else if (key == "user-agent") {
                if (value.kind != YamlVal::Kind::str_v || !value.sval.empty())
                    return provider_error("unsupported Clash grpc-user-agent");
            } else if (key == "max-connections" || key == "min-streams" || key == "max-streams") {
                if (value.as_int() != 0) return provider_error("unsupported Clash gRPC pool setting");
            } else if (auto ok = grpc_field(grpc, key, value); !ok) return ok;
        }
        // Mihomo uses GunService when no explicit service or path is set.
        if (grpc.named()) proxy.service_name = std::move(grpc.service_name);
        else proxy.service_name = "GunService";
        return {};
    }
}
