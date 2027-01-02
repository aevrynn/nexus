module;
#include "../../../include/nexus/protocol_http_record.h"
module relay:http_tunnel_profile;
import std;
import config;
import http2.client_types;
import relay.module_loader;
import relay.plugin_options;
import :http_record_io;

namespace relay::http_tunnel {
    class Profile {
        void* instance_;
        nx_http_tunnel_v1 const* api_;

    public:
        nx_http_record_v1 const* codec;
        nx_http_tunnel_plan plan;

        Profile(void* instance, nx_http_tunnel_v1 const& api, nx_http_record_v1 const& record,
                nx_http_tunnel_plan limits) noexcept : instance_(instance), api_(&api), codec(&record), plan(limits) {}
        Profile(Profile&& other) noexcept
            : instance_(std::exchange(other.instance_, nullptr)), api_(other.api_), codec(other.codec), plan(other.plan) {}
        auto operator=(Profile&& other) noexcept -> Profile& {
            if (this != &other) {
                if (instance_) api_->release(instance_);
                instance_ = std::exchange(other.instance_, nullptr);
                api_ = other.api_;
                codec = other.codec;
                plan = other.plan;
            }
            return *this;
        }
        ~Profile() { if (instance_) api_->release(instance_); }

        auto fields(unsigned kind, std::span<http2::FieldView, NX_HTTP_TUNNEL_FIELDS> output) const noexcept {
            return http_record::fields(*api_, instance_, kind, output);
        }
        auto request(std::span<nx_http_field const> fields, std::int64_t& timeout_ns) const noexcept -> bool {
            return api_->request(instance_, fields.data(), fields.size(), &timeout_ns) == 0;
        }
        auto response(nx_http_tunnel_response& state, std::span<nx_http_field const> fields, bool end) const noexcept
            -> bool {
            return api_->response(&state, plan.response_flags, fields.data(), fields.size(), end) == 0;
        }
        auto end(nx_http_tunnel_response& state) const noexcept -> bool {
            return api_->end(&state, plan.response_flags) == 0;
        }
        auto records() const noexcept -> http_record::Limits {
            return {plan.record_bytes, plan.payload_bytes, plan.output_payload};
        }
        auto limits() const noexcept -> http2::ClientLimits {
            http2::ClientLimits h2;
            h2.stream_window = plan.input_window;
            h2.library_bytes = plan.library_bytes;
            h2.max_body_chunk = plan.output_bytes;
            h2.max_concurrent_streams = plan.max_concurrent_streams;
            h2.idle_timeout_ms = plan.idle_timeout_ms;
            h2.ping_timeout_ms = plan.ping_timeout_ms;
            h2.permit_without_stream = plan.permit_without_stream;
            auto slots = plan.max_concurrent_streams ? plan.max_concurrent_streams : std::uint32_t{0x7fffffff};
            auto per_stream = std::max<std::size_t>(65535, plan.input_window) + h2.header_bytes * 4;
            auto ceiling = std::numeric_limits<std::size_t>::max();
            auto overhead = plan.output_bytes + plan.library_bytes;
            h2.shared_bytes = overhead + std::min<std::size_t>(slots, (ceiling - overhead) / per_stream) * per_stream;
            return h2;
        }
    };

    inline auto compile(config::HttpTunnelTransport const& config, bool client, std::string_view authority)
        -> std::expected<Profile, std::string> {
        auto loaded = relay::plugin_descriptor(config.library, {}, NX_TRANSPORT);
        if (!loaded) return std::unexpected(std::move(loaded.error()));
        auto* api = nx_protocol_http_tunnel(*loaded);
        auto* codec = nx_protocol_http_record(*loaded);
        if (!nx_http_tunnel_valid(api) || !nx_http_record_valid(codec))
            return std::unexpected("transport has no HTTP tunnel and record roles");

        plugin::Options options;
        if (auto assigned = options.assign(config.options); !assigned)
            return std::unexpected(std::move(assigned.error()));
        nx_http_tunnel_bind bind{
            .default_authority = {authority.data(), authority.size()},
            .client = static_cast<std::uint8_t>(client),
            .secure = 1,
        };
        nx_http_tunnel_plan plan{};
        auto* instance = api->configure(options.get(), &bind, &plan);
        if (!instance) {
            auto field = options.error();
            return std::unexpected(field.empty() ? "HTTP tunnel configuration rejected" : "invalid HTTP tunnel field " + field);
        }
        Profile profile(instance, *api, *codec, plan);
        constexpr std::size_t max_budget = 64 * 1024 * 1024;
        if (!plan.input_window || plan.input_window > std::numeric_limits<std::int32_t>::max() ||
            !plan.record_bytes || plan.record_bytes >= plan.input_window ||
            !plan.payload_bytes || plan.payload_bytes > plan.record_bytes ||
            !plan.output_bytes || plan.output_bytes > max_budget ||
            !plan.output_payload || plan.output_payload > std::min(plan.output_bytes, plan.payload_bytes) ||
            !plan.library_bytes || plan.library_bytes > max_budget ||
            plan.idle_timeout_ms > 3600000 || plan.ping_timeout_ms > 3600000 || plan.permit_without_stream > 1)
            return std::unexpected("invalid HTTP tunnel plan");
        return profile;
    }
}
