module;
#include "../../../include/nexus/protocol_http_record.h"
export module grpc.headers;
import std;

export namespace grpc {
    struct FieldView { std::string_view name, value; };
    enum class HeaderStatus { accepted, malformed };
    enum class ResponsePolicy { standard, sing_box_lite };

    inline auto text(std::string_view value) noexcept -> nx_http_text { return {value.data(), value.size()}; }

    class RequestProfile {
        std::shared_ptr<void> profile_;
        nx_http_record_v1 const* record_{};
        nx_http_tunnel_v1 const* tunnel_{};

    public:
        static auto create(std::string_view service, std::string_view authority, bool secure,
            nx_http_record_v1 const* record, nx_http_tunnel_v1 const* tunnel)
            -> std::expected<RequestProfile, HeaderStatus> {
            if (!nx_http_record_valid(record) || !nx_http_tunnel_valid(tunnel))
                return std::unexpected(HeaderStatus::malformed);
            nx_option_value service_value{.kind = NX_OPTION_STRING, .text = {service.empty() ? "" : service.data(), service.size()}};
            nx_option_value authority_value{.kind = NX_OPTION_STRING, .text = {authority.data(), authority.size()}};
            nx_option_node fields[]{
                {.name = {"service-name", 12}, .arguments = &service_value, .argument_count = 1},
                {.name = {"authority", 9}, .arguments = &authority_value, .argument_count = 1},
            };
            nx_options_v1 options{.version = NX_OPTIONS_ABI, .size = sizeof(nx_options_v1),
                                  .nodes = fields, .count = std::size(fields)};
            nx_http_tunnel_bind bind{.client = 1, .secure = static_cast<std::uint8_t>(secure)};
            nx_http_tunnel_plan plan{};
            auto* profile = tunnel->configure(&options, &bind, &plan);
            if (!profile) return std::unexpected(HeaderStatus::malformed);
            RequestProfile result;
            result.profile_ = std::shared_ptr<void>(profile, tunnel->release);
            result.record_ = record;
            result.tunnel_ = tunnel;
            return result;
        }
        auto record() const noexcept -> nx_http_record_v1 const* { return record_; }
        auto tunnel() const noexcept -> nx_http_tunnel_v1 const* { return tunnel_; }
        auto context() const noexcept -> void const* { return profile_.get(); }

        auto outgoing(unsigned kind, std::span<nx_http_field, NX_HTTP_TUNNEL_FIELDS> storage,
            std::string_view status = {}) const noexcept -> std::span<nx_http_field const> {
            auto count = tunnel_->headers(context(), kind, text(status), storage.data());
            if (!count || count > storage.size()) return {};
            return storage.first(count);
        }
    };
}
