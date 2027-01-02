module;
#include "../../../include/nexus/protocol_tls_auth.h"
export module relay.tls_auth_binding;
import std;
import config;
import relay.module_loader;
import relay.plugin_options;
import relay.tls_auth_services;

export namespace relay::tls_auth {
    using Input = std::span<std::uint8_t const>;
    inline auto view(Input data) noexcept -> nx_key_view { return {data.data(), data.size()}; }

    class Profile {
        nx_tls_auth_v1 const* table_ = nullptr;
        std::unique_ptr<void, void (*)(void*)> config_{nullptr, nullptr};
        nx_tls_auth_plan plan_{};
    public:
        static auto load(config::TlsAuthOptions const& options, bool client)
            -> std::expected<Profile, std::string> {
            auto module = relay::plugin_descriptor(options.library, {}, NX_TRANSPORT);
            if (!module) return std::unexpected(std::move(module.error()));
            auto* table = nx_protocol_tls_auth(*module);
            if (!nx_tls_auth_valid(table)) return std::unexpected("missing TLS authentication role");
            plugin::Options input;
            if (auto result = input.assign(options.options); !result) return std::unexpected(std::move(result.error()));
            Profile value;
            value.table_ = table;
            value.config_ = {table->configure(services(), input.get(), client, &value.plan_), table->release};
            if (!value.config_) {
                auto field = input.error();
                return std::unexpected(field.empty() ? "TLS authentication rejected its options"
                                                     : "invalid TLS authentication field " + field);
            }
            auto const& plan = value.plan_;
            if (plan.session_id_size > 32 || (plan.flags & ~NX_TLS_AUTH_TRANSCRIPT) || plan.signature_scheme != 0x0807 ||
                plan.certificate_extension_oid_size >= sizeof(plan.certificate_extension_oid) ||
                plan.certificate_extension_size > 16384 ||
                bool(plan.certificate_extension_size) != bool(plan.certificate_extension_oid_size) ||
                plan.certificate_extension_oid[plan.certificate_extension_oid_size] != '\0')
                return std::unexpected("invalid TLS authentication plan");
            return value;
        }

        using Session = std::unique_ptr<void, void (*)(void*)>;
        auto config() const noexcept -> void* { return config_.get(); }
        auto table() const noexcept -> nx_tls_auth_v1 const& { return *table_; }
        auto plan() const noexcept -> nx_tls_auth_plan const& { return plan_; }
        auto with_session(void* session) const noexcept -> Session { return Session(session, table_->close); }
    };
}
