module;
#include "../../../../include/nexus/protocol_services.h"
export module cli.svc_listener_state;
import std;
import crypto;
import glaze;
import http.header;
import rulefile;
import platform.os_fs;
import tls.profiles;
import tls.server_credential;
export import cli.svc_listener_http;

namespace cli::service_listener {
    struct JsonOptions : glaze::opts {
        bool validate_trailing_whitespace = true;
        bool validate_skipped = true;
    };

    constexpr auto strict = [] {
        JsonOptions o{};
        o.null_terminated = false;
        return o;
    }();

    struct WipedString {
        std::string value;
        ~WipedString() {
            crypto::cleanse({reinterpret_cast<std::uint8_t*>(value.data()), value.size()});
        }
    };
    // Project only requested values. Glaze decodes the name into its
    // scratch storage and validates skipped values against the same grammar.
    // Unrelated fields consume one reusable slot, regardless of their count.
    class JsonProjection {
        using Item = std::pair<std::string_view, glaze::raw_json_view>;
        std::array<Item, 4> local_{};
        std::unique_ptr<Item[]> overflow_;
        std::span<Item> members_;
        glaze::raw_json_view ignored_;
        bool duplicate_{};
    public:
        using key_type = std::string;
        using mapped_type = glaze::raw_json_view;
        using value_type = Item;

        explicit JsonProjection(std::span<nx_service_scalar> fields)
            : overflow_(fields.size() > local_.size() ? std::make_unique<Item[]>(fields.size()) : nullptr),
              members_(overflow_ ? overflow_.get() : local_.data(), fields.size()) {
            for (std::size_t i = 0; i < fields.size(); ++i) members_[i].first = view(fields[i].name);
        }

        auto begin(this JsonProjection& self) noexcept { return self.members_.begin(); }
        auto end(this JsonProjection& self) noexcept { return self.members_.end(); }
        auto operator[](this JsonProjection& self, std::string_view key) noexcept -> mapped_type& {
            for (auto& [name, value] : self.members_) {
                if (name != key) continue;
                if (!value.str.empty()) self.duplicate_ = true;
                return value;
            }
            return self.ignored_;
        }

        [[nodiscard]] auto extract(this JsonProjection const& self,
                                   std::span<nx_service_scalar> fields) noexcept -> bool {
            if (self.duplicate_) return false;
            for (std::size_t i = 0; i != fields.size(); ++i) {
                auto& field = fields[i];
                auto value = self.members_[i].second.str;
                field.present = !value.empty();
                if (!field.present) continue;
                if (field.kind == NX_OPTION_BOOL) {
                    if (value != "true" && value != "false") return false;
                    field.number = value == "true";
                } else if (field.kind == NX_OPTION_INT) {
                    auto [end, error] = std::from_chars(value.data(), value.data() + value.size(), field.number);
                    if (error != std::errc{} || end != value.data() + value.size()) return false;
                } else if (field.kind == NX_OPTION_STRING) {
                    WipedString decoded;
                    if (glaze::read<strict>(decoded.value, value)) return false;
                    auto out = nx_buffer_append(&field.text, decoded.value.size());
                    if (!out) return false;
                    std::memcpy(out, decoded.value.data(), decoded.value.size());
                } else return false;
            }
            return true;
        }
    };

}

export namespace cli::service_listener {
    inline auto json_fields(nx_option_text doc, nx_service_scalar* fields, std::size_t count) noexcept -> int {
        if (!doc.data || !fields || !count || count > PTRDIFF_MAX / sizeof(*fields)) return -1;
        auto requested = std::span(fields, count);
        for (auto const& field : requested) if (!field.name.data) return -1;
        JsonProjection object(requested);
        auto document = view(doc);
        if (glaze::read<strict>(object, document)) return -1;
        return object.extract(requested) ? 0 : -1;
    }

    [[nodiscard]] inline auto valid(nx_service_plan const& plan, nx_service_listener_v1 const& api) noexcept -> bool {
        auto host = [](nx_socket_address const& address) {
            return (address.ip.family == 4 || address.ip.family == 6) && address.scope_id == 0;
        };
        auto clean = [](nx_option_text field) { return !field.size || (field.data && !view(field).contains('\0')); };
        if (!host(plan.stream) || !plan.handshake_ms ||
            (bool(plan.datagram.ip.family) != bool(plan.datagram_bytes)) ||
            (plan.datagram.ip.family && (!host(plan.datagram) || !api.datagram)) ||
            (plan.timer_ms && !api.timer) || (plan.url_count && !plan.urls) ||
            (plan.flags & ~(NX_SERVICE_WEBSOCKET | NX_SERVICE_TEXT_FRAMES | NX_SERVICE_PEER_DIRECTORY))) return false;
        if (bool(plan.certificate.size) != bool(plan.private_key.size)) return false;
        for (auto path : {plan.certificate, plan.private_key, plan.state_file})
            if (path.size && (!clean(path) || !std::filesystem::path(view(path)).is_absolute())) return false;
        if (plan.upgrade.size && !api.route) return false;
        if ((plan.flags & NX_SERVICE_WEBSOCKET) && !plan.upgrade.size) return false;
        for (auto token : {plan.upgrade, plan.subprotocol})
            if (token.size && (!clean(token) || !std::ranges::all_of(view(token), http::header_token))) return false;
        for (auto dest : std::span(plan.urls, plan.url_count))
            if (!clean(dest)) return false;
        return true;
    }

    // Both startup and a trusted preflight use the same plan. Preparation
    // loads TLS credentials and validates every destination without binding,
    // creating a key file or starting the service.
    struct Binding {
        nx_service_plan plan{};
        std::optional<tls::ServerCredential> credential;
        std::vector<Destination> destinations;

        [[nodiscard]] static auto prepare(nx_service_listener_v1 const& api, void const* configuration)
            -> std::expected<Binding, std::string> {
            Binding result;
            auto& plan = result.plan;
            if (!nx_service_listener_valid(&api) || api.plan(configuration, &plan) != NX_READY ||
                !valid(plan, api)) return std::unexpected("invalid service listener plan");
#ifndef MCPP_FEATURE_TAILSCALE_OUTBOUND
            if (plan.flags & NX_SERVICE_PEER_DIRECTORY)
                return std::unexpected("endpoint peer directory unavailable in this build");
#endif
            if (plan.certificate.size) {
                auto credential = tls::load_server_credential(view(plan.certificate), view(plan.private_key));
                if (!credential) return std::unexpected("listener credentials: " + credential.error());
                result.credential.emplace(std::move(*credential));
            }
            result.destinations.reserve(plan.url_count);
            for (auto url : std::span(plan.urls, plan.url_count)) {
                auto dest = Destination::create(view(url));
                if (!dest) return std::unexpected(std::move(dest.error()));
                result.destinations.push_back(std::move(*dest));
            }
            return result;
        }
    };

    [[nodiscard]] inline auto attach(nx_service_listener_v1 const& api, void* configuration,
                                     nx_service_channel_v1 const& channel, std::string_view path)
        -> std::expected<std::vector<std::uint8_t>, std::string> {
        std::optional<rulefile::PrivateFile> existing;
        nx_option_text input{};
        if (!path.empty()) {
            std::error_code error;
            auto status = std::filesystem::symlink_status(path, error);
            if (error && error != std::errc::no_such_file_or_directory)
                return std::unexpected("cannot inspect service state file");
            if (std::filesystem::exists(status)) {
                auto file = rulefile::read_private_file(path);
                if (!file) return std::unexpected(std::move(file.error()));
                existing.emplace(std::move(*file));
                input = {existing->bytes().data(), existing->bytes().size()};
            }
        }
        struct Finish {
            nx_service_listener_v1 const& api;
            void* configuration;
            ~Finish() { api.attached(configuration); }
        } finish{api, configuration};
        nx_service_identity identity{};
        if (api.attach(configuration, &channel, input, &identity) != NX_READY)
            return std::unexpected("service rejected private state or listener capabilities");
        if (identity.key_size && !identity.public_key) return std::unexpected("missing service public key");
        if (identity.initial_state.size) {
            if (existing || path.empty() || !identity.initial_state.data)
                return std::unexpected("invalid initial service state");
            auto parent = std::filesystem::path(path).parent_path();
            if (auto made = platform::ensure_private_directory(parent); !made)
                return std::unexpected(std::move(made.error()));
            // A concurrent publisher cannot be overwritten. An absent file
            // and an inaccessible private file are deliberately distinct.
            if (auto saved = rulefile::publish_new_file(path, view(identity.initial_state)); !saved)
                return std::unexpected(std::move(saved.error()));
        }
        std::vector<std::uint8_t> key;
        if (identity.key_size) key.assign(identity.public_key, identity.public_key + identity.key_size);
        return key;
    }
}
