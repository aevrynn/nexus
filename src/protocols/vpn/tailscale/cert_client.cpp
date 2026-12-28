module tailscale.cert_client;
import std;
import containers.inplace_vector;
import encoding.json;
import glaze;
import tailscale.json;
import tailscale.control;
import tailscale.map_session;

namespace tailscale::cert_client {
    namespace {
        using Raw = glaze::raw_json_view;

        auto fail(Error e, unsigned status = 0) noexcept -> std::unexpected<Failure> {
            return std::unexpected(Failure{e, status});
        }

        auto nonzero_node_key(control::NodePublic const& key) noexcept -> bool {
            return std::ranges::any_of(key.view(), [](std::uint8_t b) { return b != 0; });
        }

        auto format_node_key(control::NodePublic const& key) -> std::string {
            constexpr std::string_view hex = "0123456789abcdef";
            std::string out = "nodekey:";
            out.reserve(8 + 64);
            for (auto b : key.view()) {
                out.push_back(hex[b >> 4]);
                out.push_back(hex[b & 0x0f]);
            }
            return out;
        }

        auto valid_dns_label(std::string_view label, bool allow_underscore) noexcept -> bool {
            if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-')
                return false;
            for (char c : label) {
                bool ok = (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' ||
                          (allow_underscore && c == '_');
                if (!ok) return false;
            }
            return true;
        }

        auto valid_dns_fqdn(std::string_view name, bool allow_leading_underscore_label) noexcept -> bool {
            if (name.empty() || name.size() > 253 || name.front() == '.' || name.back() == '.')
                return false;
            std::size_t pos = 0;
            std::size_t label_index = 0;
            while (pos < name.size()) {
                auto dot = name.find('.', pos);
                auto label = (dot == std::string_view::npos) ? name.substr(pos) : name.substr(pos, dot - pos);
                bool allow_us = allow_leading_underscore_label && label_index == 0;
                if (!valid_dns_label(label, allow_us)) return false;
                ++label_index;
                if (dot == std::string_view::npos) break;
                pos = dot + 1;
            }
            return label_index >= 2;
        }

        auto valid_printable_ascii(std::string_view s, std::size_t max_len) noexcept -> bool {
            if (s.empty() || s.size() > max_len) return false;
            for (unsigned char c : s) {
                if (c < 0x20 || c > 0x7e) return false;
            }
            return true;
        }

        auto lower_strip_dot(std::string_view s) -> std::string {
            s = tailscale::json::trim(s);
            while (!s.empty() && s.back() == '.') s.remove_suffix(1);
            std::string out(s.size(), '\0');
            for (std::size_t i = 0; i < s.size(); ++i) {
                unsigned char c = static_cast<unsigned char>(s[i]);
                out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a') : static_cast<char>(c);
            }
            return out;
        }
    }

    auto normalize_cert_domain(std::string_view domain) noexcept
        -> std::expected<std::string, Failure> {
        try {
            auto norm = lower_strip_dot(domain);
            if (norm.empty() || norm.size() > 253) return fail(Error::invalid_domain);
            std::string_view check = norm;
            if (check.starts_with("*.")) {
                check.remove_prefix(2);
                if (check.starts_with("*.")) return fail(Error::invalid_domain);
            }
            if (!valid_dns_fqdn(check, false)) return fail(Error::invalid_domain);
            return norm;
        } catch (...) {
            return fail(Error::size);
        }
    }

    auto acme_challenge_name(std::string_view domain) noexcept
        -> std::expected<std::string, Failure> {
        auto norm = normalize_cert_domain(domain);
        if (!norm) return std::unexpected(norm.error());
        std::string_view base = *norm;
        if (base.starts_with("*.")) base.remove_prefix(2);
        std::string result(acme_challenge_prefix);
        result.append(base);
        if (result.size() > 253) return fail(Error::invalid_domain);
        return result;
    }

    auto encode_set_dns_request(SetDnsRequest const& request) noexcept
        -> std::expected<std::string, Failure> {
        if (request.version == 0) return fail(Error::invalid_request);
        if (!nonzero_node_key(request.node_key)) return fail(Error::invalid_key);
        if (request.type.empty() || request.type.size() > 16 ||
            !std::ranges::all_of(request.type, [](char c) { return c >= 'A' && c <= 'Z'; })) {
            return fail(Error::invalid_request);
        }
        if (!valid_printable_ascii(request.value, 512)) return fail(Error::invalid_request);
        try {
            auto norm_name = lower_strip_dot(request.name);
            if (!valid_dns_fqdn(norm_name, true)) return fail(Error::invalid_domain);
            if (request.type == "TXT") {
                if (!norm_name.starts_with(acme_challenge_prefix)) return fail(Error::invalid_domain);
                auto base = std::string_view(norm_name).substr(acme_challenge_prefix.size());
                if (!valid_dns_fqdn(base, false)) return fail(Error::invalid_domain);
            }

            std::string json = std::format(
                R"({{"Version":{},"NodeKey":{},"Name":{},"Type":{},"Value":{}}})",
                request.version,
                encoding::json_quote(format_node_key(request.node_key)),
                encoding::json_quote(norm_name),
                encoding::json_quote(request.type),
                encoding::json_quote(request.value));

            Raw checked;
            if (glaze::read<tailscale::json::extensible_options>(checked, json)) return fail(Error::json);
            return json;
        } catch (...) {
            return fail(Error::size);
        }
    }

    auto parse_set_dns_response(unsigned status, std::span<std::uint8_t const> body) noexcept
        -> std::expected<void, Failure> {
        if (status != 200) return fail(Error::http_status, status);
        if (body.size() > max_control_reply_bytes) return fail(Error::size);
        std::string_view sv(reinterpret_cast<char const*>(body.data()), body.size());
        auto trimmed = tailscale::json::trim(sv);
        if (trimmed.empty() || !trimmed.starts_with('{')) return fail(Error::json);
        try {
            json::Fields fields;
            if (!json::read(fields, sv) || fields.size() > 32) return fail(Error::json);
            return {};
        } catch (...) {
            return fail(Error::size);
        }
    }

    auto encode_id_token_request(IdTokenRequest const& request) noexcept
        -> std::expected<std::string, Failure> {
        if (request.cap_version == 0) return fail(Error::invalid_request);
        if (!nonzero_node_key(request.node_key)) return fail(Error::invalid_key);
        if (!valid_printable_ascii(request.audience, 512)) return fail(Error::invalid_request);
        try {
            std::string json = std::format(
                R"({{"CapVersion":{},"NodeKey":{},"Audience":{}}})",
                request.cap_version,
                encoding::json_quote(format_node_key(request.node_key)),
                encoding::json_quote(request.audience));
            Raw checked;
            if (glaze::read<tailscale::json::extensible_options>(checked, json)) return fail(Error::json);
            return json;
        } catch (...) {
            return fail(Error::size);
        }
    }

    auto parse_id_token_response(unsigned status, std::span<std::uint8_t const> body) noexcept
        -> std::expected<IdTokenResponse, Failure> {
        if (status != 200) return fail(Error::http_status, status);
        if (body.empty() || body.size() > max_control_reply_bytes) return fail(Error::size);
        std::string_view sv(reinterpret_cast<char const*>(body.data()), body.size());
        if (!tailscale::json::trim(sv).starts_with('{')) return fail(Error::json);
        try {
            json::Fields fields;
            if (!json::read(fields, sv) || fields.size() > 32) return fail(Error::json);
            for (std::size_t i = 0; i < fields.size(); ++i) {
                for (std::size_t j = 0; j < i; ++j) {
                    if (fields[i].first == fields[j].first) return fail(Error::schema);
                }
                if (fields[i].first == "IDToken") {
                    std::string token;
                    if (glaze::read<tailscale::json::extensible_options>(token, tailscale::json::trim(fields[i].second.str)) || token.empty())
                        return fail(Error::schema);
                    return IdTokenResponse{std::move(token)};
                }
            }
            return fail(Error::schema);
        } catch (...) {
            return fail(Error::size);
        }
    }

    auto CertCoordinator::domain_allowed_locked(std::string_view normalized) const noexcept -> bool {
        if (std::ranges::find(allowed_domains_, normalized) != allowed_domains_.end()) return true;
        if (normalized.starts_with("*.")) {
            auto base = normalized.substr(2);
            if (std::ranges::find(allowed_domains_, base) != allowed_domains_.end()) return true;
        }
        return false;
    }

    auto CertCoordinator::update_cert_domains(std::span<std::string const> domains) -> std::uint64_t {
        std::vector<std::string> next;
        for (auto const& d : domains) {
            auto norm = normalize_cert_domain(d);
            if (!norm) continue;
            if (std::ranges::find(next, *norm) == next.end()) next.push_back(std::move(*norm));
        }
        std::lock_guard lock(mutex_);
        allowed_domains_ = std::move(next);
        for (auto it = cache_.begin(); it != cache_.end();) {
            if (!domain_allowed_locked(it->first)) {
                it->second.cleanse();
                it = cache_.erase(it);
            } else {
                ++it;
            }
        }
        return ++generation_;
    }

    auto CertCoordinator::sync_from_state(map_session::State const& state) -> std::uint64_t {
        if (!state.ready()) {
            clear();
            return 0;
        }
        return update_cert_domains(state.cert_domains());
    }

    auto CertCoordinator::clear() noexcept -> void {
        std::lock_guard lock(mutex_);
        allowed_domains_.clear();
        for (auto& [k, v] : cache_) v.cleanse();
        cache_.clear();
        ++generation_;
    }

    auto CertCoordinator::generation() const noexcept -> std::uint64_t {
        std::lock_guard lock(mutex_);
        return generation_;
    }

    auto CertCoordinator::cert_domains() const -> std::vector<std::string> {
        std::lock_guard lock(mutex_);
        return allowed_domains_;
    }

    auto CertCoordinator::is_domain_allowed(std::string_view domain) const -> bool {
        auto norm = normalize_cert_domain(domain);
        if (!norm) return false;
        std::lock_guard lock(mutex_);
        return domain_allowed_locked(*norm);
    }

    auto CertCoordinator::prepare_dns01_request(std::string_view domain, std::string_view txt_value,
                                                control::NodePublic const& node_key,
                                                std::uint16_t version) const
        -> std::expected<SetDnsRequest, Failure> {
        auto norm = normalize_cert_domain(domain);
        if (!norm) return std::unexpected(norm.error());
        {
            std::lock_guard lock(mutex_);
            if (!domain_allowed_locked(*norm)) return fail(Error::domain_not_allowed);
        }
        if (version == 0 || !valid_printable_ascii(txt_value, 512)) return fail(Error::invalid_request);
        if (!nonzero_node_key(node_key)) return fail(Error::invalid_key);
        auto record_name = acme_challenge_name(*norm);
        if (!record_name) return std::unexpected(record_name.error());
        return SetDnsRequest{
            .node_key = node_key,
            .name = std::move(*record_name),
            .type = "TXT",
            .value = std::string(txt_value),
            .version = version,
        };
    }

    auto CertCoordinator::store_certificate(std::string_view domain, CachedCertificate cert)
        -> std::expected<void, Failure> {
        auto norm = normalize_cert_domain(domain);
        if (!norm) return std::unexpected(norm.error());
        if (cert.cert_pem.empty() || cert.key_pem.empty() || cert.not_after_epoch <= cert.not_before_epoch)
            return fail(Error::invalid_request);
        std::lock_guard lock(mutex_);
        if (!domain_allowed_locked(*norm)) return fail(Error::domain_not_allowed);
        if (cert.domains.empty()) cert.domains.push_back(*norm);
        cache_.insert_or_assign(std::move(*norm), std::move(cert));
        return {};
    }

    auto CertCoordinator::get_certificate(std::string_view sni, std::int64_t now_epoch,
                                          std::int64_t min_validity_seconds) const
        -> std::optional<CachedCertificate> {
        auto norm = normalize_cert_domain(sni);
        if (!norm) return std::nullopt;
        std::lock_guard lock(mutex_);
        if (auto it = cache_.find(*norm); it != cache_.end() &&
            domain_allowed_locked(it->first) &&
            it->second.valid_at(now_epoch, min_validity_seconds)) {
            return it->second;
        }
        if (!norm->starts_with("*.")) {
            auto dot = norm->find('.');
            if (dot != std::string::npos) {
                auto wildcard = "*." + norm->substr(dot + 1);
                if (auto it = cache_.find(wildcard); it != cache_.end() &&
                    domain_allowed_locked(it->first) &&
                    it->second.valid_at(now_epoch, min_validity_seconds)) {
                    return it->second;
                }
            }
        }
        return std::nullopt;
    }

    auto CertCoordinator::needs_renewal(std::string_view domain, std::int64_t now_epoch,
                                        std::int64_t renew_before_seconds) const -> bool {
        auto norm = normalize_cert_domain(domain);
        if (!norm) return false;
        std::lock_guard lock(mutex_);
        if (!domain_allowed_locked(*norm)) return false;
        auto it = cache_.find(*norm);
        if (it == cache_.end()) return true;
        return !it->second.valid_at(now_epoch, renew_before_seconds);
    }
}
