#include "../../../include/nexus/workspace_c_api.h"

import std;
import config;
import provider;
import provider.workspace_compose;

namespace {
    auto write_c_buf(std::string_view text, char* dst, std::size_t cap) noexcept -> void {
        if (!dst || cap == 0) return;
        auto n = std::min(text.size(), cap - 1);
        std::ranges::copy_n(text.data(), n, dst);
        dst[n] = '\0';
    }

    auto write_json_result(bool ok, std::vector<std::string> const& errors, std::string_view json,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) noexcept -> int {
        if (!ok && !errors.empty()) write_c_buf(errors.front(), err_buf, err_cap);
        if (out_len) *out_len = json.size();
        if (!out_buf || out_cap <= json.size()) return -4;
        std::ranges::copy(json, out_buf);
        out_buf[json.size()] = '\0';
        return ok ? 0 : -2;
    }
}

extern "C" {
    int nexus_core_check_config_text(const char* kdl_text, char* err_buf, size_t err_cap) {
        try {
            write_c_buf({}, err_buf, err_cap);
            if (!kdl_text) {
                write_c_buf("kdl_text must not be null", err_buf, err_cap);
                return 2;
            }
            auto parsed = config::parse_kdl(kdl_text);
            if (!parsed) {
                write_c_buf(parsed.error(), err_buf, err_cap);
                return 1;
            }
            return 0;
        } catch (...) {
            write_c_buf("internal error", err_buf, err_cap);
            return 1;
        }
    }

    int nexus_core_convert_config(const char* format, const char* input_text,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!input_text) {
                write_c_buf("input_text must not be null", err_buf, err_cap);
                return -1;
            }
            auto parsed_fmt = provider::parse_format(format ? std::string_view(format) : std::string_view{}, true);
            if (!parsed_fmt) {
                write_c_buf("unsupported config format", err_buf, err_cap);
                return -1;
            }
            provider::ConvertOptions opts{.format = *parsed_fmt};
            auto res = provider::convert_config_to_kdl(input_text, opts);
            if (!res) {
                write_c_buf(res.error(), err_buf, err_cap);
                return -2;
            }
            auto const& kdl = res->first;
            if (out_len) *out_len = kdl.size();
            if (!out_buf || out_cap <= kdl.size()) return -4;
            std::ranges::copy(kdl, out_buf);
            out_buf[kdl.size()] = '\0';
            return 0;
        } catch (...) {
            write_c_buf("internal error", err_buf, err_cap);
            return -2;
        }
    }

    int nexus_core_compose_workspace(const char* workspace_json, const char* host_json,
        const char* secrets_dir, const char* active_profile_id,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !host_json) { write_c_buf("workspace_json and host_json must not be null", err_buf, err_cap); return -1; }
            provider::WorkspaceComposeOptions opts{
                .secrets_dir = secrets_dir ? std::string(secrets_dir) : std::string{},
                .active_profile_id = active_profile_id ? std::string(active_profile_id) : std::string{},
            };
            auto res = provider::compose_workspace(workspace_json, host_json, opts);
            return write_json_result(res.ok, res.errors, provider::serialize_compose_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_refresh_subscription(const char* workspace_json, const char* subscription_id,
        const char* payload_text, const char* format, long long now_ms,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !subscription_id || !payload_text) {
                write_c_buf("workspace_json, subscription_id, and payload_text must not be null", err_buf, err_cap);
                return -1;
            }
            auto parsed_fmt = provider::parse_format(format ? std::string_view(format) : std::string_view{}, true);
            if (!parsed_fmt) { write_c_buf("unsupported config format", err_buf, err_cap); return -1; }
            provider::WorkspaceRefreshOptions opts{
                .subscription_id = subscription_id,
                .format = *parsed_fmt,
                .now_ms = static_cast<std::int64_t>(now_ms),
            };
            auto res = provider::refresh_workspace_subscription(workspace_json, payload_text, opts);
            return write_json_result(res.ok, res.errors, provider::serialize_refresh_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_compose_raw_kdl_override(const char* raw_kdl, const char* host_json,
        const char* secrets_dir, const char* workspace_json, int untrusted, int override_dns,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!raw_kdl || !host_json) { write_c_buf("raw_kdl and host_json must not be null", err_buf, err_cap); return -1; }
            provider::WorkspaceComposeOptions opts{
                .secrets_dir = secrets_dir ? std::string(secrets_dir) : std::string{},
                .untrusted_raw_kdl = (untrusted != 0),
                .override_dns = (override_dns != 0),
            };
            auto res = provider::compose_raw_kdl_override(
                raw_kdl, host_json, opts, workspace_json ? std::string_view(workspace_json) : std::string_view{});
            return write_json_result(res.ok, res.errors, provider::serialize_compose_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_export_share(const char* workspace_json, const char* profile_ids_csv,
        char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !profile_ids_csv) { write_c_buf("workspace_json and profile_ids_csv must not be null", err_buf, err_cap); return -1; }
            std::vector<std::string> ids;
            for (std::string_view rest(profile_ids_csv); !rest.empty();) {
                auto c = rest.find(',');
                auto tok = rest.substr(0, c);
                while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.front()))) tok.remove_prefix(1);
                while (!tok.empty() && std::isspace(static_cast<unsigned char>(tok.back()))) tok.remove_suffix(1);
                if (!tok.empty()) ids.emplace_back(tok);
                if (c == std::string_view::npos) break;
                rest.remove_prefix(c + 1);
            }
            auto res = provider::export_workspace_share(workspace_json, ids);
            return write_json_result(res.ok, res.errors, provider::serialize_share_export_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_import_share(const char* workspace_json, const char* share_uri,
        const char* subscription_id, char* out_buf, size_t out_cap, size_t* out_len,
        char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !share_uri) { write_c_buf("workspace_json and share_uri must not be null", err_buf, err_cap); return -1; }
            auto res = provider::import_workspace_share(
                workspace_json, share_uri, subscription_id ? std::string_view(subscription_id) : std::string_view{});
            return write_json_result(res.ok, res.errors, provider::serialize_share_import_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_seal_sync_v2(const char* workspace_json, const char* passphrase,
        const char* device_label, const char* secrets_dir, char* out_buf, size_t out_cap, size_t* out_len,
        char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!workspace_json || !passphrase) { write_c_buf("workspace_json and passphrase must not be null", err_buf, err_cap); return -1; }
            auto res = provider::seal_workspace_sync(
                workspace_json, passphrase, device_label ? std::string_view(device_label) : std::string_view{},
                secrets_dir ? std::string_view(secrets_dir) : std::string_view{});
            return write_json_result(res.ok, res.errors, provider::serialize_sync_seal_result_json(res),
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }

    int nexus_core_workspace_open_sync_v2(const char* envelope_json, const char* passphrase,
        const char* secrets_dir, char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap) {
        try {
            if (out_len) *out_len = 0;
            write_c_buf({}, err_buf, err_cap);
            if (!envelope_json || !passphrase) { write_c_buf("envelope_json and passphrase must not be null", err_buf, err_cap); return -1; }
            std::string_view const sec_dir = secrets_dir ? std::string_view(secrets_dir) : std::string_view{};
            auto staged = provider::open_workspace_sync_staged(envelope_json, passphrase, sec_dir);
            auto json = provider::serialize_sync_open_result_json(staged.result);
            if (!out_buf || out_cap <= json.size() || !staged.result.ok || !staged.has_pending_secrets()) {
                return write_json_result(staged.result.ok, staged.result.errors, json,
                    out_buf, out_cap, out_len, err_buf, err_cap);
            }
            if (auto committed = staged.commit_secrets(); !committed) {
                provider::WorkspaceSyncOpenResult fail{}; fail.errors.push_back(committed.error());
                return write_json_result(false, fail.errors, provider::serialize_sync_open_result_json(fail),
                    out_buf, out_cap, out_len, err_buf, err_cap);
            }
            return write_json_result(staged.result.ok, staged.result.errors, json,
                out_buf, out_cap, out_len, err_buf, err_cap);
        } catch (...) { write_c_buf("internal error", err_buf, err_cap); return -2; }
    }
}
