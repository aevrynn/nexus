#ifndef NEXUS_WORKSPACE_C_API_H
#define NEXUS_WORKSPACE_C_API_H

#include <stddef.h>

#if defined(_WIN32)
#  if defined(NEXUS_WORKSPACE_SHARED)
#    define NEXUS_WORKSPACE_EXPORT __declspec(dllexport)
#  else
#    define NEXUS_WORKSPACE_EXPORT
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define NEXUS_WORKSPACE_EXPORT __attribute__((visibility("default")))
#else
#  define NEXUS_WORKSPACE_EXPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif

/// Validates an in-memory KDL configuration string; writes error to `err_buf` on failure; returns 0 on valid.
NEXUS_WORKSPACE_EXPORT int nexus_core_check_config_text(const char* kdl_text, char* err_buf, size_t err_cap);

/// Converts external config (`auto`, `clash`, `singbox`, `uri`, `base64`, `sip008`) to Nexus KDL.
/// Sets `*out_len` to exact KDL byte length; returns -4 if `out_buf` is null or `out_cap <= *out_len`.
NEXUS_WORKSPACE_EXPORT int nexus_core_convert_config(const char* format, const char* input_text,
    char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap);

/// Compiles canonical Layer 1 Workspace v2 JSON + Layer 3 HostConfig v2 JSON into validated KDL 2.0 + JSON result.
/// `active_profile_id` may be NULL or empty. Result JSON includes `diagnostics[]`.
/// Sets `*out_len` to exact result JSON byte length; returns -4 if `out_buf` is null or `out_cap <= *out_len`.
/// Returns 0 on valid composition (`ok: true`), -2 on validation/compose errors (structured JSON still written), -1 on bad args.
NEXUS_WORKSPACE_EXPORT int nexus_core_compose_workspace(
    const char* workspace_json,
    const char* host_json,
    const char* secrets_dir,
    const char* active_profile_id,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Refreshes a subscription in Layer 1 Workspace v2 JSON via Core's canonical 5-tier identity-preserving matcher.
/// `format` may be NULL/empty/`auto`, `uri`, `base64`, `clash`, `sing-box`/`singbox`, `sip008`; `now_ms <= 0` keeps timestamps.
/// Uses `-4` buffer-sizing convention (0 ok, -2 errors, -1 bad args).
NEXUS_WORKSPACE_EXPORT int nexus_core_workspace_refresh_subscription(
    const char* workspace_json,
    const char* subscription_id,
    const char* payload_text,
    const char* format,
    long long now_ms,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Composes a raw KDL configuration with host-override AST merge (inbounds, control, state, log, certificate, optional DNS).
/// `secrets_dir` is required whenever host inbounds configure password auth (may be NULL/empty otherwise).
/// `workspace_json` may be NULL or empty (used for DNS config when `override_dns != 0`); `untrusted != 0` enables sandbox checks.
/// Uses `-4` buffer-sizing convention (0 ok, -2 errors, -1 bad args).
NEXUS_WORKSPACE_EXPORT int nexus_core_compose_raw_kdl_override(
    const char* raw_kdl,
    const char* host_json,
    const char* secrets_dir,
    const char* workspace_json,
    int untrusted,
    int override_dns,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Exports selected profiles (`profile_ids_csv` comma-separated) to a `nexus://share/v1/...` bundle JSON result.
/// Uses the `-4` size-query convention; returns 0 on `ok: true`, -2 on errors (JSON still populated), -1 on bad args.
NEXUS_WORKSPACE_EXPORT int nexus_core_workspace_export_share(
    const char* workspace_json,
    const char* profile_ids_csv,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Imports a `nexus://share/v1/...` bundle into `workspace_json` (binding `self` to optional `subscription_id`).
NEXUS_WORKSPACE_EXPORT int nexus_core_workspace_import_share(
    const char* workspace_json,
    const char* share_uri,
    const char* subscription_id,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Seals canonical Layer 1 `workspace_json` into an E2EE `nexus-sync-v1` envelope (scrypt + XChaCha20-Poly1305).
/// When `secrets_dir` is non-null/non-empty, managed secret files referenced by custom_kdl are bundled.
NEXUS_WORKSPACE_EXPORT int nexus_core_workspace_seal_sync_v2(
    const char* workspace_json,
    const char* passphrase,
    const char* device_label,
    const char* secrets_dir,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Opens and verifies an E2EE `nexus-sync-v1` envelope back into canonical Layer 1 `workspace_json`.
/// When `secrets_dir` is non-null/non-empty and the call writes the final output buffer (not a `-4` size probe),
/// bundled managed secret files are restored atomically into `secrets_dir`.
NEXUS_WORKSPACE_EXPORT int nexus_core_workspace_open_sync_v2(
    const char* envelope_json,
    const char* passphrase,
    const char* secrets_dir,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif
