#ifndef NEXUS_CORE_C_API_H
#define NEXUS_CORE_C_API_H

#include <stddef.h>

#if defined(_WIN32)
#  if defined(NEXUS_CORE_SHARED)
#    define NEXUS_CORE_EXPORT __declspec(dllexport)
#  else
#    define NEXUS_CORE_EXPORT
#  endif
#elif defined(__GNUC__) || defined(__clang__)
#  define NEXUS_CORE_EXPORT __attribute__((visibility("default")))
#else
#  define NEXUS_CORE_EXPORT
#endif

#ifdef __cplusplus
extern "C" {
#endif

/// Returns the static core version string.
NEXUS_CORE_EXPORT const char* nexus_core_version(void);

/// Runs the proxy core synchronously. argv[0] is the command ("run").
NEXUS_CORE_EXPORT int nexus_core_run_args(int argc, char* const* argv);

/// Signals that the embedded runtime accepts control requests. Called once on the
/// run thread before the event loop, outside the lifecycle lock. Startup errors
/// return without calling ready. ctx must stay valid until the call returns.
typedef void (*nexus_core_ready_fn)(void* ctx);
NEXUS_CORE_EXPORT int nexus_core_run_args_with_ready(int argc, char* const* argv, nexus_core_ready_fn ready, void* ctx);

/// Validates a KDL configuration file at `config_path`; returns 0 on success.
NEXUS_CORE_EXPORT int nexus_core_check_config(const char* config_path);

/// Requests graceful shutdown of an active embedded core loop.
NEXUS_CORE_EXPORT void nexus_core_request_stop(void);

/// Requests configuration reload of an active embedded core loop.
NEXUS_CORE_EXPORT void nexus_core_request_reload(void);

/// Signals an OS network-path change (e.g. Wi-Fi <-> cellular handoff) to trigger QUIC path migration and DNS/egress refresh.
NEXUS_CORE_EXPORT void nexus_core_request_network_change(void);

/// Returns 1 while `nexus_core_run_args` is active, 0 otherwise.
NEXUS_CORE_EXPORT int nexus_core_is_running(void);

/// Callback invoked for every outbound/DNS socket fd before connecting (Android VpnService.protect).
typedef int (*nexus_protect_fd_fn)(int fd, void* ctx);

/// Callback invoked when the userspace TUN bridge produces an IP packet (iOS NEPacketTunnelProvider).
typedef void (*nexus_packet_output_fn)(const unsigned char* packet, size_t len, void* ctx);

/// Registers or clears (`cb == NULL`) the process-wide socket protection hook.
NEXUS_CORE_EXPORT void nexus_core_set_protect_fd_callback(nexus_protect_fd_fn cb, void* ctx);

/// Registers an external TUN descriptor (`fd < 0` clears). `skip_ioctl` bypasses TUNGETIFF (Android).
NEXUS_CORE_EXPORT void nexus_core_set_tun_fd(int fd, int adopt, int skip_ioctl);

/// Enables or disables the userspace packet bridge for TUN inbounds; returns 0 on success.
NEXUS_CORE_EXPORT int nexus_core_tun_bridge_enable(int enabled, unsigned short mtu,
    nexus_packet_output_fn on_outbound_packet, void* ctx);

/// Injects an inbound raw IP packet from host VPN flow into Nexus; returns 0 on success.
NEXUS_CORE_EXPORT int nexus_core_tun_bridge_inject(const unsigned char* packet, size_t len);

/// Pops an outbound raw IP packet from Nexus when no callback is set; returns 0 (copied), 1 (empty),
/// -4 (buffer too small; front packet preserved and `*out_len` set to required size), or other <0 on error.
NEXUS_CORE_EXPORT int nexus_core_tun_bridge_pop_outbound(unsigned char* out_buf, size_t capacity, size_t* out_len);

/// Returns a static comma-separated list of compile-time features enabled in this build.
NEXUS_CORE_EXPORT const char* nexus_core_build_features(void);

/// Validates an in-memory KDL configuration string; writes error to `err_buf` on failure; returns 0 on valid.
NEXUS_CORE_EXPORT int nexus_core_check_config_text(const char* kdl_text, char* err_buf, size_t err_cap);

/// Converts external config (`auto`, `clash`, `singbox`, `uri`, `base64`, `sip008`) to Nexus KDL.
/// Sets `*out_len` to exact KDL byte length; returns -4 if `out_buf` is null or `out_cap <= *out_len`.
NEXUS_CORE_EXPORT int nexus_core_convert_config(const char* format, const char* input_text,
    char* out_buf, size_t out_cap, size_t* out_len, char* err_buf, size_t err_cap);

/// Configures or clears (`enabled == 0`) OS system proxy settings; returns 0 on success.
NEXUS_CORE_EXPORT int nexus_core_set_system_proxy(int enabled, const char* host,
    unsigned short http_port, unsigned short socks_port, const char* bypass_csv);

/// Writes compact native Nexus runtime metadata JSON into `out_buf`; returns -4 if buffer too small.
NEXUS_CORE_EXPORT int nexus_core_runtime_info_json(char* out_buf, size_t out_cap, size_t* out_len);

/// Compiles canonical Layer 1 Workspace v2 JSON + Layer 3 HostConfig v2 JSON into validated KDL 2.0 + JSON result.
/// `active_profile_id` may be NULL or empty. Result JSON includes `diagnostics[]`.
/// Sets `*out_len` to exact result JSON byte length; returns -4 if `out_buf` is null or `out_cap <= *out_len`.
/// Returns 0 on valid composition (`ok: true`), -2 on validation/compose errors (structured JSON still written), -1 on bad args.
NEXUS_CORE_EXPORT int nexus_core_compose_workspace(
    const char* workspace_json,
    const char* host_json,
    const char* secrets_dir,
    const char* active_profile_id,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Refreshes a subscription in Layer 1 Workspace v2 JSON via Core's canonical 5-tier identity-preserving matcher.
/// `format` may be NULL/empty/`auto`, `uri`, `base64`, `clash`, `sing-box`/`singbox`, `sip008`; `now_ms <= 0` keeps timestamps.
/// Uses `-4` buffer-sizing convention (0 ok, -2 errors, -1 bad args).
NEXUS_CORE_EXPORT int nexus_core_workspace_refresh_subscription(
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
NEXUS_CORE_EXPORT int nexus_core_compose_raw_kdl_override(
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
NEXUS_CORE_EXPORT int nexus_core_workspace_export_share(
    const char* workspace_json,
    const char* profile_ids_csv,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Imports a `nexus://share/v1/...` bundle into `workspace_json` (binding `self` to optional `subscription_id`).
NEXUS_CORE_EXPORT int nexus_core_workspace_import_share(
    const char* workspace_json,
    const char* share_uri,
    const char* subscription_id,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Seals canonical Layer 1 `workspace_json` into an E2EE `nexus-sync-v1` envelope (scrypt + XChaCha20-Poly1305).
NEXUS_CORE_EXPORT int nexus_core_workspace_seal_sync(
    const char* workspace_json,
    const char* passphrase,
    const char* device_label,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Opens and verifies an E2EE `nexus-sync-v1` envelope back into canonical Layer 1 `workspace_json`.
NEXUS_CORE_EXPORT int nexus_core_workspace_open_sync(
    const char* envelope_json,
    const char* passphrase,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Seals canonical Layer 1 `workspace_json` into an E2EE `nexus-sync-v1` envelope (scrypt + XChaCha20-Poly1305).
/// When `secrets_dir` is non-null/non-empty, managed secret files referenced by custom_kdl are bundled.
NEXUS_CORE_EXPORT int nexus_core_workspace_seal_sync_v2(
    const char* workspace_json,
    const char* passphrase,
    const char* device_label,
    const char* secrets_dir,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

/// Opens and verifies an E2EE `nexus-sync-v1` envelope back into canonical Layer 1 `workspace_json`.
/// When `secrets_dir` is non-null/non-empty and the call writes the final output buffer (not a `-4` size probe),
/// bundled managed secret files are restored atomically into `secrets_dir`.
NEXUS_CORE_EXPORT int nexus_core_workspace_open_sync_v2(
    const char* envelope_json,
    const char* passphrase,
    const char* secrets_dir,
    char* out_buf, size_t out_cap, size_t* out_len,
    char* err_buf, size_t err_cap);

#ifdef __cplusplus
}
#endif

#endif
