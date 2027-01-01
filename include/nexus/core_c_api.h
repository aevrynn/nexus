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

/// Register a statically linked plugin before starting the embedded host.
/// The descriptor and its callbacks must remain valid until process exit.
/// Returns 0 on success, 1 on failure, 2 for invalid or duplicate input.
struct nx_protocol_v4;
NEXUS_CORE_EXPORT int nexus_core_register_protocol(const struct nx_protocol_v4* descriptor);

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

/// Writes compact native Nexus runtime metadata JSON into `out_buf`; returns -4 if buffer too small.
NEXUS_CORE_EXPORT int nexus_core_runtime_info_json(char* out_buf, size_t out_cap, size_t* out_len);

#ifdef __cplusplus
}
#endif

#endif
