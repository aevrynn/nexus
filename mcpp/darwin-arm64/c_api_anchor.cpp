#include "../../include/nexus/core_c_api.h"

extern "C" __attribute__((used, visibility("default"))) void const* const nexus_apple_c_api_anchor[] = {
    reinterpret_cast<void const*>(&nexus_core_register_protocol),
    reinterpret_cast<void const*>(&nexus_core_version),
    reinterpret_cast<void const*>(&nexus_core_run_args),
    reinterpret_cast<void const*>(&nexus_core_run_args_with_ready),
    reinterpret_cast<void const*>(&nexus_core_check_config),
    reinterpret_cast<void const*>(&nexus_core_request_stop),
    reinterpret_cast<void const*>(&nexus_core_request_reload),
    reinterpret_cast<void const*>(&nexus_core_request_network_change),
    reinterpret_cast<void const*>(&nexus_core_is_running),
    reinterpret_cast<void const*>(&nexus_core_set_protect_fd_callback),
    reinterpret_cast<void const*>(&nexus_core_set_tun_fd),
    reinterpret_cast<void const*>(&nexus_core_tun_bridge_enable),
    reinterpret_cast<void const*>(&nexus_core_tun_bridge_inject),
    reinterpret_cast<void const*>(&nexus_core_tun_bridge_pop_outbound),
    reinterpret_cast<void const*>(&nexus_core_build_features),
    reinterpret_cast<void const*>(&nexus_core_runtime_info_json),
};
