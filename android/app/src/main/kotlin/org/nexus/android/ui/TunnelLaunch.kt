package org.nexus.android.ui

import android.os.Bundle
import org.nexus.android.bridge.vpn.NexusVpnService
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidRunMode

/** Only the pending action crosses a permission dialog. Re-resolve the runtime path on return. */
internal data class TunnelLaunch(
    val needsVpn: Boolean,
    val restart: Boolean,
    val fakeIpv6Pool: String,
    val tailscaleRoutes: Boolean = false,
) {
    val action: String
        get() = if (restart) NexusVpnService.ACTION_RESTART else NexusVpnService.ACTION_START

    fun save() = Bundle().apply {
        putBoolean("vpn", needsVpn)
        putBoolean("restart", restart)
        putString("pool", fakeIpv6Pool)
        putBoolean("tailscaleRoutes", tailscaleRoutes)
    }

    companion object {
        fun from(state: WorkspaceUiState, restart: Boolean, tailscaleRoutes: Boolean = false): TunnelLaunch {
            val host = state.host.android
            val pool = if (AndroidHostConfig.needsFakeIpv6Route(state.document, host)) {
                state.document.dns.simple.fakeIpV6Pool
            } else ""
            return TunnelLaunch(host.runMode == AndroidRunMode.VPN, restart, pool, tailscaleRoutes)
        }

        fun restore(saved: Bundle) = TunnelLaunch(
            saved.getBoolean("vpn", true), saved.getBoolean("restart"), saved.getString("pool").orEmpty(),
            saved.getBoolean("tailscaleRoutes"),
        )
    }
}
