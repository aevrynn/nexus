package org.nexus.android.ui

import android.os.Bundle
import org.nexus.android.bridge.vpn.NexusVpnService
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidRunMode

/** Only the pending action crosses a permission dialog. Re-resolve the runtime path on return. */
internal data class TunnelLaunch(val needsVpn: Boolean, val restart: Boolean, val fakeIpv6Pool: String) {
    val action: String
        get() = if (restart) NexusVpnService.ACTION_RESTART else NexusVpnService.ACTION_START

    fun save() = Bundle().apply {
        putBoolean("vpn", needsVpn)
        putBoolean("restart", restart)
        putString("pool", fakeIpv6Pool)
    }

    companion object {
        fun from(state: WorkspaceUiState, restart: Boolean): TunnelLaunch {
            val host = state.host.android
            val pool = if (AndroidHostConfig.needsFakeIpv6Route(state.document, host)) {
                state.document.dns.simple.fakeIpV6Pool
            } else ""
            return TunnelLaunch(host.runMode == AndroidRunMode.VPN, restart, pool)
        }

        fun restore(saved: Bundle) = TunnelLaunch(
            saved.getBoolean("vpn", true), saved.getBoolean("restart"), saved.getString("pool").orEmpty(),
        )
    }
}

/** Keep system errors localizable even when the app language changes during consent. */
internal data class LaunchProblem(val zh: String, val en: String = zh) {
    fun text(english: Boolean) = if (english) en else zh

    companion object {
        val consentDenied = LaunchProblem(
            "未获得 VPN 授权，可重新连接并在系统弹窗中允许",
            "VPN access denied. Reconnect and allow access in the system dialog.",
        )
        val background = LaunchProblem(
            "系统暂时禁止启动服务，请回到前台重新连接",
            "Android blocked background startup. Open Nexus and reconnect.",
        )
        val permission = LaunchProblem(
            "启动服务所需权限不可用，请检查系统 VPN 设置",
            "Check VPN permissions in Android settings, then reconnect.",
        )
        fun config(detail: String?): LaunchProblem {
            if (detail.isNullOrBlank()) return LaunchProblem("配置生成失败", "Could not prepare the configuration")
            return LaunchProblem(detail)
        }
    }
}
