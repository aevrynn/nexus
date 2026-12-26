package org.nexus.android.bridge.vpn

/** Keep system errors localizable even when the app language changes during consent. */
data class LaunchProblem(val zh: String, val en: String = zh) {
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
        val configNotReady = LaunchProblem(
            "配置未就绪，请检查配置后重新连接",
            "Configuration is not ready. Check your settings and reconnect.",
        )
        val tunUnavailable = LaunchProblem(
            "系统未授予 TUN 权限",
            "Android did not grant VPN interface access.",
        )
        val coreMissing = LaunchProblem(
            "内核不可用，请安装带内核的 Nexus 完整安装包",
            "Core unavailable. Install the Nexus APK that includes the core.",
        )
        val engineStartup = LaunchProblem("内核引擎启动失败", "Could not start the core.")
        fun coreExit(code: Int) = LaunchProblem(
            "内核异常退出 (code=$code)",
            "The core stopped unexpectedly (code=$code).",
        )

        fun config(detail: String?): LaunchProblem {
            if (detail.isNullOrBlank()) return LaunchProblem("配置生成失败", "Could not prepare the configuration")
            return LaunchProblem(detail)
        }
    }
}

internal class TunnelStartupException(val problem: LaunchProblem) : IllegalStateException(problem.en)
