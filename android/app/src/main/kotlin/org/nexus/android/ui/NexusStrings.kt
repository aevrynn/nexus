package org.nexus.android.ui

import androidx.compose.runtime.Composable
import androidx.compose.runtime.staticCompositionLocalOf
import org.nexus.android.bridge.workspace.AndroidAppLanguage
import java.util.Locale

/**
 * Bilingual language CompositionLocal (`true` = English, `false` = Simplified Chinese).
 * Resolved from Layer 3 SQLite `host_kv` (`AndroidHostSection.appLanguage`).
 */
val LocalNexusLang = staticCompositionLocalOf { false }

fun isEnglishLanguage(lang: AndroidAppLanguage): Boolean = when (lang) {
    AndroidAppLanguage.EN -> true
    AndroidAppLanguage.ZH -> false
    AndroidAppLanguage.SYSTEM -> !Locale.getDefault().language.startsWith("zh", ignoreCase = true)
}

@Composable
internal fun nxT(zh: String, en: String): String = if (LocalNexusLang.current) en else zh

@Composable
internal fun NexusTab.localizedLabel(): String = nxT(zh, en)

internal fun modeLabel(mode: String, english: Boolean): String = when (mode) {
    "global" -> if (english) "Global" else "全局"
    "direct" -> if (english) "Direct" else "直连"
    else -> if (english) "Rule" else "规则"
}

@Composable
internal fun formatRestartReasonLocalized(reason: String): String {
    val isEn = LocalNexusLang.current
    return when (reason.trim().lowercase()) {
        "listeners", "inbounds" -> if (isEn) "Inbound listeners" else "监听入站"
        "dns", "dns-listen", "dns-fakeip", "dns-root" -> if (isEn) "DNS engine" else "DNS 引擎"
        "tun" -> "TUN"
        "mesh-identity", "tailscale-routes" -> if (isEn) "Mesh endpoint" else "Mesh 端点"
        "endpoints" -> if (isEn) "Endpoints" else "端点"
        "workers" -> if (isEn) "Workers" else "工作线程"
        "control", "control_api" -> if (isEn) "Control API" else "控制接口"
        "state" -> if (isEn) "State storage" else "状态存储"
        "log" -> if (isEn) "Logging" else "日志配置"
        "ntp" -> "NTP"
        "services" -> if (isEn) "Services" else "本地服务"
        "routing" -> if (isEn) "Routing" else "路由"
        "outbounds" -> if (isEn) "Outbounds" else "出站"
        "certificate-provider" -> if (isEn) "Certificates" else "证书提供者"
        else -> reason.trim().ifEmpty { if (isEn) "Configuration" else "配置变更" }
    }
}
