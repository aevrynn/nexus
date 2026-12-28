package org.nexus.android.ui

import android.content.ClipboardManager
import android.content.Context
import androidx.compose.runtime.Composable
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.model.TrafficRateFormatter
import org.nexus.android.bridge.workspace.WorkspaceSyncBridge

enum class NexusWindowSizeClass {
    COMPACT,
    MEDIUM,
    EXPANDED,
}

data class UiLogLine(
    val seq: Long,
    val text: String,
)

@Composable
fun rememberWindowSizeClass(): NexusWindowSizeClass {
    val density = LocalDensity.current
    val (width, height) = LocalWindowInfo.current.containerSize
    val widthDp = with(density) { width.toDp() }
    val heightDp = with(density) { height.toDp() }
    return when {
        widthDp >= 840.dp && heightDp >= 480.dp && density.fontScale < 1.5f -> NexusWindowSizeClass.EXPANDED
        widthDp >= 600.dp -> NexusWindowSizeClass.MEDIUM
        else -> NexusWindowSizeClass.COMPACT
    }
}

fun formatTrafficBytes(bytes: Long): String {
    val safe = bytes.coerceAtLeast(0L)
    return when {
        safe >= 1024L * 1024L * 1024L -> "%.2f GB".format(safe / (1024.0 * 1024.0 * 1024.0))
        safe >= 1024L * 1024L -> "%.1f MB".format(safe / (1024.0 * 1024.0))
        safe >= 1024L -> "${safe / 1024L} KB"
        else -> "$safe B"
    }
}

fun formatCompactBytes(bytes: Long): String = formatTrafficBytes(bytes)

fun formatTrafficRate(bytesPerSec: Long): String = TrafficRateFormatter.formatRate(bytesPerSec)

fun splitTrafficRate(bytesPerSec: Long): Pair<String, String> = TrafficRateFormatter.splitRate(bytesPerSec)

fun formatDurationClock(elapsedMs: Long): String {
    val totalSec = (elapsedMs / 1000L).coerceAtLeast(0L)
    val hrs = totalSec / 3600L
    val mins = (totalSec % 3600L) / 60L
    val secs = totalSec % 60L
    return "%02d:%02d:%02d".format(hrs, mins, secs)
}

internal fun formatCanonicalGroupLabel(tag: String, displayName: String = ""): String {
    val cleanTag = tag.trim()
    val cleanName = displayName.trim()
    if (cleanTag.equals("proxy", ignoreCase = true) ||
        cleanTag.equals("grp_proxy", ignoreCase = true) ||
        cleanName.equals("Proxy", ignoreCase = true)
    ) {
        return "默认"
    }
    return cleanName.ifBlank { cleanTag }
}

private val rawKdlRouting = Regex("""(?:^|[;\n}])\s*routing\s*\{""")
private val rawKdlOutbounds = Regex("""(?:^|[;\n}])\s*outbounds\s*\{""")

// URI-backed clipboard entries may require a ContentResolver read.
internal suspend fun Context.readClipboardText(): String = withContext(Dispatchers.IO) {
    try {
        getSystemService(ClipboardManager::class.java)?.primaryClip?.takeIf { it.itemCount > 0 }
            ?.getItemAt(0)?.coerceToText(this@readClipboardText)?.toString()?.trim().orEmpty()
    } catch (_: SecurityException) {
        ""
    }
}

internal suspend fun importClipboardPayload(
    raw: String,
    onImportWorkspaceShare: suspend (String) -> String,
    onImportWorkspaceBackup: suspend (String) -> String,
    onImportRawConfig: suspend (String) -> String,
    onImportSubscription: suspend (String, String) -> String,
    onImportShareLink: suspend (String) -> String,
): String {
    val trimmed = raw.trim()
    if (trimmed.isEmpty()) return "剪贴板为空"
    val lower = trimmed.lowercase()
    return when {
        trimmed.startsWith(WorkspaceSyncBridge.SHARE_URI_PREFIX) -> onImportWorkspaceShare(trimmed)
        trimmed.startsWith("{") && trimmed.contains("\"schema_version\"") -> onImportWorkspaceBackup(trimmed)
        rawKdlRouting.containsMatchIn(trimmed) && rawKdlOutbounds.containsMatchIn(trimmed) ->
            onImportRawConfig(trimmed)
        (lower.startsWith("https://") || lower.startsWith("http://127.0.0.1")) && !lower.contains("@") ->
            onImportSubscription("订阅", trimmed)
        else -> onImportShareLink(trimmed)
    }
}
