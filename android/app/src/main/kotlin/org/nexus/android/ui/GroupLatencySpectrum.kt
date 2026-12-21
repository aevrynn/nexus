package org.nexus.android.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.OutboundMemberSnapshot
import org.nexus.android.ui.theme.NexusExtendedColors
import org.nexus.android.ui.theme.NexusTheme

enum class LatencyTier {
    FAST,      // <80ms -> Signal Emerald
    GOOD,      // 80..179ms -> Cobalt
    MEDIUM,    // 180..349ms -> Amber
    SLOW,      // >=350ms -> Slow Orange
    FAILED,    // timeout / error / unreachable / circuit_open / 0ms -> Danger
    UNPROBED,  // <0ms -> Muted
}

enum class QuotaTier {
    NORMAL,    // <75% -> Emerald
    WARNING,   // 75..89% -> Amber
    CRITICAL,  // >=90% -> Danger
}

fun classifyQuotaTier(usedBytes: Long, totalBytes: Long): QuotaTier {
    if (totalBytes <= 0L) return QuotaTier.NORMAL
    val ratio = (usedBytes.coerceAtLeast(0L).toDouble() / totalBytes.toDouble()).toFloat()
    return when {
        ratio >= 0.90f -> QuotaTier.CRITICAL
        ratio >= 0.75f -> QuotaTier.WARNING
        else -> QuotaTier.NORMAL
    }
}

internal fun quotaTierColor(tier: QuotaTier, ext: NexusExtendedColors): Color = when (tier) {
    QuotaTier.NORMAL -> ext.success
    QuotaTier.WARNING -> ext.warning
    QuotaTier.CRITICAL -> ext.danger
}

data class GroupLatencyStats(
    val total: Int,
    val healthyCount: Int,
    val p50Ms: Long?,
    val maxHealthyMs: Long,
    val fastCount: Int,
    val goodCount: Int,
    val mediumCount: Int,
    val slowCount: Int,
    val badCount: Int,
    val unprobedCount: Int,
)

fun isLatencyFailed(latencyMs: Long, state: String): Boolean {
    val s = state.trim().lowercase()
    return s == "timeout" ||
        s == "unreachable" ||
        s == "error" ||
        s == "down" ||
        s == "failed" ||
        s == "circuit_open" ||
        latencyMs == 0L
}

fun classifyLatencyTier(latencyMs: Long, state: String): LatencyTier = when {
    isLatencyFailed(latencyMs, state) -> LatencyTier.FAILED
    latencyMs < 0L -> LatencyTier.UNPROBED
    latencyMs < 80L -> LatencyTier.FAST
    latencyMs < 180L -> LatencyTier.GOOD
    latencyMs < 350L -> LatencyTier.MEDIUM
    else -> LatencyTier.SLOW
}

internal fun latencyTierContentColor(tier: LatencyTier, ext: NexusExtendedColors): Color = when (tier) {
    LatencyTier.FAST -> ext.success
    LatencyTier.GOOD -> ext.protocolTls
    LatencyTier.MEDIUM -> ext.warning
    LatencyTier.SLOW -> ext.slow
    LatencyTier.FAILED -> ext.danger
    LatencyTier.UNPROBED -> ext.muted
}

internal fun latencyTierContainerColor(tier: LatencyTier, ext: NexusExtendedColors): Color = when (tier) {
    LatencyTier.FAST -> ext.successContainer
    LatencyTier.GOOD -> ext.protocolTlsContainer
    LatencyTier.MEDIUM -> ext.warningContainer
    LatencyTier.SLOW -> ext.slowContainer
    LatencyTier.FAILED -> ext.dangerContainer
    LatencyTier.UNPROBED -> ext.mutedContainer
}

/**
 * Computes P50 median latency, max measured healthy latency, and unified 5-tier + unprobed counts:
 * - fast (<80ms, emerald), good (80..179ms, cobalt), medium (180..349ms, amber),
 * - slow (>=350ms, orange), bad (timeout/error/unreachable/circuit_open/0ms, danger), unprobed (<0ms, muted).
 */
fun computeGroupLatencyStats(members: List<OutboundMemberSnapshot>): GroupLatencyStats {
    if (members.isEmpty()) {
        return GroupLatencyStats(0, 0, null, 0L, 0, 0, 0, 0, 0, 0)
    }
    var fast = 0
    var good = 0
    var medium = 0
    var slow = 0
    var bad = 0
    var unprobed = 0
    val measured = ArrayList<Long>(members.size)

    for (i in members.indices) {
        val m = members[i]
        val effState = if (m.breakerOpen) "circuit_open" else m.state
        when (classifyLatencyTier(m.latencyMs, effState)) {
            LatencyTier.FAILED -> bad++
            LatencyTier.UNPROBED -> unprobed++
            LatencyTier.FAST -> {
                measured.add(m.latencyMs)
                fast++
            }
            LatencyTier.GOOD -> {
                measured.add(m.latencyMs)
                good++
            }
            LatencyTier.MEDIUM -> {
                measured.add(m.latencyMs)
                medium++
            }
            LatencyTier.SLOW -> {
                measured.add(m.latencyMs)
                slow++
            }
        }
    }
    measured.sort()
    val p50 = if (measured.isEmpty()) {
        null
    } else {
        val mid = measured.size / 2
        if (measured.size % 2 == 1) measured[mid] else (measured[mid - 1] + measured[mid]) / 2L
    }
    val maxHealthy = measured.lastOrNull() ?: 0L
    return GroupLatencyStats(
        total = members.size,
        healthyCount = measured.size,
        p50Ms = p50,
        maxHealthyMs = maxHealthy,
        fastCount = fast,
        goodCount = good,
        mediumCount = medium,
        slowCount = slow,
        badCount = bad,
        unprobedCount = unprobed,
    )
}

/**
 * Returns the relative width fraction `[0.06, 1.0]` for a healthy node's background meter,
 * or `0f` for failed / unprobed members.
 */
fun computeMemberRelativeFraction(
    latencyMs: Long,
    state: String,
    maxHealthyMs: Long,
): Float {
    if (maxHealthyMs <= 0L || latencyMs <= 0L || isLatencyFailed(latencyMs, state)) return 0f
    return (latencyMs.toFloat() / maxHealthyMs.toFloat()).coerceIn(0.06f, 1f)
}

/**
 * Flat `3.dp` (or `2.dp` in rail) 5-tier + unprobed Latency Spectrum Bar rendered purely in
 * `drawBehind` with zero `listOf`/`Pair`/iterator allocations and `0ms` instant state reflection.
 */
@Composable
internal fun LatencySpectrumBar(
    stats: GroupLatencyStats,
    modifier: Modifier = Modifier,
    height: Dp = 3.dp,
) {
    val ext = NexusTheme.colors
    val total = stats.total
    val fast = stats.fastCount
    val good = stats.goodCount
    val medium = stats.mediumCount
    val slow = stats.slowCount
    val bad = stats.badCount
    val unprobed = stats.unprobedCount
    val trackColor = ext.insetSurface
    val fastColor = ext.success
    val goodColor = ext.protocolTls
    val mediumColor = ext.warning
    val slowColor = ext.slow
    val badColor = ext.danger
    val unprobedColor = ext.muted.copy(alpha = 0.45f)

    Box(
        modifier = modifier
            .fillMaxWidth()
            .height(height)
            .clip(CircleShape)
            .drawBehind {
                drawRect(color = trackColor)
                if (total <= 0 || size.width <= 0f) return@drawBehind
                var nonZero = 0
                if (fast > 0) nonZero++
                if (good > 0) nonZero++
                if (medium > 0) nonZero++
                if (slow > 0) nonZero++
                if (bad > 0) nonZero++
                if (unprobed > 0) nonZero++
                if (nonZero == 0) return@drawBehind

                val gapPx = if (nonZero > 1) 1.5.dp.toPx() else 0f
                val totalGap = gapPx * (nonZero - 1)
                val usableW = (size.width - totalGap).coerceAtLeast(0f)
                val totalF = total.toFloat()
                var cursorX = 0f
                var drawn = 0

                if (fast > 0) {
                    cursorX = drawSpectrumSlice(fast, totalF, usableW, cursorX, gapPx, ++drawn < nonZero, fastColor)
                }
                if (good > 0) {
                    cursorX = drawSpectrumSlice(good, totalF, usableW, cursorX, gapPx, ++drawn < nonZero, goodColor)
                }
                if (medium > 0) {
                    cursorX = drawSpectrumSlice(medium, totalF, usableW, cursorX, gapPx, ++drawn < nonZero, mediumColor)
                }
                if (slow > 0) {
                    cursorX = drawSpectrumSlice(slow, totalF, usableW, cursorX, gapPx, ++drawn < nonZero, slowColor)
                }
                if (bad > 0) {
                    cursorX = drawSpectrumSlice(bad, totalF, usableW, cursorX, gapPx, ++drawn < nonZero, badColor)
                }
                if (unprobed > 0) {
                    drawSpectrumSlice(unprobed, totalF, usableW, cursorX, gapPx, false, unprobedColor)
                }
            },
    )
}

private fun DrawScope.drawSpectrumSlice(
    count: Int,
    totalF: Float,
    usableW: Float,
    cursorX: Float,
    gapPx: Float,
    appendGap: Boolean,
    color: Color,
): Float {
    val w = usableW * (count.toFloat() / totalF)
    if (w > 0.5f) {
        drawRect(color = color, topLeft = Offset(cursorX, 0f), size = Size(w, size.height))
    }
    return cursorX + w + if (appendGap) gapPx else 0f
}

internal fun applyMemberProbeMap(
    groups: List<OutboundGroupSnapshot>,
    targetGroupTag: String,
    probed: Map<String, Pair<String, Long>>,
): List<OutboundGroupSnapshot> = groups.map { grp ->
    if (targetGroupTag.isNotEmpty() && grp.tag != targetGroupTag) grp
    else grp.copy(
        members = grp.members.map { m ->
            probed[m.name]?.let { (st, ms) -> m.copy(state = st, latencyMs = ms) } ?: m
        },
    )
}
