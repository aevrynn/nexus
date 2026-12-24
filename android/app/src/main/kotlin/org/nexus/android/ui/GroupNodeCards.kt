package org.nexus.android.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.OutboundMemberSnapshot
import org.nexus.android.ui.theme.NexusTheme

/**
 * Bento-styled Policy Group Summary Card preserving Nexus P50 & 5-tier LatencySpectrumBar.
 */
@Composable
internal fun GroupSummaryStrip(
    group: OutboundGroupSnapshot,
    isProbing: Boolean,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val stats = remember(group) { computeGroupLatencyStats(group.members) }
    val activeMember = group.members.firstOrNull { it.selected }
    val modeLabel = when {
        group.manualOverride -> "手动"
        group.mode == "selector" -> "手动"
        else -> "自动"
    }
    val (modeBg, modeFg) = when {
        group.manualOverride -> ext.warningContainer to ext.warning
        group.mode == "selector" -> MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
        else -> ext.wellSurface to MaterialTheme.colorScheme.onSurfaceVariant
    }

    OpticalCard(
        modifier = modifier.fillMaxWidth(),
        cornerRadius = 16.dp,
    ) {
        Column(modifier = Modifier.fillMaxWidth()) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                Column(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Text(
                            text = formatCanonicalGroupLabel(group.tag, group.displayName),
                            style = MaterialTheme.typography.titleMedium,
                            fontWeight = FontWeight.ExtraBold,
                            color = MaterialTheme.colorScheme.onSurface,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                            modifier = Modifier.weight(1f, fill = false),
                        )
                        StatusPill(
                            text = modeLabel,
                            containerColor = modeBg,
                            contentColor = modeFg,
                        )
                    }
                    GroupExitLabels(group, isProbing = isProbing)
                }
                Column(
                    horizontalAlignment = Alignment.End,
                    verticalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    if (activeMember != null && activeMember.latencyMs > 0L) {
                        LatencyReadoutText(latencyMs = activeMember.latencyMs, state = activeMember.state)
                    }
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        stats.p50Ms?.let { p50 ->
                            val p50Tier = classifyLatencyTier(p50, "ok")
                            StatusPill(
                                text = "P50 ${p50}ms",
                                containerColor = latencyTierContainerColor(p50Tier, ext),
                                contentColor = latencyTierContentColor(p50Tier, ext),
                                mono = true,
                            )
                        }
                        StatusPill(
                            text = "${stats.healthyCount}/${stats.total}",
                            containerColor = if (stats.healthyCount > 0) ext.successContainer else ext.mutedContainer,
                            contentColor = if (stats.healthyCount > 0) ext.success else ext.muted,
                            mono = true,
                        )
                    }
                }
            }
            if (isProbing) {
                LinearProgressIndicator(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(horizontal = 16.dp)
                        .padding(bottom = 12.dp)
                        .height(4.dp)
                        .clip(CircleShape),
                    color = MaterialTheme.colorScheme.primary,
                    trackColor = ext.insetSurface,
                )
            } else if (stats.total > 0) {
                LatencySpectrumBar(
                    stats = stats,
                    height = 4.dp,
                    modifier = Modifier
                        .padding(horizontal = 16.dp)
                        .padding(bottom = 12.dp),
                )
            }
        }
    }
}

@Composable
internal fun GroupRailCard(
    group: OutboundGroupSnapshot,
    selected: Boolean,
    onClick: () -> Unit,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val stats = remember(group) { computeGroupLatencyStats(group.members) }
    OpticalCard(
        cornerRadius = 12.dp,
        borderColor = if (selected) primary else ext.hairline,
        borderWidth = if (selected) 1.5.dp else 0.75.dp,
        accentTint = if (selected) primary.copy(alpha = if (ext.isDark) 0.16f else 0.10f) else Color.Transparent,
        onClick = onClick,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = formatCanonicalGroupLabel(group.tag, group.displayName),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = if (selected) primary else MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (!group.manualOverride && group.mode != "selector") {
                    StatusPill(
                        text = "自动",
                        containerColor = MaterialTheme.colorScheme.primaryContainer,
                        contentColor = MaterialTheme.colorScheme.onPrimaryContainer,
                    )
                } else if (group.manualOverride) {
                    StatusPill(
                        text = "手动",
                        containerColor = ext.warningContainer,
                        contentColor = ext.warning,
                    )
                }
            }
            GroupExitLabels(group, summary = "${stats.healthyCount}/${stats.total}")
            if (stats.total > 0) {
                LatencySpectrumBar(stats = stats, height = 3.dp)
            }
        }
    }
}

/**
 * Border-first Proxy Node Card (`12dp` corners, `0.75dp` hairline, crisp `3dp` left primary accent stripe when selected).
 */
@Composable
internal fun GroupMemberCard(
    member: OutboundMemberSnapshot,
    onSelect: () -> Unit,
    isProbing: Boolean = false,
    onProbe: (() -> Unit)? = null,
) {
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val selected = member.selected

    OpticalCard(
        modifier = Modifier.fillMaxWidth(),
        cornerRadius = 12.dp,
        borderColor = if (selected) primary else ext.hairline,
        borderWidth = if (selected) 1.5.dp else 0.75.dp,
        accentTint = if (selected) primary.copy(alpha = if (ext.isDark) 0.16f else 0.10f) else Color.Transparent,
        onClick = if (!selected) onSelect else null,
    ) {
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 86.dp)
                .then(
                    if (selected) {
                        Modifier.drawBehind {
                            drawRect(
                                color = primary,
                                topLeft = Offset.Zero,
                                size = Size(3.dp.toPx(), size.height),
                            )
                        }
                    } else {
                        Modifier
                    },
                )
                .padding(
                    start = if (selected) 15.dp else 14.dp,
                    end = if (onProbe != null) 4.dp else 14.dp,
                    top = 12.dp,
                    bottom = if (onProbe != null) 2.dp else 12.dp,
                ),
            verticalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(end = if (onProbe != null) 10.dp else 0.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = member.label,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = if (selected) FontWeight.Bold else FontWeight.SemiBold,
                    color = if (selected) primary else MaterialTheme.colorScheme.onSurface,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (selected) {
                    Box(
                        modifier = Modifier
                            .size(18.dp)
                            .background(primary, CircleShape),
                        contentAlignment = Alignment.Center,
                    ) {
                        Icon(
                            painter = painterResource(R.drawable.ic_check),
                            contentDescription = "当前出站",
                            tint = MaterialTheme.colorScheme.onPrimary,
                            modifier = Modifier.size(11.dp),
                        )
                    }
                }
            }

            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = if (onProbe != null) 2.dp else 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    if (member.protocol.isNotBlank()) {
                        StatusPill(
                            text = member.protocol.uppercase(),
                            containerColor = ext.wellSurface,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                            mono = true,
                        )
                    }
                    if (member.overridden) {
                        StatusPill(
                            text = nxT("手动", "Manual"),
                            containerColor = ext.wellSurface,
                            contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }

                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    if (!member.breakerOpen && member.latencyMs > 0L) {
                        val sigTier = classifyLatencyTier(member.latencyMs, member.state)
                        LatencySignalBars(
                            latencyMs = member.latencyMs,
                            activeColor = latencyTierContentColor(sigTier, ext),
                            trackColor = ext.hairline,
                        )
                    }
                    LatencyReadoutText(
                        latencyMs = member.latencyMs,
                        state = if (member.breakerOpen) "circuit_open" else member.state,
                    )
                    if (onProbe != null) {
                        Box(
                            modifier = Modifier
                                .minimumInteractiveComponentSize()
                                .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                                .clip(CircleShape)
                                .semantics {
                                    contentDescription = if (isProbing) "测速中" else "单个出站测速"
                                    role = Role.Button
                                }
                                .clickable(enabled = !isProbing, onClick = onProbe),
                            contentAlignment = Alignment.Center,
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(28.dp)
                                    .background(ext.wellSurface, CircleShape),
                                contentAlignment = Alignment.Center,
                            ) {
                                if (isProbing) {
                                    CircularProgressIndicator(
                                        modifier = Modifier.size(13.dp),
                                        strokeWidth = 1.8.dp,
                                        color = primary,
                                    )
                                } else {
                                    Icon(
                                        painter = painterResource(R.drawable.ic_speed),
                                        contentDescription = null,
                                        tint = MaterialTheme.colorScheme.onSurfaceVariant,
                                        modifier = Modifier.size(14.dp),
                                    )
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun LatencySignalBars(
    latencyMs: Long,
    activeColor: Color,
    trackColor: Color,
) {
    val activeBars = when {
        latencyMs < 80L -> 4
        latencyMs < 180L -> 3
        latencyMs < 350L -> 2
        else -> 1
    }
    Box(
        modifier = Modifier
            .width(15.dp)
            .height(11.dp)
            .drawBehind {
                val barW = 2.5.dp.toPx()
                val gap = 1.5.dp.toPx()
                val rad = CornerRadius(1.dp.toPx(), 1.dp.toPx())
                for (i in 0 until 4) {
                    val h = ((i + 1) * 2.5f + 1f).dp.toPx()
                    drawRoundRect(
                        color = if (i < activeBars) activeColor else trackColor,
                        topLeft = Offset(i * (barW + gap), size.height - h),
                        size = Size(barW, h),
                        cornerRadius = rad,
                    )
                }
            },
    )
}

@Composable
private fun GroupExitLabels(group: OutboundGroupSnapshot, isProbing: Boolean = false, summary: String = "") {
    val udp = group.activeUdpLabel
    val active = group.activeLabel.ifEmpty { "—" }
    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = if (udp.isBlank()) active else "TCP  $active",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f, fill = false),
        )
        if (summary.isNotEmpty() || isProbing) {
            Text(if (isProbing) nxT("测速中…", "Testing…") else summary, style = MaterialTheme.typography.labelSmall)
        }
    }
    if (udp.isNotBlank()) {
        Text(
            text = "UDP  $udp",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.primary,
            maxLines = 2,
            overflow = TextOverflow.Ellipsis,
        )
    }
}
