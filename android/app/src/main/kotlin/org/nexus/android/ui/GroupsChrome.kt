package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.FilterChipDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.OutboundMemberSnapshot
import org.nexus.android.ui.theme.NexusTheme

internal const val GROUPS_SORT_DEFAULT = "default"
internal const val GROUPS_SORT_LATENCY = "latency"

internal fun visibleMembers(
    members: List<OutboundMemberSnapshot>, search: String, sortMode: String, hideTimeout: Boolean,
): List<OutboundMemberSnapshot> {
    val query = search.trim()
    val visible = if (query.isEmpty() && !hideTimeout) members else members.filter { member ->
        (!hideTimeout || !isLatencyFailed(member.latencyMs, member.state)) &&
            (query.isEmpty() || member.label.contains(query, true) || member.name.contains(query, true) ||
                member.protocol.contains(query, true) || member.state.contains(query, true))
    }
    if (sortMode != GROUPS_SORT_LATENCY) return visible
    return visible.sortedWith(compareBy<OutboundMemberSnapshot> {
        if (!it.breakerOpen && it.latencyMs > 0L) it.latencyMs else Long.MAX_VALUE
    }.thenBy(String.CASE_INSENSITIVE_ORDER) { it.label })
}

internal fun formatGroupModeLabel(mode: String): String = when (mode.trim().lowercase()) {
    "selector", "select" -> "手动选择"
    "url-test", "urltest" -> "自动测速"
    "fallback" -> "故障转移"
    "load-balance", "loadbalance" -> "负载均衡"
    else -> mode.ifBlank { "手动选择" }
}

@Composable
internal fun GroupChipRow(
    groups: List<OutboundGroupSnapshot>,
    selectedTag: String,
    onSelectTag: (String) -> Unit,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val primary = MaterialTheme.colorScheme.primary
    val onPrimary = MaterialTheme.colorScheme.onPrimary

    LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        items(items = groups, key = { it.tag }, contentType = { "group_chip" }) { group ->
            val isSel = group.tag == selectedTag
            val modeSuffix = if (!group.manualOverride && group.mode != "selector") " · 自动" else ""
            val chipInteraction = remember { MutableInteractionSource() }
            Surface(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelectTag(group.tag)
                },
                interactionSource = chipInteraction,
                modifier = Modifier
                    .minimumInteractiveComponentSize()
                    .heightIn(min = 40.dp)
                    .tactilePress(chipInteraction, pressedScale = 0.97f),
                shape = RoundedCornerShape(9.dp),
                color = if (isSel) primary else ext.cardSurface,
                border = if (!isSel) BorderStroke(0.75.dp, ext.hairline) else null,
            ) {
                Box(
                    modifier = Modifier.padding(horizontal = 15.dp, vertical = 9.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = "${formatCanonicalGroupLabel(group.tag, group.displayName)}$modeSuffix",
                        style = MaterialTheme.typography.labelLarge,
                        fontWeight = if (isSel) FontWeight.Bold else FontWeight.Medium,
                        color = if (isSel) onPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 1,
                        softWrap = false,
                    )
                }
            }
        }
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun GroupFilterToolbar(
    sortMode: String,
    hideTimeout: Boolean,
    showResetAuto: Boolean,
    isProbing: Boolean = false,
    probeCount: Int? = null,
    progress: String = "",
    probeEnabled: Boolean = true,
    onProbeGroup: (() -> Unit)? = null,
    onSortChange: (String) -> Unit,
    onToggleHideTimeout: () -> Unit,
    onResetAuto: () -> Unit,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    FlowRow(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(6.dp),
        itemVerticalAlignment = Alignment.CenterVertically,
    ) {
        Surface(
            shape = RoundedCornerShape(12.dp),
            color = ext.wellSurface,
            border = BorderStroke(0.75.dp, ext.hairline),
        ) {
            Row(
                modifier = Modifier.padding(3.dp),
                horizontalArrangement = Arrangement.spacedBy(3.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                listOf(
                    GROUPS_SORT_DEFAULT to "默认",
                    GROUPS_SORT_LATENCY to "按延迟",
                ).forEach { (key, label) ->
                    val active = sortMode == key
                    Box(
                        modifier = Modifier
                            .minimumInteractiveComponentSize()
                            .heightIn(min = 38.dp)
                            .clip(RoundedCornerShape(9.dp))
                            .background(if (active) ext.cardSurface else Color.Transparent)
                            .clickable {
                                if (!active) {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onSortChange(key)
                                }
                            }
                            .padding(horizontal = 14.dp, vertical = 8.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = label,
                            style = MaterialTheme.typography.labelMedium,
                            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                            color = if (active) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            softWrap = false,
                        )
                    }
                }
            }
        }
        FilterChip(
            selected = hideTimeout,
            onClick = {
                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                onToggleHideTimeout()
            },
            shape = RoundedCornerShape(9.dp),
            leadingIcon = if (hideTimeout) {
                {
                    Icon(
                        painter = painterResource(R.drawable.ic_check),
                        contentDescription = null,
                        modifier = Modifier.size(15.dp),
                    )
                }
            } else null,
            label = {
                Text(
                    text = "隐藏超时",
                    style = MaterialTheme.typography.labelMedium,
                    maxLines = 1,
                    softWrap = false,
                )
            },
            colors = FilterChipDefaults.filterChipColors(
                containerColor = ext.cardSurface,
                labelColor = MaterialTheme.colorScheme.onSurfaceVariant,
                selectedContainerColor = MaterialTheme.colorScheme.primaryContainer,
                selectedLabelColor = MaterialTheme.colorScheme.onPrimaryContainer,
                selectedLeadingIconColor = MaterialTheme.colorScheme.primary,
            ),
            border = FilterChipDefaults.filterChipBorder(
                enabled = true,
                selected = hideTimeout,
                borderColor = ext.hairline,
                selectedBorderColor = Color.Transparent,
            ),
            modifier = Modifier.heightIn(min = 44.dp),
        )
        if (onProbeGroup != null) {
            Surface(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    onProbeGroup()
                },
                enabled = isProbing || probeEnabled,
                modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 44.dp),
                shape = RoundedCornerShape(9.dp),
                color = if (probeEnabled || isProbing) MaterialTheme.colorScheme.primaryContainer
                    else MaterialTheme.colorScheme.surfaceContainerHigh,
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 13.dp, vertical = 9.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                ) {
                    if (isProbing) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(14.dp),
                            strokeWidth = 2.dp,
                            color = MaterialTheme.colorScheme.onPrimaryContainer,
                        )
                    } else {
                        Icon(
                            painter = painterResource(R.drawable.ic_speed),
                            contentDescription = null,
                            tint = MaterialTheme.colorScheme.onPrimaryContainer,
                            modifier = Modifier.size(15.dp),
                        )
                    }
                    Text(
                        text = when {
                            isProbing -> nxT("取消", "Cancel") + if (progress.isEmpty()) "" else " $progress"
                            probeCount != null -> nxT("测速 ($probeCount)", "Test ($probeCount)")
                            else -> nxT("整组测速", "Test group")
                        },
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onPrimaryContainer,
                        maxLines = 1,
                        softWrap = false,
                    )
                }
            }
        }
        if (showResetAuto) {
            Surface(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onResetAuto()
                },
                modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 44.dp),
                shape = RoundedCornerShape(9.dp),
                color = ext.warningContainer,
                border = BorderStroke(0.75.dp, ext.warning.copy(alpha = 0.45f)),
            ) {
                Box(
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = "恢复自动",
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = ext.warning,
                        maxLines = 1,
                        softWrap = false,
                    )
                }
            }
        }
    }
}
