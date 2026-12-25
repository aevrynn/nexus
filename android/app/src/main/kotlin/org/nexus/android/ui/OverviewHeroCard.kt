package org.nexus.android.ui

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.sizeIn
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.role
import androidx.compose.ui.semantics.selected
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.workspace.RoutingSchemeItem
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

enum class HeroConnectionState {
    STANDBY,
    STARTING,
    CONNECTED,
    DEGRADED,
    ERROR,
}

data class ActiveExitSummary(
    val groupTag: String = "",
    val groupDisplayName: String = "",
    val memberName: String = "",
    val memberDisplayName: String = "",
    val latencyMs: Long = -1L,
    val state: String = "unknown",
    val protocol: String = "",
) {
    val displayLabel: String get() = memberDisplayName.ifBlank { memberName }
    val groupLabel: String get() = formatCanonicalGroupLabel(groupTag, groupDisplayName)
}

internal fun shouldStackHeroHeader(fontScale: Float, isError: Boolean): Boolean =
    fontScale >= 1.4f || isError

@Composable
internal fun FiveStateHeroCard(
    heroState: HeroConnectionState,
    powerSave: Boolean,
    uptimeMs: Long,
    activeTargetTitle: String,
    activeExit: ActiveExitSummary,
    routingSchemes: List<RoutingSchemeItem> = emptyList(),
    activeRoutingSchemeId: String = "",
    errorDetail: String,
    outboundMode: String = "rule",
    listenSummary: String = "",
    isExpanded: Boolean = false,
    isProbingExit: Boolean = false,
    onStartStop: () -> Unit,
    onQuickPasteImport: (() -> Unit)?,
    onSwitchOutboundMode: (String) -> Unit = {},
    onSelectRoutingScheme: (String) -> Unit = {},
    onOpenProxies: () -> Unit,
    onProbeActiveExit: (() -> Unit)? = null,
    onCopyListen: ((String) -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    val haptic = LocalHapticFeedback.current
    val fontScale = LocalDensity.current.fontScale
    val isLive = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    val isStarting = heroState == HeroConnectionState.STARTING
    val isError = heroState == HeroConnectionState.ERROR
    val stackHero = shouldStackHeroHeader(fontScale, isError)

    val dotColor = when (heroState) {
        HeroConnectionState.CONNECTED -> ext.success
        HeroConnectionState.STARTING, HeroConnectionState.DEGRADED -> ext.warning
        HeroConnectionState.ERROR -> ext.danger
        HeroConnectionState.STANDBY -> ext.muted
    }

    val statusTitle = when (heroState) {
        HeroConnectionState.STANDBY -> nxT("未连接", "Disconnected")
        HeroConnectionState.STARTING -> nxT("连接中", "Starting")
        HeroConnectionState.CONNECTED -> if (powerSave) nxT("已连接 · 省电", "Connected · Low Power") else nxT("已连接", "Connected")
        HeroConnectionState.DEGRADED -> nxT("线路波动", "Degraded")
        HeroConnectionState.ERROR -> nxT("连接异常", "Error")
    }

    val setup = onQuickPasteImport != null
    val isDirect = (isLive || activeTargetTitle.isEmpty()) && outboundMode.equals("direct", ignoreCase = true)
    val focalTitle = when {
        setup -> nxT("暂无出站", "No outbounds yet")
        isDirect -> nxT("直连", "Direct")
        isLive && activeExit.displayLabel.isNotEmpty() -> activeExit.displayLabel
        activeTargetTitle.isNotEmpty() -> activeTargetTitle
        else -> nxT("未选择", "Unselected")
    }
    val hasMeasurement = activeExit.latencyMs > 0L || isLatencyFailed(activeExit.latencyMs, activeExit.state)
    val showProbe = isLive && !isDirect && (hasMeasurement || onProbeActiveExit != null || isProbingExit)
    val customGroup = activeExit.groupLabel.takeIf { it.isNotBlank() && it != "默认" && !it.equals("Default", true) }.orEmpty()
    val protoLabel = activeExit.protocol.trim().uppercase()
    val subLine = when {
        isError && errorDetail.isNotBlank() -> errorDetail
        isDirect -> ""
        else -> listOfNotNull(protoLabel.takeIf { isLive && it.isNotBlank() }, customGroup.takeIf { it.isNotBlank() }).joinToString(" · ")
    }
    var details by rememberSaveable { mutableStateOf(false) }

    val buttonBgTarget = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.secondaryContainer
        HeroConnectionState.STARTING -> scheme.primaryContainer
        HeroConnectionState.ERROR -> scheme.error
        HeroConnectionState.STANDBY -> scheme.primary
    }
    val buttonFgTarget = when (heroState) {
        HeroConnectionState.CONNECTED, HeroConnectionState.DEGRADED -> scheme.onSecondaryContainer
        HeroConnectionState.STARTING -> scheme.onPrimaryContainer
        HeroConnectionState.ERROR -> scheme.onError
        HeroConnectionState.STANDBY -> scheme.onPrimary
    }

    val reducedMotion = isReducedMotionEnabled()
    val animSpec = tween<Color>(if (reducedMotion) 0 else 150, easing = NexusStrongEaseOut)
    val animatedButtonBg = animateColorAsState(buttonBgTarget, animSpec, label = "heroCtaBg").value
    val animatedButtonFg = animateColorAsState(buttonFgTarget, animSpec, label = "heroCtaFg").value

    val connectionAction: @Composable () -> Unit = {
        val pwrInteraction = remember { MutableInteractionSource() }
        val actionDesc = when {
            isStarting -> nxT("连接中", "Starting")
            setup -> nxT("添加出站", "Add outbound")
            isError -> nxT("重试连接", "Retry connection")
            isLive -> nxT("断开连接", "Disconnect")
            else -> nxT("启动连接", "Connect")
        }
        Surface(
            onClick = {
                if (!isStarting) {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    onStartStop()
                }
            },
            enabled = !isStarting,
            interactionSource = pwrInteraction,
            shape = CircleShape,
            color = animatedButtonBg,
            contentColor = animatedButtonFg,
            modifier = Modifier.fillMaxWidth().heightIn(min = 56.dp)
                .tactilePress(pwrInteraction, pressedScale = 0.985f),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
                horizontalArrangement = Arrangement.spacedBy(10.dp, Alignment.CenterHorizontally),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                if (isStarting) {
                    CircularProgressIndicator(
                        modifier = Modifier.size(24.dp),
                        strokeWidth = 2.4.dp,
                        color = animatedButtonFg,
                    )
                } else {
                    Icon(
                        painter = painterResource(when {
                            setup -> R.drawable.ic_add
                            isError -> R.drawable.ic_refresh
                            else -> R.drawable.ic_power
                        }),
                        contentDescription = null,
                        tint = animatedButtonFg,
                        modifier = Modifier.size(22.dp),
                    )
                }
                Text(actionDesc, style = MaterialTheme.typography.titleMedium)
            }
        }
    }

    val latencyAction: @Composable () -> Unit = {
        if (showProbe) {
            val testLatency = nxT("测速", "Test latency")
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp, Alignment.CenterHorizontally),
                modifier = Modifier
                    .clip(MaterialTheme.shapes.small)
                    .then(if (onProbeActiveExit != null) Modifier.clickable(
                        enabled = !isProbingExit,
                        role = Role.Button,
                        onClickLabel = testLatency,
                    ) {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onProbeActiveExit()
                    } else Modifier)
                    .sizeIn(minWidth = 48.dp, minHeight = 48.dp)
                    .padding(horizontal = 6.dp),
            ) {
                if (isProbingExit) {
                    CircularProgressIndicator(modifier = Modifier.size(16.dp), strokeWidth = 2.dp)
                    Text(nxT("测速中", "Testing…"), style = MaterialTheme.typography.labelLarge)
                } else {
                    if (onProbeActiveExit != null) {
                        Icon(painterResource(R.drawable.ic_speed), null, Modifier.size(18.dp), tint = scheme.primary)
                    }
                    if (hasMeasurement) LatencyReadoutText(latencyMs = activeExit.latencyMs, state = activeExit.state)
                    else Text(testLatency, style = MaterialTheme.typography.labelLarge, color = scheme.primary)
                }
            }
        }
    }

    val focalBlock: @Composable (Modifier) -> Unit = { mod ->
        Column(modifier = mod, verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(7.dp),
            ) {
                Box(modifier = Modifier.size(8.dp).background(dotColor, CircleShape))
                Text(
                    text = statusTitle,
                    style = MaterialTheme.typography.labelMedium,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.weight(1f),
                    color = if (isError) ext.danger else scheme.onSurfaceVariant,
                    maxLines = if (stackHero) 2 else 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (!isExpanded && !stackHero) latencyAction()
            }

            Row(
                modifier = Modifier.fillMaxWidth().clip(MaterialTheme.shapes.small)
                    .then(if (isDirect || setup) Modifier else Modifier.clickable(
                        role = Role.Button, onClickLabel = nxT("选择出站", "Select outbound"), onClick = onOpenProxies,
                    ))
                    .heightIn(min = 48.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Text(
                    text = focalTitle,
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold,
                    color = scheme.onSurface,
                    maxLines = if (stackHero) 3 else 2,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (onQuickPasteImport != null) {
                    FilledTonalButton(
                        onClick = onQuickPasteImport,
                        modifier = Modifier.heightIn(min = 48.dp),
                    ) {
                        Icon(painterResource(R.drawable.ic_paste), null, Modifier.size(18.dp))
                        Text(nxT("粘贴", "Paste"), modifier = Modifier.padding(start = 6.dp))
                    }
                } else if (!isDirect) {
                    Icon(painterResource(R.drawable.ic_chevron_right), null, Modifier.size(20.dp), tint = scheme.onSurfaceVariant)
                }
            }
            if (!isExpanded && stackHero) latencyAction()

            if (subLine.isNotEmpty()) {
                Text(
                    text = subLine,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (isError) ext.danger else ext.muted,
                    maxLines = if (isError) 3 else if (stackHero) 2 else 1,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }
    }

    val expandedTelemetry: @Composable () -> Unit = {
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            if (isExpanded && showProbe) OverviewMetric(nxT("延迟", "Latency")) { latencyAction() }
            if (listenSummary.isNotBlank()) {
                val copyAction = if (onCopyListen != null) {
                    Modifier.clip(MaterialTheme.shapes.small)
                        .clickable(onClickLabel = nxT("复制监听地址", "Copy listen address")) {
                            haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                            onCopyListen(listenSummary)
                        }
                        .heightIn(min = 48.dp)
                } else Modifier
                OverviewMetric(nxT("监听地址", "Listen address"), copyAction) {
                    Text(
                        text = listenSummary,
                        style = NexusNumericStyles.monoBadge,
                        color = scheme.onSurfaceVariant,
                        textAlign = TextAlign.End,
                    )
                }
            }
            if (isLive && uptimeMs > 0L) {
                OverviewMetric(nxT("运行时长", "Uptime")) {
                    Text(
                        text = formatDurationClock(uptimeMs),
                        style = NexusNumericStyles.monoBadge,
                        color = scheme.onSurfaceVariant,
                    )
                }
            }
        }
    }

    Surface(
        shape = MaterialTheme.shapes.extraLarge,
        color = scheme.surfaceContainerLow,
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            focalBlock(Modifier.fillMaxWidth())
            if (!stackHero && !powerSave) {
                ConnectionRibbon(heroState, activeExit.memberName, reducedMotion)
            }
            connectionAction()

            Column(
                modifier = Modifier.fillMaxWidth(),
                verticalArrangement = Arrangement.spacedBy(7.dp),
            ) {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = ext.wellSurface,
                    border = BorderStroke(0.75.dp, ext.hairline),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Row(
                        modifier = Modifier.fillMaxWidth().selectableGroup().padding(3.dp),
                        horizontalArrangement = Arrangement.spacedBy(3.dp),
                    ) {
                        EmbeddedModeSegment(
                            label = modeLabel("rule", LocalNexusLang.current),
                            selected = !outboundMode.equals("global", true) && !outboundMode.equals("direct", true),
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSwitchOutboundMode("rule")
                            },
                            modifier = Modifier.weight(1f),
                        )
                        EmbeddedModeSegment(
                            label = modeLabel("global", LocalNexusLang.current),
                            selected = outboundMode.equals("global", true),
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSwitchOutboundMode("global")
                            },
                            modifier = Modifier.weight(1f),
                        )
                        EmbeddedModeSegment(
                            label = modeLabel("direct", LocalNexusLang.current),
                            selected = outboundMode.equals("direct", true),
                            onClick = {
                                haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                onSwitchOutboundMode("direct")
                            },
                            modifier = Modifier.weight(1f),
                        )
                    }
                }

                if (outboundMode.equals("rule", true) && routingSchemes.size > 1) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .horizontalScroll(rememberScrollState()),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        routingSchemes.forEach { sc ->
                            EditorChoiceChip(
                                label = sc.name,
                                selected = sc.id == activeRoutingSchemeId,
                                onClick = { onSelectRoutingScheme(sc.id) },
                            )
                        }
                    }
                }
            }
            if (!isExpanded && (listenSummary.isNotBlank() || (isLive && uptimeMs > 0L))) {
                androidx.compose.material3.TextButton(
                    onClick = { details = !details },
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Text(if (details) nxT("收起详情", "Hide details") else nxT("连接详情", "Connection details"))
                }
            }
            if (isExpanded || details) expandedTelemetry()
        }
    }
}

@Composable
private fun EmbeddedModeSegment(
    label: String,
    selected: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val scheme = MaterialTheme.colorScheme
    Surface(
        onClick = { if (!selected) onClick() },
        shape = RoundedCornerShape(9.dp),
        color = if (selected) scheme.primary else Color.Transparent,
        contentColor = if (selected) scheme.onPrimary else scheme.onSurfaceVariant,
        modifier = modifier
            .heightIn(min = 48.dp)
            .semantics {
                this.selected = selected
                role = Role.Tab
            },
    ) {
        Box(contentAlignment = Alignment.Center, modifier = Modifier.padding(horizontal = 8.dp)) {
            Text(
                text = label,
                style = MaterialTheme.typography.labelLarge,
                fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
                color = if (selected) scheme.onPrimary else scheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
    }
}

@Composable
private fun OverviewMetric(label: String, modifier: Modifier = Modifier, value: @Composable () -> Unit) {
    Row(
        modifier = modifier.fillMaxWidth().heightIn(min = 32.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.weight(1f),
        )
        Box(Modifier.weight(2f), contentAlignment = Alignment.CenterEnd) { value() }
    }
}
