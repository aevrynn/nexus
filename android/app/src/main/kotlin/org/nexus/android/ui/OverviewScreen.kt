package org.nexus.android.ui

import android.content.ClipData
import android.content.ClipboardManager
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.ipc.MetricsSummary
import org.nexus.android.ui.theme.NexusTheme

@Composable
fun OverviewScreen(
    heroState: HeroConnectionState,
    powerSave: Boolean,
    uptimeMs: Long,
    activeTargetTitle: String,
    outboundMode: String,
    hasAnyOutbound: Boolean,
    activeExit: ActiveExitSummary,
    workspaceState: WorkspaceUiState = WorkspaceUiState(),
    metrics: MetricsSummary,
    downloadRateBps: Long,
    uploadRateBps: Long,
    downloadSamples: List<Long>,
    uploadSamples: List<Long>,
    diagnostic: String,
    errorDetail: String,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    onStartStop: () -> Unit,
    onSwitchOutboundMode: (String) -> Unit,
    onSelectRoutingScheme: (String) -> Unit = {},
    onQuickPasteImport: (String) -> Unit,
    onOpenProxies: () -> Unit,
    onOpenRouting: () -> Unit = onOpenProxies,
    onOpenTraffic: () -> Unit,
    onOpenSettings: () -> Unit,
    onOpenTunSettings: () -> Unit = onOpenSettings,
    onOpenInboundSettings: () -> Unit = onOpenSettings,
    onsetMarkers: List<SparklineOnset> = emptyList(),
    runtimeHealth: RuntimeHealthUi = RuntimeHealthUi(),
    isProbingExit: Boolean = false,
    onProbeActiveExit: (() -> Unit)? = null,
    onCopyListen: ((String) -> Unit)? = null,
    onRestartCore: (() -> Unit)? = null,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val context = LocalContext.current
    val listState = rememberLazyListState()
    val running = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    val isExpanded = windowSizeClass == NexusWindowSizeClass.EXPANDED
    val activeScheme = workspaceState.activeRoutingScheme
    val androidHost = workspaceState.host.android
    val primaryListen = when {
        androidHost.enableLocalProxy && androidHost.localListen.isNotBlank() -> androidHost.localListen
        androidHost.enableHttp && androidHost.httpListen.isNotBlank() -> androidHost.httpListen
        androidHost.enableSocks && androidHost.socksListen.isNotBlank() -> androidHost.socksListen
        else -> ""
    }

    val heroSection: @Composable (Modifier) -> Unit = { mod ->
        FiveStateHeroCard(
            heroState = heroState,
            powerSave = powerSave,
            uptimeMs = uptimeMs,
            activeTargetTitle = activeTargetTitle,
            activeExit = activeExit,
            routingSchemes = workspaceState.document.routingSchemes,
            activeRoutingSchemeId = activeScheme.id,
            errorDetail = errorDetail,
            outboundMode = outboundMode,
            listenSummary = primaryListen,
            isExpanded = isExpanded,
            isProbingExit = isProbingExit,
            onStartStop = onStartStop,
            onSwitchOutboundMode = onSwitchOutboundMode,
            onSelectRoutingScheme = onSelectRoutingScheme,
            onOpenProxies = onOpenProxies,
            onProbeActiveExit = onProbeActiveExit,
            onCopyListen = { addr ->
                context.getSystemService(ClipboardManager::class.java)
                    ?.setPrimaryClip(ClipData.newPlainText("nexus-listen", addr))
                onCopyListen?.invoke(addr)
            },
            modifier = mod,
        )
    }

    val trafficSection: @Composable (Modifier) -> Unit = { mod ->
        ThroughputSparklineCard(
            running = running,
            downloadRateBps = downloadRateBps,
            uploadRateBps = uploadRateBps,
            downloadSamples = downloadSamples,
            uploadSamples = uploadSamples,
            onsetMarkers = onsetMarkers,
            onClick = onOpenTraffic,
            fillHeight = false,
            modifier = mod,
        )
    }

    val sessionSection: @Composable (Modifier) -> Unit = { mod ->
        OverviewSessionCard(
            activeSessions = metrics.activeSessions,
            uploadTotalBytes = metrics.uploadBytes,
            downloadTotalBytes = metrics.downloadBytes,
            rulesCount = activeScheme.rules.size,
            androidHost = androidHost,
            onOpenTraffic = onOpenTraffic,
            onOpenRouting = onOpenRouting,
            onOpenSettings = onOpenSettings,
            onOpenTunSettings = onOpenTunSettings,
            onOpenInboundSettings = onOpenInboundSettings,
            modifier = mod,
        )
    }

    LazyColumn(
        state = listState,
        modifier = modifier.fillMaxSize().consumeWindowInsets(contentPadding),
        contentPadding = contentPadding,
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (!hasAnyOutbound) {
            item(key = "onboarding", contentType = "onboarding") {
                QuickOnboardingCard(onPasteClipboard = onQuickPasteImport)
            }
        }
        if (running && runtimeHealth.needsAttention) {
            item(key = "runtime_health", contentType = "runtime_health") {
                RuntimeHealthNoticeCard(
                    health = runtimeHealth,
                    onRestartCore = onRestartCore,
                )
            }
        }
        if (diagnostic.isNotEmpty()) {
            item(key = "diagnostic_notice", contentType = "diagnostic") {
                Surface(
                    shape = RoundedCornerShape(12.dp),
                    color = ext.wellSurface,
                    border = BorderStroke(0.75.dp, ext.hairline),
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = diagnostic,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                    )
                }
            }
        }

        if (isExpanded) {
            item(key = "connection_and_activity") {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(20.dp),
                    verticalAlignment = Alignment.Top,
                ) {
                    heroSection(Modifier.weight(1f))
                    Column(Modifier.weight(1.25f), verticalArrangement = Arrangement.spacedBy(14.dp)) {
                        trafficSection(Modifier.fillMaxWidth())
                        sessionSection(Modifier.fillMaxWidth())
                    }
                }
            }
        } else {
            item(key = "section_hero") { heroSection(Modifier.fillMaxWidth()) }
            item(key = "section_traffic", contentType = "section_traffic") {
                trafficSection(Modifier.fillMaxWidth())
            }
            item(key = "section_session", contentType = "section_session") {
                sessionSection(Modifier.fillMaxWidth())
            }
        }
    }
}

@Composable
internal fun QuickOnboardingCard(
    onPasteClipboard: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val context = LocalContext.current
    val haptic = LocalHapticFeedback.current
    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ext.wellSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
        modifier = modifier.fillMaxWidth(),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth().padding(horizontal = 16.dp, vertical = 14.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text(
                text = nxT("暂无出站", "No outbounds yet"),
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
                modifier = Modifier.weight(1f),
            )
            FilledTonalButton(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                    val clip = context.getSystemService(ClipboardManager::class.java)
                        ?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim().orEmpty()
                    onPasteClipboard(clip)
                },
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.heightIn(min = 48.dp),
            ) {
                Icon(painterResource(R.drawable.ic_paste), null, Modifier.size(16.dp))
                Spacer(Modifier.width(6.dp))
                Text(nxT("导入", "Import"), maxLines = 1)
            }
        }
    }
}
