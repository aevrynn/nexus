package org.nexus.android.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.tween
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.calculateEndPadding
import androidx.compose.foundation.layout.calculateStartPadding
import androidx.compose.foundation.layout.consumeWindowInsets
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.ui.theme.NexusTheme

enum class SettingsSectionTarget {
    TUN,
    LOCAL_INBOUNDS,
}

/**
 * Tab 5 — Settings (`设置`):
 * - Appearance & Local Network / VPN (`HostSettingsCard`)
 * - Storage & Backup (`StorageSettingsCard` — standardized paths, Clear Cache, Export/Import Backup)
 * - E2EE WebDAV v2 Sync (`WebDavSyncCard`)
 * - Advanced (`AdvancedRawConfigCard` — strictly isolated Raw Configs + `UdpProbeCard` + Diagnostics)
 */
@Composable
fun ConfigScreen(
    running: Boolean = false,
    diagnostic: String,
    onDiagnosticChange: (String) -> Unit,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    onOpenSplitTunnel: (() -> Unit)? = null,
    onOpenDiagnostics: (() -> Unit)? = null,
    workspaceState: WorkspaceUiState = WorkspaceUiState(),
    workspaceActions: WorkspaceUiActions = WorkspaceUiActions(),
    focusTarget: SettingsSectionTarget? = null,
    focusNonce: Int = 0,
    onConsumeFocus: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    val scope = rememberCoroutineScope()
    val layoutDirection = LocalLayoutDirection.current
    val ext = NexusTheme.colors
    val reducedMotion = isReducedMotionEnabled()

    val primaryListState = rememberLazyListState()
    val secondaryListState = rememberLazyListState()
    LaunchedEffect(focusTarget, focusNonce) {
        if (focusTarget != null && focusNonce > 0 && primaryListState.firstVisibleItemIndex > 1) {
            primaryListState.scrollToItem(1)
        }
    }
    val diagnosticError = diagnostic.contains("失败") || diagnostic.contains("拒绝") || diagnostic.contains("错误") || diagnostic.contains("无效")

    val diagnosticBanner: @Composable () -> Unit = {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(10.dp),
            color = if (diagnosticError) ext.dangerContainer else ext.successContainer,
            border = BorderStroke(1.dp, (if (diagnosticError) ext.danger else ext.success).copy(alpha = 0.45f)),
        ) {
            Row(
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                Icon(
                    painter = painterResource(if (diagnosticError) R.drawable.ic_warning else R.drawable.ic_check),
                    contentDescription = null,
                    tint = if (diagnosticError) ext.danger else ext.success,
                    modifier = Modifier.size(18.dp),
                )
                Text(
                    text = diagnostic,
                    style = MaterialTheme.typography.bodySmall,
                    color = if (diagnosticError) ext.danger else ext.success,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }

    val startPad = contentPadding.calculateStartPadding(layoutDirection) + 16.dp
    val endPad = contentPadding.calculateEndPadding(layoutDirection) + 16.dp
    val topPad = contentPadding.calculateTopPadding() + 8.dp
    val bottomPad = contentPadding.calculateBottomPadding()

    if (windowSizeClass == NexusWindowSizeClass.EXPANDED) {
        Row(
            modifier = modifier
                .fillMaxSize()
                .consumeWindowInsets(contentPadding)
                .imePadding()
                .padding(start = startPad, end = endPad),
            horizontalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            LazyColumn(
                state = primaryListState,
                modifier = Modifier.weight(1f).fillMaxHeight(),
                contentPadding = PaddingValues(top = topPad, bottom = bottomPad + 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                item(key = "diag", contentType = "diag") {
                    AnimatedVisibility(
                        visible = diagnostic.isNotEmpty(),
                        enter = expandVertically(tween(if (reducedMotion) 0 else 165, easing = NexusStrongEaseOut)) + fadeIn(tween(if (reducedMotion) 0 else 150)),
                        exit = shrinkVertically(tween(if (reducedMotion) 0 else 120, easing = FastOutSlowInEasing)) + fadeOut(tween(if (reducedMotion) 0 else 110)),
                    ) { diagnosticBanner() }
                }
                item(key = "host", contentType = "host") {
                    HostSettingsCard(
                        host = workspaceState.host,
                        onUpdateHost = { next -> scope.launch { onDiagnosticChange(workspaceActions.onUpdateHost(next)) } },
                        onOpenSplitTunnel = onOpenSplitTunnel,
                        onFeedback = onDiagnosticChange,
                        focusTarget = focusTarget,
                        focusNonce = focusNonce,
                        onConsumeFocus = onConsumeFocus,
                    )
                }
                item(key = "storage", contentType = "storage") {
                    StorageSettingsCard(
                        actions = workspaceActions,
                        onFeedback = onDiagnosticChange,
                    )
                }
            }

            LazyColumn(
                state = secondaryListState,
                modifier = Modifier.weight(1f).fillMaxHeight(),
                contentPadding = PaddingValues(top = topPad, bottom = bottomPad + 16.dp),
                verticalArrangement = Arrangement.spacedBy(12.dp),
            ) {
                item(key = "sync", contentType = "sync") {
                    WebDavSyncCard(
                        state = workspaceState,
                        actions = workspaceActions,
                        onFeedback = onDiagnosticChange,
                    )
                }
                item(key = "advanced_raw", contentType = "advanced_raw") {
                    AdvancedRawConfigCard(
                        state = workspaceState,
                        actions = workspaceActions,
                        onFeedback = onDiagnosticChange,
                    )
                }
                item(key = "udp", contentType = "udp") {
                    UdpProbeCard(
                        state = workspaceState,
                        actions = workspaceActions,
                        onFeedback = onDiagnosticChange,
                    )
                }
                if (onOpenDiagnostics != null) {
                    item(key = "diag_btn", contentType = "diag_btn") {
                        OutlinedButton(
                            onClick = onOpenDiagnostics,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                        ) {
                            Icon(painterResource(R.drawable.ic_search), null, Modifier.size(16.dp))
                            Spacer(Modifier.width(6.dp))
                            Text(nxT("规则诊断", "Diagnostics"))
                        }
                    }
                }
                item(key = "about", contentType = "about") {
                    AboutSettingsCard(running = running, controlListen = workspaceState.host.common.controlHttpListen)
                }
            }
        }
    } else {
        LazyColumn(
            state = primaryListState,
            modifier = modifier
                .fillMaxSize()
                .consumeWindowInsets(contentPadding)
                .imePadding(),
            contentPadding = PaddingValues(start = startPad, end = endPad, top = topPad, bottom = bottomPad + 20.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item(key = "diag", contentType = "diag") {
                AnimatedVisibility(
                    visible = diagnostic.isNotEmpty(),
                    enter = expandVertically(tween(if (reducedMotion) 0 else 165, easing = NexusStrongEaseOut)) + fadeIn(tween(if (reducedMotion) 0 else 150)),
                    exit = shrinkVertically(tween(if (reducedMotion) 0 else 120, easing = FastOutSlowInEasing)) + fadeOut(tween(if (reducedMotion) 0 else 110)),
                ) { diagnosticBanner() }
            }
            item(key = "host", contentType = "host") {
                HostSettingsCard(
                    host = workspaceState.host,
                    onUpdateHost = { next -> scope.launch { onDiagnosticChange(workspaceActions.onUpdateHost(next)) } },
                    onOpenSplitTunnel = onOpenSplitTunnel,
                    onFeedback = onDiagnosticChange,
                    focusTarget = focusTarget,
                    focusNonce = focusNonce,
                    onConsumeFocus = onConsumeFocus,
                )
            }
            item(key = "storage", contentType = "storage") {
                StorageSettingsCard(
                    actions = workspaceActions,
                    onFeedback = onDiagnosticChange,
                )
            }
            item(key = "sync", contentType = "sync") {
                WebDavSyncCard(
                    state = workspaceState,
                    actions = workspaceActions,
                    onFeedback = onDiagnosticChange,
                )
            }
            item(key = "advanced_raw", contentType = "advanced_raw") {
                AdvancedRawConfigCard(
                    state = workspaceState,
                    actions = workspaceActions,
                    onFeedback = onDiagnosticChange,
                )
            }
            item(key = "udp", contentType = "udp") {
                UdpProbeCard(
                    state = workspaceState,
                    actions = workspaceActions,
                    onFeedback = onDiagnosticChange,
                )
            }
            if (onOpenDiagnostics != null) {
                item(key = "diag_btn", contentType = "diag_btn") {
                    OutlinedButton(
                        onClick = onOpenDiagnostics,
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                    ) {
                        Icon(painterResource(R.drawable.ic_search), null, Modifier.size(16.dp))
                        Spacer(Modifier.width(6.dp))
                        Text(nxT("规则诊断", "Diagnostics"))
                    }
                }
            }
            item(key = "about", contentType = "about") {
                AboutSettingsCard(running = running, controlListen = workspaceState.host.common.controlHttpListen)
            }
        }
    }
}
