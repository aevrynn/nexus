package org.nexus.android.ui

import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.platform.LocalWindowInfo

import androidx.annotation.DrawableRes
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FloatingActionButton
import androidx.compose.material3.FloatingActionButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.NavigationDrawerItem
import androidx.compose.material3.NavigationDrawerItemDefaults
import androidx.compose.material3.NavigationRail
import androidx.compose.material3.NavigationRailItem
import androidx.compose.material3.PermanentDrawerSheet
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.material3.TopAppBarScrollBehavior
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.drawWithCache
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.R
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

internal enum class NexusTab(val zh: String, val en: String, @param:DrawableRes val iconRes: Int) {
    OVERVIEW("首页", "Home", R.drawable.ic_nav_overview),
    PROXIES("出站", "Outbounds", R.drawable.ic_nav_groups),
    ROUTING("路由", "Routing", R.drawable.ic_rule),
    TRAFFIC("监控", "Monitor", R.drawable.ic_nav_connections),
    SETTINGS("设置", "Settings", R.drawable.ic_nav_config),
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
internal fun NexusTopAppBar(
    showSplitTunnel: Boolean,
    perAppMode: AndroidPerAppMode = AndroidPerAppMode.EXCLUDE,
    currentTab: NexusTab,
    windowSizeClass: NexusWindowSizeClass,
    heroState: HeroConnectionState,
    scrollBehavior: TopAppBarScrollBehavior,
    onCloseSplitTunnel: () -> Unit,
    onOpenQuickCommand: (() -> Unit)? = null,
) {
    val ext = NexusTheme.colors
    TopAppBar(
        scrollBehavior = scrollBehavior,
        colors = TopAppBarDefaults.topAppBarColors(
            containerColor = MaterialTheme.colorScheme.surface.copy(alpha = 0.92f),
            scrolledContainerColor = MaterialTheme.colorScheme.surfaceContainer,
        ),
        navigationIcon = {
            if (showSplitTunnel) {
                IconButton(onClick = onCloseSplitTunnel) {
                    Icon(
                        painter = painterResource(R.drawable.ic_back),
                        contentDescription = nxT("返回", "Back"),
                    )
                }
            }
        },
        title = {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (!showSplitTunnel && windowSizeClass != NexusWindowSizeClass.EXPANDED) {
                    NexusPrismMark(modifier = Modifier.size(24.dp))
                }
                Text(
                    text = when {
                        showSplitTunnel -> when (perAppMode) {
                            AndroidPerAppMode.INCLUDE -> nxT("分应用代理", "Per-App Include")
                            AndroidPerAppMode.EXCLUDE -> nxT("分应用绕过", "Per-App Bypass")
                            AndroidPerAppMode.OFF -> nxT("分应用控制", "App routing")
                        }
                        windowSizeClass == NexusWindowSizeClass.EXPANDED -> currentTab.localizedLabel()
                        else -> "Nexus"
                    },
                    fontWeight = FontWeight.ExtraBold,
                )
            }
        },
        actions = {
            if (!showSplitTunnel) {
                Row(
                    modifier = Modifier.padding(end = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    if (onOpenQuickCommand != null) {
                        val searchLabel = nxT("快捷搜索", "Quick search")
                        if (windowSizeClass == NexusWindowSizeClass.EXPANDED) {
                            Surface(
                                onClick = onOpenQuickCommand,
                                modifier = Modifier.minimumInteractiveComponentSize(),
                                shape = RoundedCornerShape(10.dp),
                                color = ext.wellSurface,
                                border = BorderStroke(0.75.dp, ext.hairlineStrong),
                            ) {
                                Row(
                                    modifier = Modifier.padding(horizontal = 10.dp, vertical = 6.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.spacedBy(5.dp),
                                ) {
                                    Icon(painterResource(R.drawable.ic_search), searchLabel, Modifier.size(15.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
                                    Text("Ctrl+K", style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurfaceVariant, maxLines = 1, softWrap = false)
                                }
                            }
                        } else {
                            IconButton(onClick = onOpenQuickCommand) {
                                Icon(painterResource(R.drawable.ic_search), searchLabel, Modifier.size(20.dp))
                            }
                        }
                    }
                    if (currentTab != NexusTab.OVERVIEW) {
                        val (pillBg, pillFg, pillLabel) = when (heroState) {
                            HeroConnectionState.CONNECTED -> Triple(ext.successContainer, ext.success, nxT("已连接", "Live"))
                            HeroConnectionState.STARTING -> Triple(ext.warningContainer, ext.warning, nxT("连接中", "Starting"))
                            HeroConnectionState.DEGRADED -> Triple(ext.warningContainer, ext.warning, nxT("波动", "Degraded"))
                            HeroConnectionState.ERROR -> Triple(ext.dangerContainer, ext.danger, nxT("异常", "Error"))
                            HeroConnectionState.STANDBY -> Triple(ext.mutedContainer, ext.muted, nxT("未连接", "Idle"))
                        }
                        StatusPill(
                            text = pillLabel,
                            containerColor = pillBg,
                            contentColor = pillFg,
                        )
                    }
                }
            }
        },
    )
}

@Composable
internal fun CompactBottomChrome(
    tabs: List<NexusTab>,
    selectedTab: Int,
    onSelectTab: (Int) -> Unit,
) {
    val haptic = LocalHapticFeedback.current
    NavigationBar(
        containerColor = MaterialTheme.colorScheme.surfaceContainer,
        tonalElevation = 0.dp,
    ) {
        tabs.forEachIndexed { idx, tab ->
            val tabLabel = tab.localizedLabel()
            NavigationBarItem(
                selected = selectedTab == idx,
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    onSelectTab(idx)
                },
                icon = {
                    Icon(
                        painter = painterResource(tab.iconRes),
                        contentDescription = null,
                        modifier = Modifier.size(if (selectedTab == idx) 24.dp else 22.dp),
                    )
                },
                label = { Text(tabLabel, maxLines = 1, overflow = TextOverflow.Ellipsis) },
            )
        }
    }
}

@Composable
internal fun MediumNavigationRail(
    tabs: List<NexusTab>,
    selectedTab: Int,
    showSplitTunnel: Boolean,
    running: Boolean,
    heroState: HeroConnectionState = if (running) HeroConnectionState.CONNECTED else HeroConnectionState.STANDBY,
    showQuickPower: Boolean = showSplitTunnel || selectedTab != NexusTab.OVERVIEW.ordinal,
    onSelectTab: (Int) -> Unit,
    onStartStop: () -> Unit,
) {
    val ext = NexusTheme.colors
    val haptic = LocalHapticFeedback.current
    val isStarting = heroState == HeroConnectionState.STARTING
    val isLive = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    val (fabContainer, fabContent) = when (heroState) {
        HeroConnectionState.CONNECTED -> ext.successContainer to ext.success
        HeroConnectionState.STARTING, HeroConnectionState.DEGRADED -> ext.warningContainer to ext.warning
        HeroConnectionState.ERROR -> ext.dangerContainer to ext.danger
        HeroConnectionState.STANDBY -> MaterialTheme.colorScheme.primaryContainer to MaterialTheme.colorScheme.onPrimaryContainer
    }

    NavigationRail(
        containerColor = MaterialTheme.colorScheme.surfaceContainer,
        header = if (showQuickPower) {
            {
                FloatingActionButton(
                    onClick = {
                        if (!isStarting) {
                            haptic.performHapticFeedback(HapticFeedbackType.LongPress)
                            onStartStop()
                        }
                    },
                    shape = RoundedCornerShape(16.dp),
                    containerColor = fabContainer,
                    contentColor = fabContent,
                    elevation = FloatingActionButtonDefaults.loweredElevation(defaultElevation = 0.dp),
                    modifier = Modifier.padding(top = 8.dp, bottom = 12.dp),
                ) {
                    if (isStarting) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(20.dp),
                            strokeWidth = 2.2.dp,
                            color = fabContent,
                        )
                    } else {
                        Icon(
                            painter = painterResource(
                                if (heroState == HeroConnectionState.ERROR) {
                                    R.drawable.ic_refresh
                                } else {
                                    R.drawable.ic_power
                                },
                            ),
                            contentDescription = if (isLive) nxT("断开", "Disconnect") else nxT("连接", "Connect"),
                            modifier = Modifier.size(20.dp),
                        )
                    }
                }
            }
        } else null,
    ) {
        val density = LocalDensity.current
        val short = with(density) { LocalWindowInfo.current.containerSize.height.toDp() } < 480.dp
        Column(Modifier.verticalScroll(rememberScrollState())) {
            tabs.forEachIndexed { idx, tab ->
                val tabLabel = tab.localizedLabel()
                NavigationRailItem(
                    selected = !showSplitTunnel && selectedTab == idx,
                    onClick = {
                        haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                        onSelectTab(idx)
                    },
                    icon = {
                        Icon(
                            painter = painterResource(tab.iconRes),
                            contentDescription = tabLabel,
                            modifier = Modifier.size(22.dp),
                        )
                    },
                    label = if (short || density.fontScale >= 1.5f) null else ({ Text(tabLabel) }),
                )
            }
        }
    }
}

@Composable
internal fun ExpandedDrawerContent(
    tabs: List<NexusTab>,
    selectedTab: Int,
    showSplitTunnel: Boolean,
    heroState: HeroConnectionState,
    downloadRateProvider: () -> Long,
    uploadRateProvider: () -> Long,
    showQuickPower: Boolean = true,
    onSelectTab: (Int) -> Unit,
    onStartStop: () -> Unit,
) {
    val ext = NexusTheme.colors
    val running = heroState == HeroConnectionState.CONNECTED || heroState == HeroConnectionState.DEGRADED
    PermanentDrawerSheet(
        modifier = Modifier.width(236.dp),
        drawerContainerColor = MaterialTheme.colorScheme.surfaceContainer,
    ) {
        Column(
            modifier = Modifier.fillMaxHeight().padding(vertical = 12.dp),
        ) {
            Row(
                modifier = Modifier.fillMaxWidth().padding(horizontal = 20.dp, vertical = 12.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(9.dp),
            ) {
                NexusPrismMark(modifier = Modifier.size(24.dp))
                Text(
                    text = "Nexus",
                    style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.ExtraBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
            tabs.forEachIndexed { idx, tab ->
                val tabLabel = tab.localizedLabel()
                NavigationDrawerItem(
                    label = { Text(tabLabel, fontWeight = FontWeight.SemiBold) },
                    selected = !showSplitTunnel && selectedTab == idx,
                    onClick = { onSelectTab(idx) },
                    icon = {
                        Icon(
                            painter = painterResource(tab.iconRes),
                            contentDescription = null,
                            modifier = Modifier.size(20.dp),
                        )
                    },
                    modifier = Modifier.padding(NavigationDrawerItemDefaults.ItemPadding),
                )
            }
            Spacer(Modifier.weight(1f))
            if (showQuickPower) {
                HorizontalDivider(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                    color = ext.hairline,
                )
                Surface(
                    onClick = onStartStop,
                    modifier = Modifier.fillMaxWidth().padding(horizontal = 14.dp, vertical = 4.dp),
                    shape = RoundedCornerShape(12.dp),
                    color = ext.cardSurface,
                    border = BorderStroke(0.75.dp, ext.hairline),
                ) {
                    Column(
                        modifier = Modifier.padding(12.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Box(
                                modifier = Modifier
                                    .size(8.dp)
                                    .background(if (running) ext.success else ext.muted, CircleShape),
                            )
                            Text(
                                text = if (running) nxT("已连接", "Connected") else nxT("未连接", "Stopped"),
                                style = MaterialTheme.typography.labelMedium,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        DrawerRateRow(
                            downloadRateProvider = downloadRateProvider,
                            uploadRateProvider = uploadRateProvider,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DrawerRateRow(
    downloadRateProvider: () -> Long,
    uploadRateProvider: () -> Long,
) {
    val ext = NexusTheme.colors
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        Text(
            text = "↓ ${formatTrafficRate(downloadRateProvider())}",
            style = NexusNumericStyles.monoBadge,
            color = ext.telemetryDownload,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
        Text(
            text = "↑ ${formatTrafficRate(uploadRateProvider())}",
            style = NexusNumericStyles.monoBadge,
            color = ext.telemetryUpload,
            maxLines = 1,
            softWrap = false,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f),
        )
    }
}

@Composable
internal fun NexusPrismMark(modifier: Modifier = Modifier) {
    Box(
        modifier = modifier.drawWithCache {
            val s = minOf(size.width, size.height) / 512f
            val ox = (size.width - 512f * s) * 0.5f
            val oy = (size.height - 512f * s) * 0.5f
            fun pt(x: Float, y: Float) = Offset(ox + x * s, oy + y * s)

            val plateTopLeft = pt(16f, 16f); val plateSize = Size(480f * s, 480f * s); val plateR = CornerRadius(116f * s)
            val rimTopLeft = pt(18f, 18f); val rimSize = Size(476f * s, 476f * s); val rimR = CornerRadius(114f * s)
            val bgBrush = Brush.linearGradient(0f to Color(0xFF223632), 0.52f to Color(0xFF172422), 1f to Color(0xFF0F1917), start = pt(102f, 0f), end = pt(410f, 512f))
            val glowBrush = Brush.radialGradient(0f to Color(0x4D7CB0A6), 0.55f to Color(0x144F6F69), 1f to Color.Transparent, center = pt(328f, 102f), radius = 330f * s)
            val rimBrush = Brush.linearGradient(listOf(Color(0x8AA4CFC6), Color(0x385E857D), Color(0x3D84B0A7)), start = pt(256f, 18f), end = pt(256f, 494f))
            val bridgeBrush = Brush.linearGradient(0f to Color(0xFFB6E3D9), 0.52f to Color(0xFF77ABA0), 1f to Color(0xFF527B73), start = pt(150f, 158f), end = pt(362f, 354f))
            val shadowBrush = Brush.linearGradient(listOf(Color(0x8509110F), Color.Transparent), start = pt(180f, 200f), end = pt(218f, 200f))
            val pillarBrush = Brush.linearGradient(listOf(Color(0xFFF8FBFA), Color(0xFFD2DFDB)), start = pt(132f, 128f), end = pt(168f, 384f))
            val orbCenter = pt(362f, 158f)
            val orbBrush = Brush.linearGradient(0f to Color(0xFF8AF2C8), 0.48f to Color(0xFF34D399), 1f to Color(0xFF149E71), start = pt(346f, 130f), end = pt(378f, 186f))
            val bridgePath = Path().apply { moveTo(ox + 150f * s, oy + 158f * s); lineTo(ox + 362f * s, oy + 354f * s); lineTo(ox + 362f * s, oy + 248f * s) }
            val shadowPath = Path().apply { moveTo(ox + 180f * s, oy + 144.9f * s); lineTo(ox + 218f * s, oy + 180f * s); lineTo(ox + 218f * s, oy + 261.7f * s); lineTo(ox + 180f * s, oy + 226.6f * s); close() }
            val bridgeStroke = Stroke(width = 60f * s, cap = StrokeCap.Round, join = StrokeJoin.Round)
            val rimStroke = Stroke(width = maxOf(0.8f, 3.5f * s))
            val pillarTopLeft = pt(120f, 128f); val pillarSize = Size(60f * s, 256f * s); val pillarR = CornerRadius(30f * s)

            onDrawBehind {
                drawRoundRect(brush = bgBrush, topLeft = plateTopLeft, size = plateSize, cornerRadius = plateR)
                drawRoundRect(brush = glowBrush, topLeft = plateTopLeft, size = plateSize, cornerRadius = plateR)
                drawRoundRect(brush = rimBrush, topLeft = rimTopLeft, size = rimSize, cornerRadius = rimR, style = rimStroke)
                drawPath(path = bridgePath, brush = bridgeBrush, style = bridgeStroke)
                drawPath(path = shadowPath, brush = shadowBrush)
                drawRoundRect(brush = pillarBrush, topLeft = pillarTopLeft, size = pillarSize, cornerRadius = pillarR)
                drawCircle(brush = orbBrush, radius = 31f * s, center = orbCenter)
            }
        },
    )
}
