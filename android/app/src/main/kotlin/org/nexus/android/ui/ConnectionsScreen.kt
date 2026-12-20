package org.nexus.android.ui

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.core.tween
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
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
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalIconButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.IconButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.material3.SheetValue
import androidx.compose.material3.rememberBottomSheetState
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.key
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.platform.LocalLayoutDirection
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LocalLifecycleOwner
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.workspace.AndroidPerAppMode
import org.nexus.android.ui.theme.NexusTheme

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConnectionsScreen(
    running: Boolean,
    powerSave: Boolean = false,
    excludedPackages: Set<String>,
    perAppMode: AndroidPerAppMode = AndroidPerAppMode.EXCLUDE,
    onFetchConnections: suspend () -> List<ActiveConnectionSnapshot>?,
    wsActive: Boolean = false,
    wsConnections: List<ActiveConnectionSnapshot>? = null,
    onInspectConnection: suspend (Long) -> ActiveConnectionSnapshot?,
    onResolveOwnerPackage: suspend (ActiveConnectionSnapshot) -> String?,
    onCloseConnection: suspend (Long) -> Boolean,
    onCloseAllConnections: suspend () -> Boolean,
    onCreateRuleFromConnection: suspend (targetHost: String, action: String, outbound: String) -> String,
    onBypassPackage: (packageName: String) -> Unit,
    onDiagnoseHost: ((host: String) -> Unit)? = null,
    windowSizeClass: NexusWindowSizeClass,
    contentPadding: PaddingValues,
    initialSelectedConnection: ActiveConnectionSnapshot? = null,
    downloadRateBps: Long = -1L,
    uploadRateBps: Long = -1L,
    modifier: Modifier = Modifier,
) {
    val scope = key(running) { rememberCoroutineScope() }
    val lifecycleOwner = LocalLifecycleOwner.current
    val haptic = LocalHapticFeedback.current
    val layoutDirection = LocalLayoutDirection.current
    val ext = NexusTheme.colors
    val primary = MaterialTheme.colorScheme.primary
    val reducedMotion = isReducedMotionEnabled()
    val twoPane = windowSizeClass == NexusWindowSizeClass.EXPANDED

    // Hoisted scroll state above conditional branches.
    val listState = rememberLazyListState()
    val latestFetch by rememberUpdatedState(onFetchConnections)
    val latestInspect by rememberUpdatedState(onInspectConnection)
    val latestResolveOwner by rememberUpdatedState(onResolveOwnerPackage)

    var polledConnections by remember(running) { mutableStateOf<List<ActiveConnectionSnapshot>>(emptyList()) }
    var pausedSnapshot by remember(running) { mutableStateOf<List<ActiveConnectionSnapshot>?>(null) }
    var selectedId by rememberSaveable { mutableLongStateOf(initialSelectedConnection?.id ?: -1L) }
    var inspectedDetail by remember(initialSelectedConnection) { mutableStateOf(initialSelectedConnection) }
    var resolvedOwner by remember { mutableStateOf<String?>(null) }
    var actionFeedback by remember { mutableStateOf("") }
    var query by rememberSaveable { mutableStateOf("") }
    val isPaused = pausedSnapshot != null
    var pendingIds by remember(running, query) { mutableStateOf<List<Long>?>(null) }
    val context = androidx.compose.ui.platform.LocalContext.current
    val failedText = nxT("部分连接未能断开", "Couldn’t disconnect some connections")

    // A manual result is valid only until a newer stream snapshot arrives.
    var manualSnapshot by remember(running, wsConnections) { mutableStateOf<List<ActiveConnectionSnapshot>?>(null) }
    val connections = if (!running) emptyList() else pausedSnapshot ?: manualSnapshot ?: wsConnections ?: polledConnections
    var refreshVersion by remember(running) { mutableStateOf(0) }
    var appliedVersion by remember(running) { mutableStateOf(0) }
    val request = refreshVersion
    LaunchedEffect(running, powerSave, isPaused, wsActive, wsConnections != null, lifecycleOwner, request) {
        if (!running) return@LaunchedEffect
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            if (request == appliedVersion && (isPaused || wsConnections != null)) return@repeatOnLifecycle
            while (isActive) {
                val fresh = latestFetch()
                if (!isActive || request != refreshVersion) break
                appliedVersion = request
                if (fresh != null) {
                    when {
                        isPaused -> pausedSnapshot = fresh
                        wsConnections != null -> manualSnapshot = fresh
                        else -> polledConnections = fresh
                    }
                }
                if (isPaused || wsActive || wsConnections != null) break
                delay(if (powerSave) 5_000L else 2_000L)
            }
        }
    }

    val selected = connections.firstOrNull { it.id == selectedId }
    LaunchedEffect(selectedId, running) {
        resolvedOwner = null
        if (!running || selectedId <= 0L) {
            inspectedDetail = null
            selectedId = -1L
            return@LaunchedEffect
        }
        val targetId = selectedId
        val detail = latestInspect(targetId) ?: selected ?: inspectedDetail?.takeIf { it.id == targetId }
        if (!isActive || selectedId != targetId) return@LaunchedEffect
        inspectedDetail = detail
        val owner = detail?.let { latestResolveOwner(it) }
        if (isActive && selectedId == targetId) resolvedOwner = owner
    }

    val filtered = remember(connections, query) {
        val q = query.trim()
        if (q.isEmpty()) connections else connections.filter { it.matchesConnectionQuery(q) }
    }
    val stats = remember(filtered) { connectionStats(filtered) }
    val matchingIds = remember(filtered) { closableIds(filtered) }
    val hasFilter = query.isNotBlank()
    val closeLabel = if (hasFilter) nxT("断开匹配项", "Disconnect matching") else nxT("全部断开", "Disconnect all")
    var closing by remember(running) { mutableStateOf(false) }
    val canCloseAll = matchingIds.isNotEmpty() && !closing
    val detail = inspectedDetail?.takeIf { it.id == selectedId && running }
    val activeDetail = when {
        selected == null -> detail?.copy(canClose = false)
        detail == null -> selected
        else -> selected.copy(
            routeRule = selected.routeRule.ifEmpty { detail.routeRule },
            processPath = selected.processPath.ifEmpty { detail.processPath },
            canClose = selected.canClose && detail.canClose,
        )
    }

    val dismissDetail: () -> Unit = {
        selectedId = -1L; inspectedDetail = null; resolvedOwner = null; actionFeedback = ""
    }

    val refreshNow: () -> Unit = { if (running) refreshVersion++ }

    val closeSingle: (Long) -> Unit = { id ->
        if (!closing && connections.any { it.id == id && it.canClose }) {
            closing = true
            scope.launch {
                try {
                    if (onCloseConnection(id)) {
                        if (selectedId == id) dismissDetail()
                        refreshNow()
                    }
                } finally {
                    closing = false
                }
            }
        }
    }

    val closeAllConfirmed: (List<Long>) -> Unit = { ids ->
        haptic.performHapticFeedback(HapticFeedbackType.LongPress)
        closing = true
        scope.launch {
            try {
                val failed = if (hasFilter) disconnectMatching(ids, onCloseConnection)
                    else if (onCloseAllConnections()) emptySet() else ids.toSet()
                if (selectedId in ids && selectedId !in failed) dismissDetail()
                if (failed.isNotEmpty()) android.widget.Toast.makeText(context, failedText, android.widget.Toast.LENGTH_SHORT).show()
                refreshNow()
            } finally {
                closing = false
            }
        }
    }

    val createRule: (String, String, String) -> Unit = { host, action, outbound ->
        scope.launch { actionFeedback = onCreateRuleFromConnection(host, action, outbound) }
    }

    val bypassApp: (String) -> Unit = { pkg ->
        val action = computePerAppConnectionAction(perAppMode, pkg, excludedPackages)
        if (action.enabled) {
            onBypassPackage(pkg)
            actionFeedback = action.feedbackText
        }
    }

    val startPad = contentPadding.calculateStartPadding(layoutDirection) + 16.dp
    val endPad = contentPadding.calculateEndPadding(layoutDirection) + 16.dp
    val topPad = contentPadding.calculateTopPadding()
    val bottomPad = contentPadding.calculateBottomPadding()

    Column(
        modifier = modifier
            .fillMaxSize()
            .consumeWindowInsets(contentPadding)
            .imePadding()
            .padding(start = startPad, end = endPad, top = topPad),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            OutlinedTextField(
                value = query,
                onValueChange = { query = it },
                placeholder = { Text(nxT("搜索连接…", "Search connections…"), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                shape = RoundedCornerShape(10.dp),
                leadingIcon = { Icon(painterResource(R.drawable.ic_search), null, Modifier.size(18.dp)) },
                trailingIcon = {
                    if (query.isNotEmpty()) {
                        IconButton(onClick = { query = "" }) {
                            Icon(painterResource(R.drawable.ic_close), nxT("清除", "Clear"), Modifier.size(18.dp))
                        }
                    }
                },
                singleLine = true,
                modifier = Modifier.weight(1f),
            )
            FilledTonalIconButton(
                onClick = {
                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                    pausedSnapshot = if (isPaused) null else connections
                },
                colors = if (isPaused) {
                    IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = ext.warningContainer,
                        contentColor = ext.warning,
                    )
                } else {
                    IconButtonDefaults.filledTonalIconButtonColors()
                },
            ) {
                Icon(
                    painter = painterResource(if (isPaused) R.drawable.ic_play else R.drawable.ic_pause),
                    contentDescription = if (isPaused) nxT("恢复实时刷新", "Resume updates") else nxT("暂停实时刷新", "Pause updates"),
                    modifier = Modifier.size(18.dp),
                )
            }
            FilledTonalIconButton(onClick = refreshNow, enabled = running) {
                Icon(painterResource(R.drawable.ic_refresh), nxT("刷新", "Refresh"), Modifier.size(20.dp))
            }
            if (windowSizeClass == NexusWindowSizeClass.COMPACT) {
                FilledTonalIconButton(
                    enabled = canCloseAll,
                    onClick = { pendingIds = matchingIds },
                    colors = IconButtonDefaults.filledTonalIconButtonColors(
                        containerColor = ext.dangerContainer,
                        contentColor = ext.danger,
                    ),
                ) {
                    Icon(painterResource(R.drawable.ic_delete), closeLabel, Modifier.size(18.dp))
                }
            } else {
                Surface(
                    onClick = { if (canCloseAll) pendingIds = matchingIds },
                    enabled = canCloseAll,
                    modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 48.dp),
                    shape = RoundedCornerShape(10.dp),
                    color = if (canCloseAll) ext.dangerContainer else ext.wellSurface,
                ) {
                    Box(
                        modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
                        contentAlignment = Alignment.Center,
                    ) {
                        Text(
                            text = closeLabel,
                            style = MaterialTheme.typography.labelLarge,
                            fontWeight = FontWeight.SemiBold,
                            color = if (canCloseAll) ext.danger else ext.muted,
                        )
                    }
                }
            }
        }

        ConnectionsKpiStrip(
            activeCount = filtered.size,
            tcpCount = filtered.size - stats.udp,
            udpCount = stats.udp,
            downloadRateBps = downloadRateBps,
            uploadRateBps = uploadRateBps,
            totalDownload = stats.download,
            totalUpload = stats.upload,
            proxyPercent = stats.proxyPercent,
            compact = windowSizeClass == NexusWindowSizeClass.COMPACT,
        )

        if (isPaused) {
            StatusPill(text = nxT("实时刷新已暂停", "Updates paused"), containerColor = ext.warningContainer, contentColor = ext.warning)
        }

        // Zero-BoxWithConstraints master / on-demand list-detail workspace
        Row(modifier = Modifier.weight(1f).fillMaxWidth()) {
            if (filtered.isEmpty()) {
                Column(modifier = Modifier.weight(1f).fillMaxHeight()) {
                    EmptyStateCard(
                        title = if (query.isNotBlank()) nxT("无匹配连接", "No matches") else nxT("暂无连接", "No connections"),
                        iconRes = R.drawable.ic_nav_connections,
                        actionLabel = if (query.isNotBlank()) nxT("清除搜索", "Clear search") else nxT("刷新", "Refresh"),
                        onAction = { if (query.isNotEmpty()) query = "" else refreshNow() },
                    )
                }
            } else {
                OpticalCard(
                    modifier = Modifier.weight(1f).fillMaxHeight(),
                    cornerRadius = 16.dp,
                ) {
                    LazyColumn(
                        state = listState,
                        modifier = Modifier.fillMaxSize(),
                        contentPadding = PaddingValues(bottom = bottomPad + 8.dp),
                        verticalArrangement = Arrangement.spacedBy(0.dp),
                    ) {
                        items(
                            items = filtered,
                            key = { it.id },
                            contentType = { "connection" },
                        ) { conn ->
                            ConnectionItemCard(
                                conn = conn,
                                selected = selectedId == conn.id,
                                maxTotalBytes = stats.peak,
                                onInspect = {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    if (twoPane && selectedId == conn.id) {
                                        dismissDetail()
                                        return@ConnectionItemCard
                                    }
                                    actionFeedback = ""
                                    resolvedOwner = null
                                    selectedId = conn.id
                                },
                                onClose = { closeSingle(conn.id) },
                            )
                        }
                    }
                }
            }

            AnimatedVisibility(
                visible = twoPane && activeDetail != null,
                enter = fadeIn(tween(if (reducedMotion) 0 else 150)),
                exit = fadeOut(tween(if (reducedMotion) 0 else 120)),
            ) {
                activeDetail?.let { detail ->
                    Column(
                        modifier = Modifier
                            .width(404.dp)
                            .fillMaxHeight()
                            .padding(start = 14.dp, bottom = bottomPad + 8.dp),
                    ) {
                        OpticalCard(
                            cornerRadius = 16.dp,
                            borderColor = primary.copy(alpha = 0.45f),
                        ) {
                            ConnectionDetailContent(
                                detail = detail,
                                ownerPackage = resolvedOwner,
                                excludedPackages = excludedPackages,
                                perAppMode = perAppMode,
                                actionFeedback = actionFeedback,
                                showDismissButton = true,
                                onDismiss = dismissDetail,
                                onCloseConnection = closeSingle,
                                onCreateRule = createRule,
                                onBypassOwnerApp = bypassApp,
                                onDiagnoseHost = onDiagnoseHost,
                            )
                        }
                    }
                }
            }
        }
    }

    if (!twoPane && activeDetail != null) {
        val sheetState = rememberBottomSheetState(initialValue = SheetValue.Hidden, enabledValues = setOf(SheetValue.Hidden, SheetValue.Expanded))
        ModalBottomSheet(
            onDismissRequest = dismissDetail,
            sheetState = sheetState,
            shape = RoundedCornerShape(topStart = 28.dp, topEnd = 28.dp),
            containerColor = MaterialTheme.colorScheme.surfaceContainerLow,
        ) {
            ConnectionDetailContent(
                detail = activeDetail,
                ownerPackage = resolvedOwner,
                excludedPackages = excludedPackages,
                perAppMode = perAppMode,
                actionFeedback = actionFeedback,
                showDismissButton = true,
                onDismiss = dismissDetail,
                onCloseConnection = closeSingle,
                onCreateRule = createRule,
                onBypassOwnerApp = bypassApp,
                onDiagnoseHost = onDiagnoseHost?.let { cb -> { h -> dismissDetail(); cb(h) } },
            )
            Spacer(Modifier.size(16.dp))
        }
    }

    pendingIds?.let { ids ->
        AlertDialog(
            onDismissRequest = { pendingIds = null },
            title = { Text(closeLabel) },
            text = {
                Text(
                    if (hasFilter) nxT("只断开已匹配的 ${ids.size} 条连接？", "Disconnect only these ${ids.size} matching connections?")
                    else nxT("断开所有可断开的连接（当前 ${ids.size} 条）？", "Disconnect all eligible connections (${ids.size} now)?"),
                )
            },
            confirmButton = {
                TextButton(enabled = canCloseAll, onClick = { pendingIds = null; closeAllConfirmed(ids) }) {
                    Text(closeLabel, color = ext.danger, fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                TextButton(onClick = { pendingIds = null }) { Text(nxT("取消", "Cancel")) }
            },
        )
    }
}
