package org.nexus.android.ui

import android.os.SystemClock
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.Stable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CancellationException
import androidx.compose.runtime.snapshotFlow
import androidx.compose.runtime.withFrameNanos
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.ipc.LiveStatusSnapshot
import org.nexus.android.bridge.ipc.LogRingEntry
import org.nexus.android.bridge.ipc.MetricsSummary
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.WsEvent
import org.nexus.android.bridge.ipc.WsUpgradeRejectedException
import org.nexus.android.bridge.vpn.VpnNetworkGeneration

internal const val MAX_SPARKLINE_SAMPLES = 60
internal const val MAX_RING_LOGS = 500

internal fun LogRingEntry.toUiLine() = UiLogLine(seq, "[$level] $domain: $message")

/**
 * Zero-copy circular list view over a preallocated [LongArray] so 1Hz telemetry ticks never
 * allocate a new 60-element boxed `List<Long>` on the heap.
 */
private class RingLongSnapshot(
    private val buf: LongArray,
    private val head: Int,
    override val size: Int,
    private val generation: Int,
) : AbstractList<Long>() {
    override fun get(index: Int): Long = buf[(head + index) % size]
    override fun equals(other: Any?): Boolean =
        other is RingLongSnapshot && other.buf === buf && other.generation == generation
    override fun hashCode(): Int = generation
}

@Stable
internal class NexusTelemetryState(
    initialMetrics: MetricsSummary,
    initialDownloadSamples: List<Long>,
    initialUploadSamples: List<Long>,
    initialActiveExit: ActiveExitSummary,
    initialUptimeMs: Long,
    initialOnsetMarkers: List<SparklineOnset> = emptyList(),
    initialCachedGroups: List<OutboundGroupSnapshot> = emptyList(),
) {
    private val ringCap = maxOf(initialDownloadSamples.size, initialUploadSamples.size, MAX_SPARKLINE_SAMPLES)
    private val rxRing = LongArray(ringCap).also { arr ->
        val n = minOf(initialDownloadSamples.size, ringCap)
        val off = ringCap - n
        for (i in 0 until n) arr[off + i] = initialDownloadSamples[i]
    }
    private val txRing = LongArray(ringCap).also { arr ->
        val n = minOf(initialUploadSamples.size, ringCap)
        val off = ringCap - n
        for (i in 0 until n) arr[off + i] = initialUploadSamples[i]
    }
    private var ringHead = 0
    private var ringGen = 0

    var metrics by mutableStateOf(initialMetrics)
    var downloadRateBps by mutableLongStateOf(initialDownloadSamples.lastOrNull() ?: 0L)
    var uploadRateBps by mutableLongStateOf(initialUploadSamples.lastOrNull() ?: 0L)
    var downloadSamples by mutableStateOf<List<Long>>(RingLongSnapshot(rxRing, 0, ringCap, 0))
    var uploadSamples by mutableStateOf<List<Long>>(RingLongSnapshot(txRing, 0, ringCap, 0))
    var onsetMarkers by mutableStateOf(initialOnsetMarkers)
    var activeExit by mutableStateOf(initialActiveExit)
    var cachedGroups by mutableStateOf(initialCachedGroups)
    var uptimeMs by mutableLongStateOf(initialUptimeMs)
    private val logs = java.util.TreeMap<Long, UiLogLine>()
    var ringLogs by mutableStateOf<List<UiLogLine>?>(null)
        private set
    var logRefreshVersion by mutableLongStateOf(0L)
    var logsUnavailable by mutableStateOf(false)
        private set
    val latestSeq: Long get() = logs.lastEntry()?.key ?: 0L
    var logsWsActive by mutableStateOf(false)
    var wsActive by mutableStateOf(false)
    var wsLiveConnections by mutableStateOf<List<ActiveConnectionSnapshot>?>(null)
    var liveStatus by mutableStateOf<LiveStatusSnapshot?>(null)

    fun pushRateSample(downRate: Long, upRate: Long) {
        rxRing[ringHead] = downRate
        txRing[ringHead] = upRate
        ringHead = (ringHead + 1) % ringCap
        ringGen++
        downloadRateBps = downRate
        uploadRateBps = upRate
        downloadSamples = RingLongSnapshot(rxRing, ringHead, ringCap, ringGen)
        uploadSamples = RingLongSnapshot(txRing, ringHead, ringCap, ringGen)
    }

    fun recordOnset(label: String) {
        onsetMarkers = appendOnsetMarker(onsetMarkers, downloadSamples.size, label)
    }

    fun resetOffline() {
        downloadRateBps = 0L
        uploadRateBps = 0L
        uptimeMs = 0L
        rxRing.fill(0L)
        txRing.fill(0L)
        ringHead = 0
        ringGen++
        downloadSamples = RingLongSnapshot(rxRing, 0, ringCap, ringGen)
        uploadSamples = RingLongSnapshot(txRing, 0, ringCap, ringGen)
        onsetMarkers = emptyList()
        activeExit = ActiveExitSummary()
        cachedGroups = emptyList()
        logs.clear()
        ringLogs = null
        logsUnavailable = false
        logsWsActive = false
        wsActive = false
        wsLiveConnections = null
        liveStatus = null
    }

    fun applyPrimaryGroups(loaded: List<OutboundGroupSnapshot>?, preferredTag: String = activeExit.groupTag) {
        if (loaded == null) return
        cachedGroups = loaded
        if (loaded.isEmpty()) activeExit = ActiveExitSummary()
        val primary = loaded.firstOrNull { preferredTag.isNotEmpty() && it.tag == preferredTag } ?: loaded.firstOrNull()
        if (primary != null) {
            val sel = primary.members.firstOrNull { it.selected }
            val nextMemberTag = sel?.name ?: primary.active
            val nextMemberLabel = sel?.label ?: primary.activeLabel
            val prevMember = activeExit.memberName
            if (prevMember.isNotEmpty() && nextMemberTag.isNotEmpty() && prevMember != nextMemberTag) {
                recordOnset(nextMemberLabel)
            }
            activeExit = ActiveExitSummary(
                groupTag = primary.tag,
                groupDisplayName = primary.label,
                memberName = nextMemberTag,
                memberDisplayName = nextMemberLabel,
                latencyMs = sel?.latencyMs ?: -1L,
                state = sel?.state ?: "unknown",
                protocol = sel?.protocol.orEmpty(),
            )
        }
    }

    fun enqueueLog(line: UiLogLine): Boolean {
        if (logs.putIfAbsent(line.seq, line) != null) return false
        if (logs.size > MAX_RING_LOGS) logs.pollFirstEntry()
        return true
    }

    fun publishLogs() {
        ringLogs = logs.values.toList()
    }

    fun applyLogs(snapshot: List<UiLogLine>?, requestedAt: Long) {
        logsUnavailable = snapshot == null
        if (snapshot == null) return
        // Keep pushes that arrived while this HTTP request was in flight.
        logs.headMap(requestedAt, true).clear()
        snapshot.forEach(::enqueueLog)
        publishLogs()
    }
}

@Composable
internal fun rememberNexusTelemetryState(
    running: Boolean,
    powerSave: Boolean,
    startedAtMs: Long,
    currentTab: NexusTab,
    trafficSubTab: String = "connections",
    lifecycleOwner: LifecycleOwner,
    onRefreshMetrics: suspend () -> MetricsSummary,
    onFetchStatus: (suspend () -> LiveStatusSnapshot?)? = null,
    onFetchGroups: suspend () -> List<OutboundGroupSnapshot>?,
    onFetchLogs: suspend () -> List<UiLogLine>?,
    wsStream: ((channels: List<String>, since: Long, intervalMs: Int) -> Flow<WsEvent>)? = null,
    previewMetrics: MetricsSummary? = null,
    previewDownloadSamples: List<Long>? = null,
    previewUploadSamples: List<Long>? = null,
    previewActiveExit: ActiveExitSummary? = null,
    previewOnsetMarkers: List<SparklineOnset>? = null,
    previewCachedGroups: List<OutboundGroupSnapshot>? = null,
): NexusTelemetryState {
    val state = remember(
        running, startedAtMs,
        previewMetrics,
        previewDownloadSamples,
        previewUploadSamples,
        previewActiveExit,
        previewOnsetMarkers,
        previewCachedGroups,
    ) {
        NexusTelemetryState(
            initialMetrics = previewMetrics ?: MetricsSummary(),
            initialDownloadSamples = previewDownloadSamples ?: List(MAX_SPARKLINE_SAMPLES) { 0L },
            initialUploadSamples = previewUploadSamples ?: List(MAX_SPARKLINE_SAMPLES) { 0L },
            initialActiveExit = previewActiveExit ?: ActiveExitSummary(),
            initialUptimeMs = if (running && startedAtMs > 0L) (System.currentTimeMillis() - startedAtMs).coerceAtLeast(0L) else 0L,
            initialOnsetMarkers = previewOnsetMarkers ?: emptyList(),
            initialCachedGroups = previewCachedGroups ?: emptyList(),
        )
    }

    val latestRefreshMetrics by rememberUpdatedState(onRefreshMetrics)
    val latestFetchStatus by rememberUpdatedState(onFetchStatus)
    val latestFetchGroups by rememberUpdatedState(onFetchGroups)
    val latestFetchLogs by rememberUpdatedState(onFetchLogs)
    val latestWsStream by rememberUpdatedState(wsStream)

    val onLogsTab = currentTab == NexusTab.TRAFFIC && trafficSubTab == "logs"
    val onConnectionsTab = currentTab == NexusTab.TRAFFIC && trafficSubTab != "logs"
    val network by VpnNetworkGeneration.current.collectAsStateWithLifecycle(
        lifecycle = lifecycleOwner.lifecycle, minActiveState = Lifecycle.State.RESUMED,
    )

    LaunchedEffect(state, lifecycleOwner, network, powerSave, onLogsTab, state.logRefreshVersion) {
        if (!running || !onLogsTab || previewMetrics != null) return@LaunchedEffect
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            while (isActive) {
                val requestedAt = state.latestSeq
                val snapshot = latestFetchLogs()
                if (!isActive) break
                state.applyLogs(snapshot, requestedAt)
                if (state.logsWsActive) snapshotFlow { state.logsWsActive }.first { !it }
                delay(if (powerSave) 4_000L else 2_000L)
            }
        }
    }

    LaunchedEffect(state, lifecycleOwner, network, powerSave) {
        if (!running || previewMetrics != null) return@LaunchedEffect
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            fun version() = state.liveStatus?.let { Triple(it.instance, it.controlGeneration, it.groupsVersion) }
            while (isActive) {
                val before = version()
                val loaded = latestFetchGroups()
                if (isActive && version() == before) state.applyPrimaryGroups(loaded)
                // A resync also covers wall-clock expiry of health observations.
                val interval = if (loaded != null && before?.third != null) 60_000L else if (powerSave) 20_000L else 5_000L
                kotlinx.coroutines.withTimeoutOrNull(interval) {
                    snapshotFlow { version() }.first { it != before }
                }
            }
        }
    }

    // Primary lifecycle-aware telemetry loop:
    // 1. Prefers single multiplexed RFC 6455 WebSocket (/v1/ws) for metrics + active tab channels
    // 2. Falls back to HTTP polling and retries WS with exponential backoff
    // 3. Preserves throttled 4s polling when powerSave is enabled
    LaunchedEffect(state, lifecycleOwner, network, powerSave, onLogsTab, onConnectionsTab, wsStream != null) {
        if (previewMetrics != null) return@LaunchedEffect
        if (!running) {
            state.resetOffline()
            return@LaunchedEffect
        }
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            var prevMetrics: MetricsSummary? = null
            var prevTimestampMs = 0L
            var flush: Job? = null

            fun ingestSample(latest: MetricsSummary) {
                val now = SystemClock.elapsedRealtime()
                if (startedAtMs > 0L) {
                    state.uptimeMs = (System.currentTimeMillis() - startedAtMs).coerceAtLeast(0L)
                }
                state.metrics = latest
                val prior = prevMetrics
                if (prior != null && prevTimestampMs > 0L) {
                    val elapsedMs = (now - prevTimestampMs).coerceAtLeast(250L)
                    val downRate = ((latest.downloadBytes - prior.downloadBytes).coerceAtLeast(0L) * 1000L) / elapsedMs
                    val upRate = ((latest.uploadBytes - prior.uploadBytes).coerceAtLeast(0L) * 1000L) / elapsedMs
                    state.pushRateSample(downRate, upRate)
                    state.onsetMarkers = shiftOnsetMarkers(state.onsetMarkers)
                }
                prevMetrics = latest
                prevTimestampMs = now
            }

            if (powerSave) {
                state.logsWsActive = false
                state.wsActive = false
                state.wsLiveConnections = null
                while (isActive) {
                    val snap = latestFetchStatus?.invoke()
                    if (snap != null) {
                        state.liveStatus = snap
                        ingestSample(snap.toMetricsSummary())
                    } else {
                        ingestSample(latestRefreshMetrics())
                    }
                    delay(4_000L)
                }
                return@repeatOnLifecycle
            }

            // A new network, foreground session or tunnel gets an immediate attempt.
            val retry = TelemetryReconnect()

            while (isActive) {
                val wsFactory = latestWsStream
                if (wsFactory != null && retry.ready(SystemClock.elapsedRealtime())) {
                    val channels = buildList {
                        add("metrics")
                        if (onLogsTab) add("logs")
                        if (onConnectionsTab) add("connections")
                    }
                    val sinceSeq = state.latestSeq
                    if (!onConnectionsTab) state.wsLiveConnections = null
                    var rejected: Int? = null
                    try {
                        wsFactory(channels, sinceSeq, 1_000).collect { ev ->
                            when (ev) {
                                is WsEvent.Connected -> {
                                    state.wsActive = true
                                    if (onLogsTab) state.logsWsActive = true
                                }
                                is WsEvent.Metrics -> {
                                    retry.receivedMetrics()
                                    state.liveStatus = ev.status
                                    ingestSample(ev.status.toMetricsSummary())
                                }
                                is WsEvent.Log -> if (state.enqueueLog(ev.entry.toUiLine()) && flush?.isActive != true) {
                                    flush = launch { withFrameNanos { state.publishLogs() } }
                                }
                                is WsEvent.Connections -> state.wsLiveConnections = ev.connections
                            }
                        }
                        if (!isActive) return@repeatOnLifecycle
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (rej: WsUpgradeRejectedException) {
                        rejected = rej.statusCode
                    } catch (_: Exception) {
                        // EOF and transient failures share the HTTP fallback.
                    } finally {
                        state.wsActive = false
                        state.logsWsActive = false
                        state.wsLiveConnections = null
                    }
                    retry.disconnected(SystemClock.elapsedRealtime(), rejected)
                }

                // Poll metrics until the next WS retry.
                while (isActive) {
                    if (wsFactory != null && retry.ready(SystemClock.elapsedRealtime())) break
                    val snap = latestFetchStatus?.invoke()
                    if (snap != null) {
                        state.liveStatus = snap
                        ingestSample(snap.toMetricsSummary())
                    } else {
                        ingestSample(latestRefreshMetrics())
                    }
                    delay(1_000L)
                }
            }
        }
    }

    return state
}

/** Reset backoff on live data so a peer repeatedly closing after upgrade cannot spin. */
internal class TelemetryReconnect {
    private var nextRetryMs = 0L
    private var backoffMs = 2_000L

    fun ready(now: Long) = now >= nextRetryMs

    fun receivedMetrics() {
        backoffMs = 2_000L
    }

    fun disconnected(now: Long, status: Int?) {
        nextRetryMs = when (status) {
            404, 405, 501 -> Long.MAX_VALUE
            else -> now + backoffMs
        }
        backoffMs = (backoffMs * 2L).coerceAtMost(30_000L)
    }
}
