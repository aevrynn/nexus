package org.nexus.android.ui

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
import androidx.lifecycle.repeatOnLifecycle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.coroutineScope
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

internal const val MAX_SPARKLINE_SAMPLES = 60
private const val MAX_RING_LOGS = 500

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
    var ringLogs by mutableStateOf<List<UiLogLine>>(emptyList())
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
        logsWsActive = false
        wsActive = false
        wsLiveConnections = null
        liveStatus = null
    }

    fun applyPrimaryGroups(loaded: List<OutboundGroupSnapshot>, preferredTag: String = activeExit.groupTag) {
        cachedGroups = loaded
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

    fun appendLogEntry(entry: LogRingEntry) {
        val line = UiLogLine(seq = entry.seq, text = "[${entry.level}] ${entry.domain}: ${entry.message}")
        val cur = ringLogs
        if (cur.any { it.seq == line.seq }) return
        ringLogs = if (cur.size >= MAX_RING_LOGS) cur.drop(cur.size - MAX_RING_LOGS + 1) + line else cur + line
    }
}

@Composable
internal fun rememberNexusTelemetryState(
    running: Boolean,
    powerSave: Boolean,
    startedAtMs: Long,
    currentTab: NexusTab,
    trafficSubTab: String = "connections",
    logLevel: String,
    logSearch: String,
    lifecycleOwner: LifecycleOwner,
    onRefreshMetrics: suspend () -> MetricsSummary,
    onFetchStatus: (suspend () -> LiveStatusSnapshot?)? = null,
    onFetchGroups: suspend () -> List<OutboundGroupSnapshot>,
    onFetchLogs: suspend (String, String) -> List<UiLogLine>,
    wsStream: ((channels: List<String>, since: Long, intervalMs: Int) -> Flow<WsEvent>)? = null,
    previewMetrics: MetricsSummary? = null,
    previewDownloadSamples: List<Long>? = null,
    previewUploadSamples: List<Long>? = null,
    previewActiveExit: ActiveExitSummary? = null,
    previewOnsetMarkers: List<SparklineOnset>? = null,
    previewCachedGroups: List<OutboundGroupSnapshot>? = null,
): NexusTelemetryState {
    val state = remember(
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
    val latestLogLevel by rememberUpdatedState(logLevel)
    val latestLogSearch by rememberUpdatedState(logSearch)

    val onLogsTab = currentTab == NexusTab.TRAFFIC && trafficSubTab == "logs"
    val onConnectionsTab = currentTab == NexusTab.TRAFFIC && trafficSubTab != "logs"
    var wsFallbackToPolling by remember(running, powerSave) { mutableStateOf(false) }

    // Primary lifecycle-aware telemetry loop:
    // 1. Prefers single multiplexed RFC 6455 WebSocket (/v1/ws) for metrics + active tab channels
    // 2. Falls back to HTTP polling (metrics + periodic logs) and retries WS with exponential backoff
    // 3. Preserves throttled 4s polling when powerSave is enabled
    LaunchedEffect(running, powerSave, startedAtMs, onLogsTab, onConnectionsTab, lifecycleOwner, previewMetrics) {
        if (previewMetrics != null) return@LaunchedEffect
        if (!running) {
            state.resetOffline()
            return@LaunchedEffect
        }
        lifecycleOwner.repeatOnLifecycle(Lifecycle.State.RESUMED) {
            var prevMetrics: MetricsSummary? = null
            var prevTimestampMs = 0L
            var groupTick = 0

            suspend fun ingestSample(latest: MetricsSummary) {
                val now = System.currentTimeMillis()
                if (startedAtMs > 0L) {
                    state.uptimeMs = (now - startedAtMs).coerceAtLeast(0L)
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
                if (groupTick % 5 == 0) {
                    state.applyPrimaryGroups(latestFetchGroups())
                }
                groupTick++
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

            var wsRetryBackoffMs = 2_000L
            var wsNextRetryAtMs = 0L

            while (isActive) {
                val wsFactory = latestWsStream
                if (wsFactory != null && !wsFallbackToPolling && System.currentTimeMillis() >= wsNextRetryAtMs) {
                    val channels = buildList {
                        add("metrics")
                        if (onLogsTab) add("logs")
                        if (onConnectionsTab) add("connections")
                    }
                    var sinceSeq = state.ringLogs.maxOfOrNull { it.seq } ?: 0L
                    if (onLogsTab) {
                        val initial = latestFetchLogs(latestLogLevel, latestLogSearch)
                        state.ringLogs = initial
                        sinceSeq = initial.maxOfOrNull { it.seq } ?: sinceSeq
                    }
                    if (!onConnectionsTab) state.wsLiveConnections = null
                    try {
                        wsFactory(channels, sinceSeq, 1_000).collect { ev ->
                            when (ev) {
                                is WsEvent.Connected -> {
                                    wsRetryBackoffMs = 2_000L
                                    state.wsActive = true
                                    if (onLogsTab) state.logsWsActive = true
                                }
                                is WsEvent.Metrics -> {
                                    state.liveStatus = ev.status
                                    ingestSample(ev.status.toMetricsSummary())
                                }
                                is WsEvent.Log -> state.appendLogEntry(ev.entry)
                                is WsEvent.Connections -> state.wsLiveConnections = ev.connections
                            }
                        }
                        if (!isActive) return@repeatOnLifecycle
                        // Clean EOF from WS stream: briefly back off before retrying
                        wsNextRetryAtMs = System.currentTimeMillis() + wsRetryBackoffMs
                        wsRetryBackoffMs = (wsRetryBackoffMs * 2L).coerceAtMost(30_000L)
                    } catch (ce: CancellationException) {
                        throw ce
                    } catch (rej: WsUpgradeRejectedException) {
                        if (rej.statusCode == 404 || rej.statusCode == 405 || rej.statusCode == 501) {
                            wsFallbackToPolling = true
                        }
                        wsNextRetryAtMs = System.currentTimeMillis() + wsRetryBackoffMs
                        wsRetryBackoffMs = (wsRetryBackoffMs * 2L).coerceAtMost(30_000L)
                    } catch (_: Throwable) {
                        wsNextRetryAtMs = System.currentTimeMillis() + wsRetryBackoffMs
                        wsRetryBackoffMs = (wsRetryBackoffMs * 2L).coerceAtMost(30_000L)
                    } finally {
                        state.wsActive = false
                        state.logsWsActive = false
                        state.wsLiveConnections = null
                    }
                }

                // Fallback path: 1s HTTP metrics polling + periodic 2s logs polling until next WS retry
                state.wsActive = false
                state.wsLiveConnections = null
                state.logsWsActive = false
                var fallbackTick = 0
                coroutineScope {
                    while (isActive) {
                        if (wsFactory != null && !wsFallbackToPolling && System.currentTimeMillis() >= wsNextRetryAtMs) {
                            break
                        }
                        if (onLogsTab && fallbackTick % 2 == 0) {
                            launch {
                                state.ringLogs = latestFetchLogs(latestLogLevel, latestLogSearch)
                            }
                        }
                        val snap = latestFetchStatus?.invoke()
                        if (snap != null) {
                            state.liveStatus = snap
                            ingestSample(snap.toMetricsSummary())
                        } else {
                            ingestSample(latestRefreshMetrics())
                        }
                        fallbackTick++
                        delay(1_000L)
                    }
                }
            }
        }
    }

    return state
}
