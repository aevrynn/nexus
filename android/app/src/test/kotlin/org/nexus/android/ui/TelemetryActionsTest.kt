package org.nexus.android.ui

import kotlinx.coroutines.runBlocking
import org.junit.Assert.*
import org.junit.Test
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot
import org.nexus.android.bridge.ipc.MetricsSummary
import org.nexus.android.bridge.ipc.OutboundGroupSnapshot
import org.nexus.android.bridge.ipc.ControlOperationResult

class TelemetryActionsTest {
    private val state = NexusTelemetryState(MetricsSummary(), emptyList(), emptyList(), ActiveExitSummary(), 0L)

    @Test fun logBurstPublishesOnlyOnceAndRetainsNewestDistinctLines() {
        repeat(10_000) { state.enqueueLog(UiLogLine(it.toLong(), "live")) }
        assertNull(state.ringLogs)
        assertFalse(state.enqueueLog(UiLogLine(9999, "duplicate")))
        state.publishLogs()
        assertEquals(MAX_RING_LOGS, state.ringLogs?.size)
        assertEquals(9500L, state.ringLogs?.first()?.seq)
        assertEquals(UiLogLine(9999, "live"), state.ringLogs?.last())
    }

    @Test fun staleRefreshPreservesPushesAndFailureKeepsTheLastSnapshot() {
        val initial = listOf(UiLogLine(1, "first"))
        state.applyLogs(initial, 0L)
        state.enqueueLog(UiLogLine(2, "push"))
        state.applyLogs(initial, 1L)
        val current = state.ringLogs
        assertEquals(2L, current?.last()?.seq)
        state.applyLogs(null, 2L)
        assertSame(current, state.ringLogs)
        assertTrue(state.logsUnavailable)
        state.applyLogs(emptyList(), 2L)
        assertTrue(requireNotNull(state.ringLogs).isEmpty())
        assertFalse(state.logsUnavailable)
        state.resetOffline()
        assertNull(state.ringLogs)
    }

    @Test fun emptyGroupsClearActiveExitButRequestFailureDoesNot() {
        val group = OutboundGroupSnapshot("main", mode = "select", active = "hk", manualOverride = false, members = emptyList())
        state.applyPrimaryGroups(listOf(group))
        state.applyPrimaryGroups(null)
        assertEquals("hk", state.activeExit.memberName)
        state.applyPrimaryGroups(emptyList())
        assertEquals(ActiveExitSummary(), state.activeExit)
    }

    @Test fun filteredDisconnectUsesOnlyCapturedClosableIds() = runBlocking {
        val row = ActiveConnectionSnapshot(1L, 0, "tcp", "direct", 443, 0L, 0L, canClose = true)
        val rows = mutableListOf(row, row.copy(id = 2, canClose = false), row.copy(id = 3), row, row.copy(id = 0))
        val captured = closableIds(rows)
        rows.add(row.copy(id = 4))
        val closed = mutableListOf<Long>()
        val failed = disconnectMatching(captured) { closed.addAll(it); setOf(3L) }
        assertEquals(listOf(1L, 3L), closed)
        assertEquals(setOf(3L), failed)
    }

    @Test fun onlyAnExplicitRestartRequestTriggersReconnect() {
        var restarts = 0
        fun outcome(result: ControlOperationResult) = result.feedback("已切换") { restarts++ }
        assertEquals("已切换", outcome(ControlOperationResult(true, "succeeded")))
        assertTrue(outcome(ControlOperationResult(false, "pending")).contains("待确认"))
        assertTrue(outcome(ControlOperationResult(false, "failed")).contains("失败"))
        assertTrue(outcome(ControlOperationResult(false, "invalid")).contains("校验失败"))
        assertEquals(0, restarts)
        assertTrue(outcome(ControlOperationResult(false, restartRequired = true)).contains("正在重连"))
        assertEquals(1, restarts)
    }
}
