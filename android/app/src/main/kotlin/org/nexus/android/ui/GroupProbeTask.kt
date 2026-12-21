package org.nexus.android.ui

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.Job
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.job
import kotlinx.coroutines.launch
import org.nexus.android.bridge.ipc.OutboundProbeResult

internal const val PROBE_BATCH_LIMIT = 24

/** Owned by the current screen. Only the current job can publish a result. */
internal class GroupProbeTask {
    private var job by mutableStateOf<Job?>(null)
    val running get() = job != null
    var member by mutableStateOf<String?>(null)
        private set
    var progress by mutableStateOf("")
        private set

    fun cancel() {
        job?.cancel()
        job = null
        progress = ""
        member = null
    }

    fun start(scope: CoroutineScope, block: suspend GroupProbeTask.() -> Unit) {
        if (running) return
        val task = scope.launch(start = CoroutineStart.LAZY) {
            try {
                block()
            } finally {
                if (job === currentCoroutineContext().job) {
                    job = null
                    progress = ""
                    member = null
                }
            }
        }
        job = task
        task.start()
    }

    suspend fun measure(names: List<String>, probe: suspend (String) -> OutboundProbeResult): Map<String, Pair<String, Long>> {
        val out = mutableMapOf<String, Pair<String, Long>>()
        for ((index, name) in names.withIndex()) {
            currentCoroutineContext().ensureActive()
            member = name
            progress = "${index + 1}/${names.size}"
            val result = probe(name)
            currentCoroutineContext().ensureActive()
            if (result.ok) {
                val bad = isLatencyFailed(result.latencyMs, result.state)
                out[name] = result.state to if (bad) 0L else result.latencyMs
            }
        }
        return out
    }
}
