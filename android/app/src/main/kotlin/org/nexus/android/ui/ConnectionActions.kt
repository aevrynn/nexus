package org.nexus.android.ui

import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.coroutineScope
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot

internal fun closableIds(rows: List<ActiveConnectionSnapshot>): List<Long> =
    rows.mapNotNull { it.id.takeIf { id -> it.canClose && id > 0L } }.distinct()

internal suspend fun disconnectMatching(
    ids: List<Long>,
    close: suspend (Long) -> Boolean,
): Set<Long> = coroutineScope {
    val failed = mutableSetOf<Long>()
    for (batch in ids.chunked(4)) {
        val results = batch.map { id -> async { id to close(id) } }.awaitAll()
        for ((id, ok) in results) if (!ok) failed.add(id)
    }
    failed
}
