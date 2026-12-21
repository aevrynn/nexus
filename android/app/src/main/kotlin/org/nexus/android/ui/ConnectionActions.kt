package org.nexus.android.ui

import org.nexus.android.bridge.ipc.NexusControlClient
import org.json.JSONArray
import org.json.JSONObject
import org.nexus.android.bridge.ipc.ActiveConnectionSnapshot

internal fun closableIds(rows: List<ActiveConnectionSnapshot>): List<Long> =
    rows.mapNotNull { it.id.takeIf { id -> it.canClose && id > 0L } }.distinct()

internal suspend fun disconnectMatching(
    ids: List<Long>,
    close: suspend (List<Long>) -> Set<Long>,
): Set<Long> = buildSet {
    for (batch in ids.chunked(256)) addAll(close(batch))
}

internal suspend fun NexusControlClient.closeBatch(ids: List<Long>): Set<Long> {
    val body = JSONObject().put("ids", JSONArray(ids.map(Long::toString)))
    val reply = sendHttp("POST", "/v1/connections/close", body.toString())
    if (!reply.ok) return ids.toSet()
    return runCatching {
        val failed = JSONObject(reply.body).getJSONArray("failed")
        (0 until failed.length()).mapTo(mutableSetOf()) { failed.getLong(it) }
    }.getOrElse { ids.toSet() }
}
