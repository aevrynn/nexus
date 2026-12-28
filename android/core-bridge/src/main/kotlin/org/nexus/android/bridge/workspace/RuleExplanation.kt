package org.nexus.android.bridge.workspace

import java.io.File

data class RouteExplanation(
    val dns: String,
    val action: String,
    val outbound: String,
    val ruleIndex: Long? = null,
)

suspend fun explainRoute(config: File, inbound: String, authority: String, routeMode: String): Result<RouteExplanation> {
    if (authority.isEmpty()) return Result.failure(IllegalArgumentException("目标主机无效"))
    val mode = when (val value = routeMode.trim().lowercase()) {
        "global", "direct" -> value
        else -> "rule"
    }
    return workspaceCall({ Result.failure(IllegalArgumentException(it)) }) {
        val response = explain(
            config.absolutePath.encodeToByteArray(), inbound.ifBlank { "tun-in" }.encodeToByteArray(),
            authority.encodeToByteArray(), mode.encodeToByteArray(),
        ).decodeToString()
        val json = ExactJsonParser.parseObject(response)
        if (json.has("error")) return@workspaceCall Result.failure(IllegalArgumentException(json.getString("error")))
        Result.success(
            RouteExplanation(
                dns = json.getString("dns"),
                action = json.getString("action"),
                outbound = json.getString("outbound"),
                ruleIndex = if (json.has("ruleIndex")) json.getLong("ruleIndex") else null,
            ),
        )
    }
}
