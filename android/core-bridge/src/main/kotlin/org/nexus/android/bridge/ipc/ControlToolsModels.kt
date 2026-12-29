package org.nexus.android.bridge.ipc

import org.json.JSONArray
import org.json.JSONObject

data class LiveRuleSnapshot(
    val index: Int,
    val type: String,
    val action: String,
    val target: String,
    val targetDisplayName: String = "",
    val summary: String,
) {
    val targetLabel: String
        get() {
            val candidate = targetDisplayName.ifBlank { target }.trim()
            return when {
                candidate.equals("proxy", ignoreCase = true) || candidate.equals("grp_proxy", ignoreCase = true) -> "默认"
                candidate.startsWith("ob_") -> "未命名出站"
                candidate.startsWith("grp_") -> "未命名策略组"
                else -> candidate
            }
        }
}

data class DnsAnswerRecord(
    val name: String,
    val type: String,
    val ttl: Long,
    val data: String,
)

private val dnsStatusNames = listOf(
    "NOERROR", "FORMERR", "SERVFAIL", "NXDOMAIN", "NOTIMP", "REFUSED", "YXDOMAIN", "YXRRSET", "NXRRSET", "NOTAUTH", "NOTZONE", "DSOTYPENI",
)

data class DnsQueryResult(
    val ok: Boolean,
    val name: String = "",
    val type: String = "A",
    val rcode: Int = -1,
    val rcodeName: String = "",
    val ttl: Long = 0L,
    val elapsedMs: Long = 0L,
    val answers: List<DnsAnswerRecord> = emptyList(),
    val errorCode: String = "",
    val errorMessage: String = "",
)

data class FakeIpFlushResult(
    val ok: Boolean,
    val flushed: Long = 0L,
    val unavailable: Boolean = false,
    val message: String = "",
)

data class OutboundProbeResult(
    val ok: Boolean,
    val outbound: String = "",
    val resolvedOutbound: String = "",
    val state: String = "unknown",
    val latencyMs: Long = -1L,
    val statusCode: Int = 0,
    val url: String = "",
    val errorMessage: String = "",
)

data class ComponentHealthSnapshot(
    val state: String = "unknown",
    val healthy: Boolean = true,
    val count: Int = 0,
    val detail: String = "",
)

data class RuntimeComponentsSnapshot(
    val listeners: ComponentHealthSnapshot = ComponentHealthSnapshot(),
    val dns: ComponentHealthSnapshot = ComponentHealthSnapshot(),
    val tun: ComponentHealthSnapshot = ComponentHealthSnapshot(),
    val endpoints: ComponentHealthSnapshot = ComponentHealthSnapshot(),
) {
    val allHealthy: Boolean get() = listeners.healthy && dns.healthy && tun.healthy && endpoints.healthy

    fun degradedSummaries(): List<String> = buildList {
        if (!listeners.healthy) add(formatComponent("入站", listeners))
        if (!dns.healthy) add(formatComponent("DNS ", dns))
        if (!tun.healthy) add(formatComponent("TUN ", tun))
        if (!endpoints.healthy) add(formatComponent("端点", endpoints))
    }

    private fun formatComponent(label: String, item: ComponentHealthSnapshot): String = buildString {
        val stateLabel = when (item.state.trim().lowercase()) {
            "disabled", "off", "stopped" -> "已停用"
            "starting", "restarting" -> "启动中"
            "unavailable", "missing" -> "不可用"
            "error", "failed" -> "失败"
            else -> "异常"
        }
        append(label).append(stateLabel)
        if (item.detail.isNotBlank()) append(" (").append(item.detail).append(')')
    }
}

data class HealthSnapshot(
    val status: String = "ok",
    val instance: String = "",
    val restartRequired: Boolean = false,
    val restartReasons: List<String> = emptyList(),
    val components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
) {
    val isHealthy: Boolean get() = status.equals("ok", ignoreCase = true) && components.allHealthy
}

data class ControlOperationResult(
    val ok: Boolean,
    val state: String = "",
    val operationId: Long = 0L,
    val restartRequired: Boolean = false,
    val restartReasons: List<String> = emptyList(),
    val detail: String = "",
    val errorCode: String = "",
)

data class LiveStatusSnapshot(
    val instance: String = "",
    val state: String = "",
    val workers: Int = 0,
    val listeners: Int = 0,
    val controlGeneration: Long = 0L,
    val groupsVersion: Long? = null,
    val activeSessions: Long = 0L,
    val uploadBytes: Long = 0L,
    val downloadBytes: Long = 0L,
    val restartRequired: Boolean = false,
    val restartReasons: List<String> = emptyList(),
    val components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot(),
) {
    val hasDegradedComponents: Boolean get() = !components.allHealthy

    fun toMetricsSummary(): MetricsSummary = MetricsSummary(
        controlGeneration = controlGeneration,
        activeSessions = activeSessions,
        uploadBytes = uploadBytes,
        downloadBytes = downloadBytes,
    )
}

object ControlToolsJsonParser {
    fun parseRules(jsonText: String): List<LiveRuleSnapshot> = runCatching {
        val root = JSONObject(jsonText)
        val arr = root.optJSONArray("rules") ?: return@runCatching emptyList()
        buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                add(
                    LiveRuleSnapshot(
                        index = obj.optInt("index", i),
                        type = obj.optString("type", ""),
                        action = obj.optString("action", ""),
                        target = obj.optString("target", ""),
                        targetDisplayName = obj.optString("target_display_name", ""),
                        summary = obj.optString("summary", ""),
                    ),
                )
            }
        }
    }.getOrDefault(emptyList())

    fun parseDnsQuery(reply: ControlReply): DnsQueryResult {
        if (!reply.ok) {
            val (code, msg) = extractError(reply.body, fallback = "HTTP ${reply.statusCode}")
            return DnsQueryResult(ok = false, errorCode = code, errorMessage = msg)
        }
        return runCatching {
            val root = JSONObject(reply.body)
            val rcode = root.getInt("rcode")
            val arr = root.optJSONArray("answers")
            val answers = buildList {
                if (arr != null) {
                    for (i in 0 until arr.length()) {
                        val a = arr.optJSONObject(i) ?: continue
                        add(
                            DnsAnswerRecord(
                                name = a.optString("name", ""),
                                type = a.optString("type", ""),
                                ttl = a.optLong("ttl", 0L),
                                data = a.optString("data", ""),
                            ),
                        )
                    }
                }
            }
            DnsQueryResult(
                ok = true,
                name = root.optString("name", ""),
                type = root.optString("type", "A"),
                rcode = rcode,
                rcodeName = dnsStatusNames.getOrNull(rcode) ?: "RCODE $rcode",
                ttl = answers.minOfOrNull { it.ttl } ?: 0L,
                elapsedMs = root.optLong("elapsed_ms", 0L),
                answers = answers,
            )
        }.getOrElse { err ->
            DnsQueryResult(ok = false, errorCode = "parse-error", errorMessage = err.message ?: "DNS 响应解析失败")
        }
    }

    fun parseFakeIpFlush(reply: ControlReply): FakeIpFlushResult {
        if (reply.statusCode == 409) {
            val (code, msg) = extractError(reply.body, fallback = "FakeIP 未启用")
            return FakeIpFlushResult(
                ok = false,
                unavailable = code == "fakeip-unavailable" || msg.contains("fakeip", ignoreCase = true),
                message = if (code == "fakeip-unavailable") "未启用 FakeIP" else msg,
            )
        }
        if (!reply.ok) {
            val (_, msg) = extractError(reply.body, fallback = "刷新 FakeIP 失败 (HTTP ${reply.statusCode})")
            return FakeIpFlushResult(ok = false, message = msg)
        }
        return runCatching {
            val root = JSONObject(reply.body)
            val flushed = root.optLong("flushed", 0L).coerceAtLeast(0L)
            FakeIpFlushResult(ok = true, flushed = flushed, message = "已清理 $flushed 条 FakeIP")
        }.getOrElse {
            FakeIpFlushResult(ok = true, flushed = 0L, message = "FakeIP 映射已刷新")
        }
    }

    fun parseOutboundProbe(reply: ControlReply): OutboundProbeResult {
        if (!reply.ok) {
            val (_, msg) = extractError(reply.body, fallback = "单节点测速失败 (HTTP ${reply.statusCode})")
            return OutboundProbeResult(ok = false, state = "error", errorMessage = msg)
        }
        return runCatching {
            val root = JSONObject(reply.body)
            val latency = if (root.isNull("latency_ms")) -1L else root.optLong("latency_ms", -1L)
            OutboundProbeResult(
                ok = true,
                outbound = root.optString("outbound", ""),
                resolvedOutbound = root.optString("resolved_outbound", ""),
                state = root.optString("state", "unknown"),
                latencyMs = latency,
                statusCode = root.optInt("status_code", 0),
                url = root.optString("url", ""),
            )
        }.getOrElse { err ->
            OutboundProbeResult(ok = false, state = "error", errorMessage = err.message ?: "测速结果解析失败")
        }
    }

    fun parseStatus(jsonText: String): LiveStatusSnapshot? = runCatching {
        val root = JSONObject(jsonText)
        val listenersCount = root.optInt("listeners", 0)
        LiveStatusSnapshot(
            instance = root.optString("instance", ""),
            state = root.optString("state", ""),
            workers = root.optInt("workers", 0),
            listeners = listenersCount,
            groupsVersion = root.optString("groups_version").toLongOrNull(),
            controlGeneration = root.optString("control_generation").toLongOrNull()
                ?: root.optLong("control_generation", 0L),
            activeSessions = root.optString("active_sessions").toLongOrNull()
                ?: root.optLong("active_sessions", 0L),
            uploadBytes = root.optString("upload_bytes_total").toLongOrNull()
                ?: root.optLong("upload_bytes_total", 0L),
            downloadBytes = root.optString("download_bytes_total").toLongOrNull()
                ?: root.optLong("download_bytes_total", 0L),
            restartRequired = root.optBoolean("restart_required", false),
            restartReasons = parseStringArray(root.optJSONArray("restart_reasons")),
            components = parseComponents(root.optJSONObject("components"), listenersCount),
        )
    }.getOrNull()

    fun parseHealth(jsonText: String): HealthSnapshot? = runCatching {
        val root = JSONObject(jsonText)
        HealthSnapshot(
            status = root.optString("status", "ok").ifBlank { "ok" },
            instance = root.optString("instance", ""),
            restartRequired = root.optBoolean("restart_required", false),
            restartReasons = parseStringArray(root.optJSONArray("restart_reasons")),
            components = parseComponents(root.optJSONObject("components")),
        )
    }.getOrNull()

    fun parseOperationReply(reply: ControlReply): ControlOperationResult {
        val body = reply.body.trim()
        val json = if (body.startsWith("{")) {
            runCatching { JSONObject(body) }.getOrNull()
                ?: return ControlOperationResult(false, state = "invalid", errorCode = "invalid-response")
        } else null
        // Unix operation replies put the outcome and restart reasons on separate lines.
        val fields = if (json == null) parseWireKv(body.replace('\n', ' ')) else emptyMap()
        val error = json?.optJSONObject("error")
        val code = error?.optString("code").orEmpty().ifBlank {
            if (!reply.ok && body == "reload-unavailable") body else ""
        }
        val raw = json?.optString("state") ?: fields["state"].orEmpty()
        val restart = json?.optBoolean("restart_required") == true || fields["restart-required"] == "1" ||
            raw == "restart-required" || raw == "restart_required" || code == "reload-unavailable"
        val state = when {
            restart -> "restart_required"
            raw.isNotBlank() -> raw
            !reply.ok -> "failed"
            else -> "invalid"
        }
        val reasons = if (json != null) parseStringArray(json.optJSONArray("restart_reasons"))
            else fields["restart-reasons"].orEmpty().split(',').map { it.trim() }.filter { it.isNotEmpty() }
        return ControlOperationResult(
            ok = reply.ok && state == "succeeded",
            state = state,
            operationId = json?.optLong("operation_id", json.optLong("id", 0L)) ?: fields["id"]?.toLongOrNull() ?: 0L,
            restartRequired = restart,
            restartReasons = reasons.ifEmpty { if (code == "reload-unavailable") listOf("listeners") else emptyList() },
            detail = if (json == null) fields["reason"] ?: body else json.optString("detail")
                .ifBlank { json.optString("reason") }.ifBlank { error?.optString("message").orEmpty() },
            errorCode = code,
        )
    }

    fun parseSingleLogEvent(jsonText: String): LogRingEntry? = runCatching {
        val e = JSONObject(jsonText)
        LogRingEntry(
            seq = e.optString("seq").toLongOrNull() ?: e.optLong("seq", 0L),
            level = e.optString("level", "info"),
            domain = e.optString("domain", "core"),
            eventCode = e.optInt("event", 0),
            message = e.optString("message", ""),
        )
    }.getOrNull()

    private fun parseComponents(
        obj: JSONObject?,
        listenersFallbackCount: Int = 0,
    ): RuntimeComponentsSnapshot {
        if (obj == null) {
            return RuntimeComponentsSnapshot(
                listeners = ComponentHealthSnapshot(count = listenersFallbackCount),
            )
        }
        return RuntimeComponentsSnapshot(
            listeners = parseComponentHealth(obj.optJSONObject("listeners"), listenersFallbackCount),
            dns = parseComponentHealth(obj.optJSONObject("dns")),
            tun = parseComponentHealth(obj.optJSONObject("tun")),
            endpoints = parseComponentHealth(obj.optJSONObject("endpoints")),
        )
    }

    private fun parseComponentHealth(obj: JSONObject?, defaultCount: Int = 0): ComponentHealthSnapshot {
        if (obj == null) return ComponentHealthSnapshot(count = defaultCount)
        val state = obj.optString("state", "unknown").ifBlank { "unknown" }
        val defaultHealthy = state.lowercase() !in setOf("error", "failed", "degraded", "unavailable", "down")
        return ComponentHealthSnapshot(
            state = state,
            healthy = if (obj.has("healthy") && !obj.isNull("healthy")) obj.optBoolean("healthy", defaultHealthy) else defaultHealthy,
            count = if (obj.has("count") && !obj.isNull("count")) obj.optInt("count", defaultCount) else defaultCount,
            detail = if (obj.isNull("detail")) "" else obj.optString("detail", ""),
        )
    }

    private fun parseStringArray(arr: JSONArray?): List<String> {
        if (arr == null || arr.length() == 0) return emptyList()
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val item = arr.optString(i, "").trim()
                if (item.isNotEmpty()) add(item)
            }
        }
    }

    private fun parseWireKv(line: String): Map<String, String> {
        if (line.isBlank()) return emptyMap()
        val out = LinkedHashMap<String, String>()
        line.split(' ').forEach { tok ->
            val eq = tok.indexOf('=')
            if (eq > 0) out[tok.substring(0, eq)] = tok.substring(eq + 1)
        }
        return out
    }

    private fun extractError(body: String, fallback: String): Pair<String, String> = runCatching {
        val root = JSONObject(body)
        val errObj = root.optJSONObject("error")
        if (errObj != null) {
            errObj.optString("code", "") to errObj.optString("message", fallback).ifBlank { fallback }
        } else {
            "" to body.trim().ifBlank { fallback }
        }
    }.getOrDefault("" to body.trim().ifBlank { fallback })
}
