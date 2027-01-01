package org.nexus.android.bridge.ipc

import org.json.JSONObject

data class OutboundMemberSnapshot(
    val name: String,
    val displayName: String = "",
    val state: String,
    val latencyMs: Long,
    val selected: Boolean,
    val overridden: Boolean,
    val protocol: String = "",
    val kind: String = "",
    val breakerOpen: Boolean = false,
) {
    val label: String get() = displayName.ifBlank { name }
}

data class EndpointStatusSnapshot(
    val name: String,
    val displayName: String = "",
    val kind: String = "",
    val state: String = "unknown",
    val detail: String = "",
    val addresses: List<String> = emptyList(),
    val needsLogin: Boolean = false,
    val authUrl: String = "",
) {
    val label: String get() = displayName.ifBlank { name }
    override fun toString(): String =
        "EndpointStatusSnapshot(name=$name, kind=$kind, state=$state, needsLogin=$needsLogin)"
}

data class OutboundGroupSnapshot(
    val tag: String,
    val displayName: String = "",
    val mode: String,
    val active: String,
    val selectedDisplayName: String = "",
    val activeUdp: String = "",
    val selectedUdpDisplayName: String = "",
    val manualOverride: Boolean,
    val members: List<OutboundMemberSnapshot>,
) {
    val label: String get() = displayName.ifBlank { tag }
    val activeLabel: String
        get() = selectedDisplayName.ifBlank {
            members.firstOrNull { it.name == active }?.label ?: active
        }
    val activeUdpLabel: String
        get() = if (activeUdp.isBlank() || activeUdp == active) {
            ""
        } else {
            selectedUdpDisplayName.ifBlank {
                members.firstOrNull { it.name == activeUdp }?.label ?: activeUdp
            }
        }
}

data class LiveModeSnapshot(
    val mode: String = "rule",
    val outbound: String = "",
    val outboundDisplayName: String = "",
) {
    val outboundLabel: String get() = outboundDisplayName.ifBlank { outbound }
}

data class ActiveConnectionSnapshot(
    val id: Long,
    val listener: Int,
    val protocol: String,
    val path: String,
    val destinationPort: Int,
    val uploadBytes: Long,
    val downloadBytes: Long,
    val inbound: String = "",
    val source: String = "",
    val target: String = "",
    val outbound: String = "",
    val outboundDisplayName: String = "",
    val routeMode: String = "",
    val routeRule: String = "",
    val processPath: String = "",
    val durationMs: Long = 0L,
    val canClose: Boolean = false,
) {
    val outboundLabel: String
        get() = normalizeOutboundLabel(outboundDisplayName, outbound.ifEmpty { path })
}

internal fun normalizeOutboundLabel(displayName: String, raw: String): String {
    val cleanDisplay = displayName.trim()
    if (cleanDisplay.isNotEmpty()) {
        return when (cleanDisplay.lowercase()) {
            "proxy", "grp_proxy" -> "默认"
            else -> cleanDisplay
        }
    }
    val cleanRaw = raw.trim()
    return when (cleanRaw.lowercase()) {
        "proxy", "grp_proxy" -> "默认"
        else -> cleanRaw.removePrefix("ob_").removePrefix("grp_").ifBlank { cleanRaw }
    }
}

data class LogRingEntry(
    val seq: Long,
    val level: String,
    val domain: String,
    val eventCode: Int,
    val message: String,
)

data class LogsSnapshot(
    val latestSeq: Long = 0L,
    val evicted: Long = 0L,
    val entries: List<LogRingEntry> = emptyList(),
)

object OutboundJsonParser {
    private fun parseConnectionObject(c: JSONObject): ActiveConnectionSnapshot = ActiveConnectionSnapshot(
        id = c.optString("id").toLongOrNull() ?: c.optLong("id", 0L),
        listener = c.optInt("listener", 0),
        protocol = c.optString("protocol", "unknown"),
        path = c.optString("path", "direct"),
        destinationPort = c.optInt("destination_port", 0),
        uploadBytes = c.optString("upload_bytes").toLongOrNull() ?: c.optLong("upload_bytes", 0L),
        downloadBytes = c.optString("download_bytes").toLongOrNull() ?: c.optLong("download_bytes", 0L),
        inbound = c.optString("inbound", ""),
        source = c.optString("source", ""),
        target = c.optString("target", ""),
        outbound = c.optString("outbound", ""),
        outboundDisplayName = c.optString("outbound_display_name", ""),
        routeMode = c.optString("route_mode", ""),
        routeRule = c.optString("route_rule", ""),
        processPath = c.optString("process_path", ""),
        durationMs = c.optString("duration_ms").toLongOrNull() ?: c.optLong("duration_ms", 0L),
        canClose = c.optBoolean("can_close", false),
    )

    fun parseConnections(jsonText: String): List<ActiveConnectionSnapshot> = runCatching {
        val root = JSONObject(jsonText)
        val arr = root.optJSONArray("connections") ?: return@runCatching emptyList()
        buildList {
            for (i in 0 until arr.length()) {
                val c = arr.optJSONObject(i) ?: continue
                add(parseConnectionObject(c))
            }
        }
    }.getOrDefault(emptyList())

    fun parseConnectionDetail(jsonText: String): ActiveConnectionSnapshot? = runCatching {
        val obj = JSONObject(jsonText)
        val parsed = parseConnectionObject(obj)
        if (parsed.id > 0L) parsed else null
    }.getOrNull()

    fun parseMode(jsonText: String): LiveModeSnapshot? = runCatching {
        val root = JSONObject(jsonText)
        LiveModeSnapshot(
            mode = root.optString("mode", "rule").ifBlank { "rule" },
            outbound = root.optString("outbound", ""),
            outboundDisplayName = root.optString("outbound_display_name", ""),
        )
    }.getOrNull()

    fun parseLogs(jsonText: String): LogsSnapshot? = runCatching {
        val root = JSONObject(jsonText)
        val latest = root.optString("latest_seq").toLongOrNull() ?: root.optLong("latest_seq", 0L)
        val evicted = root.optString("evicted").toLongOrNull() ?: root.optLong("evicted", 0L)
        val arr = root.getJSONArray("entries")
        val entries = buildList {
            for (i in 0 until arr.length()) {
                val e = arr.optJSONObject(i) ?: continue
                add(
                    LogRingEntry(
                        seq = e.optString("seq").toLongOrNull() ?: e.optLong("seq", 0L),
                        level = e.optString("level", "info"),
                        domain = e.optString("domain", "core"),
                        eventCode = e.optInt("event", 0),
                        message = e.optString("message", ""),
                    ),
                )
            }
        }
        LogsSnapshot(latestSeq = latest, evicted = evicted, entries = entries)
    }.getOrNull()

    fun parseGroups(jsonText: String): List<OutboundGroupSnapshot>? = runCatching {
        val root = JSONObject(jsonText)
        val arr = root.getJSONArray("groups")
        buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val tag = obj.optString("name").ifEmpty { obj.optString("tag") }
                if (tag.isEmpty()) continue
                val displayName = obj.optString("display_name", "")
                val mode = obj.optString("mode")
                val active = obj.optString("selected").ifEmpty { obj.optString("active") }
                val selectedDisplayName = obj.optString("selected_display_name", "")
                val activeUdp = obj.optString("selected_udp", "")
                val selectedUdpDisplayName = obj.optString("selected_udp_display_name", "")
                val manualOverride = obj.optBoolean("override", false)
                val memArr = obj.optJSONArray("members")
                val members = buildList {
                    if (memArr != null) {
                        for (j in 0 until memArr.length()) {
                            val m = memArr.optJSONObject(j) ?: continue
                            val name = m.optString("name")
                            if (name.isEmpty()) continue
                            val isSelected = active.isNotEmpty() && name == active
                            add(
                                OutboundMemberSnapshot(
                                    name = name,
                                    displayName = m.optString("display_name", ""),
                                    state = m.optString("state", "unknown"),
                                    latencyMs = m.optLong("latency_ms", -1L),
                                    selected = isSelected,
                                    overridden = isSelected && manualOverride,
                                    protocol = m.optString("type").ifEmpty { m.optString("protocol") },
                                    kind = m.optString("kind", ""),
                                    breakerOpen = m.optBoolean("breaker_open", false),
                                ),
                            )
                        }
                    }
                }
                add(
                    OutboundGroupSnapshot(
                        tag = tag,
                        displayName = displayName,
                        mode = mode,
                        active = active,
                        selectedDisplayName = selectedDisplayName,
                        activeUdp = activeUdp,
                        selectedUdpDisplayName = selectedUdpDisplayName,
                        manualOverride = manualOverride,
                        members = members,
                    ),
                )
            }
        }
    }.getOrNull()

    fun parseEndpoints(jsonText: String): List<EndpointStatusSnapshot> = runCatching {
        val root = JSONObject(jsonText)
        val arr = root.optJSONArray("endpoints") ?: return@runCatching emptyList()
        buildList {
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                val name = obj.optString("name").ifEmpty { obj.optString("tag") }
                if (name.isEmpty()) continue
                val addrsArr = obj.optJSONArray("addresses")
                val addrs = buildList {
                    if (addrsArr != null) {
                        for (j in 0 until addrsArr.length()) {
                            val a = addrsArr.optString(j).trim()
                            if (a.isNotEmpty()) add(a)
                        }
                    }
                }
                add(
                    EndpointStatusSnapshot(
                        name = name,
                        displayName = obj.optString("display_name", ""),
                        kind = obj.optString("kind").ifEmpty { obj.optString("type") },
                        state = obj.optString("state", "unknown"),
                        detail = obj.optString("detail").ifEmpty { obj.optString("last_error") },
                        addresses = addrs,
                        needsLogin = obj.optBoolean("needs_login") || obj.optString("state") == "needs_login",
                        authUrl = obj.optString("auth_url", ""),
                    ),
                )
            }
        }
    }.getOrDefault(emptyList())
}
