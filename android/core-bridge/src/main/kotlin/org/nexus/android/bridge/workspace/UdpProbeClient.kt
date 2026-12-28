package org.nexus.android.bridge.workspace


enum class UdpProbeKind(val wire: String, val label: String) {
    STUN("stun", "STUN"),
    DNS("dns", "DNS"),
    NTP("ntp", "NTP");

    companion object {
        fun fromWire(raw: String?): UdpProbeKind =
            entries.firstOrNull { it.wire == raw?.trim()?.lowercase() } ?: STUN
    }
}

data class UdpProbeResult(
    val ok: Boolean,
    val kind: String,
    val viaSocks5: Boolean = false,
    val rttMs: Long = -1L,
    val attempts: Int = 0,
    val detail: String = "",
    val error: String = "",
)

class UdpProbeClient {
    suspend fun probe(
        kind: UdpProbeKind,
        socks5Listen: String = "",
        target: String = "",
        timeoutMs: Int = 3_000,
        attempts: Int = 2,
    ): UdpProbeResult = workspaceCall({ UdpProbeResult(false, kind.wire, error = it) }) {
        val raw = probe(
            kind.wire.encodeToByteArray(), target.trim().encodeToByteArray(), socks5Listen.trim().encodeToByteArray(),
            timeoutMs.coerceIn(500, 15_000), attempts.coerceIn(1, 5),
        )
        parseProbeResultJson(raw.decodeToString(), fallbackKind = kind.wire)
    }

    companion object {
        fun parseProbeResultJson(
            rawOutput: String,
            fallbackKind: String = "stun",
        ): UdpProbeResult {
            val obj = WorkspaceSyncBridge.extractJsonObject(rawOutput)
                ?: return UdpProbeResult(
                    ok = false,
                    kind = fallbackKind,
                    error = "配置组件返回了无效数据",
                )
            val ok = obj.optBoolean("ok", false)
            val err = obj.optString("error", "")
            return UdpProbeResult(
                ok = ok && err.isEmpty(),
                kind = obj.optString("kind", fallbackKind).ifBlank { fallbackKind },
                viaSocks5 = obj.optBoolean("via_socks5", false),
                rttMs = obj.optLong("rtt_ms", -1L),
                attempts = obj.optInt("attempts", 0),
                detail = obj.optString("detail", ""),
                error = if (!ok && err.isEmpty()) "UDP 探测失败" else err,
            )
        }
    }
}
