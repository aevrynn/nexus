package org.nexus.android.ui

import org.nexus.android.bridge.model.ShareLinkParser
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.ParsedSubscriptionHeaders
import org.nexus.android.bridge.workspace.ProfileReplacement
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceDocument
import java.net.HttpURLConnection
import java.net.URL

/**
 * Safe bounded HTTPS/loopback subscription fetcher with redirect-hop limits,
 * same-origin header scrubbing, and CRLF injection stripping.
 */
internal object SubscriptionHttpFetcher {
    fun fetchPayload(sub: SubscriptionItem): Pair<String, Map<String, List<String>>> {
        val initial = URL(sub.url.trim())
        val initialOrigin = urlOriginKey(initial)
        val initialLoopback = AndroidHostConfig.isLoopbackHost(initial.host.orEmpty())
        var current = initial
        repeat(4) { hop ->
            val currentLoopback = AndroidHostConfig.isLoopbackHost(current.host.orEmpty())
            require(
                isAllowedHopUrl(
                    protocol = current.protocol,
                    currentLoopback = currentLoopback,
                    initialLoopback = initialLoopback,
                ),
            ) {
                "仅允许 HTTPS 订阅链接"
            }
            val sameOrigin = urlOriginKey(current) == initialOrigin
            val conn = (current.openConnection() as HttpURLConnection).apply {
                connectTimeout = 8_000
                readTimeout = 10_000
                instanceFollowRedirects = false
                setRequestProperty("User-Agent", sanitizeHeaderValue(sub.userAgent).ifBlank { "Nexus-Android/1.0" })
                if (sameOrigin) {
                    sanitizeRequestHeaders(sub.requestHeaders).forEach { (k, v) -> setRequestProperty(k, v) }
                }
            }
            try {
                val code = conn.responseCode
                if (code in setOf(301, 302, 303, 307, 308)) {
                    require(hop < 3) { "重定向次数过多" }
                    val loc = conn.getHeaderField("Location")?.trim().orEmpty()
                    require(loc.isNotEmpty()) { "重定向缺少 Location" }
                    current = URL(current, loc)
                } else {
                    require(code in 200..299) { "HTTP $code" }
                    val bytes = conn.inputStream.use { SecretFileIO.readBoundedBytes(it, 2 * 1024 * 1024) }
                    val hdrs = conn.headerFields.filterKeys { it != null }
                    return String(bytes, Charsets.UTF_8) to hdrs
                }
            } finally {
                conn.disconnect()
            }
        }
        error("订阅重定向超限")
    }

    internal fun isAllowedHopUrl(
        protocol: String,
        currentLoopback: Boolean,
        initialLoopback: Boolean,
    ): Boolean = protocol.equals("https", ignoreCase = true) ||
        (protocol.equals("http", ignoreCase = true) && currentLoopback && initialLoopback)

    fun urlOriginKey(url: URL): String {
        val port = if (url.port != -1) url.port else url.defaultPort
        return "${url.protocol.lowercase()}://${url.host.lowercase()}:$port"
    }

    fun sanitizeHeaderValue(raw: String): String =
        raw.replace("\r", "").replace("\n", "").trim()

    fun mergeSubscriptionHeaders(
        subscriptions: List<SubscriptionItem>,
        subId: String,
        parsedHeaders: ParsedSubscriptionHeaders,
        nowMs: Long,
    ): List<SubscriptionItem> = subscriptions.map { s ->
        if (s.id == subId) {
            s.copy(
                name = parsedHeaders.usage.profileTitle.ifBlank { s.name },
                autoUpdateMinutes = if (parsedHeaders.updateIntervalMinutes > 0) parsedHeaders.updateIntervalMinutes else s.autoUpdateMinutes,
                usage = parsedHeaders.usage,
                updatedAtMs = nowMs,
            )
        } else s
    }

    fun applyFallbackRefresh(
        doc: WorkspaceDocument,
        sub: SubscriptionItem,
        payload: String,
        parsedHeaders: ParsedSubscriptionHeaders,
        nowMs: Long,
    ): Pair<WorkspaceDocument?, String> {
        val lines = SecretFileIO.decodeSubscriptionLines(payload)
        val parsedNodes = lines.mapNotNull { ShareLinkParser.parse(it).getOrNull() }
            .mapIndexed { idx, p ->
                WorkspaceDefaults.fromParsedOutbound(
                    id = "${sub.id}_${idx + 1}_${SecretFileIO.sanitizeId(p.tag)}",
                    parsed = p,
                    subscriptionId = sub.id,
                )
            }
        val filtered = ProfileReplacement.filterOutboundsByRegex(parsedNodes, sub.includeRegex, sub.excludeRegex)
        val replaced = ProfileReplacement.replaceSubscriptionOutbounds(doc, sub.id, filtered)
        if (replaced.abortedEmpty) return null to "订阅无有效出站"
        val nextSubs = mergeSubscriptionHeaders(replaced.workspace.subscriptions, sub.id, parsedHeaders, nowMs)
        return replaced.workspace.copy(subscriptions = nextSubs) to "已更新 · 保留 ${replaced.matchedCount} 新增 ${replaced.addedCount}"
    }

    fun sanitizeRequestHeaders(headers: Map<String, String>): Map<String, String> =
        buildMap {
            for ((rawKey, rawVal) in headers) {
                val key = sanitizeHeaderValue(rawKey)
                val value = sanitizeHeaderValue(rawVal)
                if (key.isNotEmpty() && !key.equals("host", ignoreCase = true)) {
                    put(key, value)
                }
            }
        }
}
