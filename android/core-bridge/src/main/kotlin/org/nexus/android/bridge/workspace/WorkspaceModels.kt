package org.nexus.android.bridge.workspace

import org.nexus.android.bridge.model.ParsedOutbound
import java.security.MessageDigest

enum class OutboundKind(val wire: String) {
    PROTOCOL("protocol"),
    CUSTOM_KDL("custom_kdl");
    companion object {
        fun fromWire(raw: String?): OutboundKind = entries.firstOrNull { it.wire == raw?.trim()?.lowercase() } ?: PROTOCOL
    }
}

enum class SubscriptionKind(val wire: String) {
    NODE_LIST("node_list"),
    FULL_CONFIG("full_config");
    companion object {
        fun fromWire(raw: String?): SubscriptionKind = entries.firstOrNull { it.wire == raw?.trim()?.lowercase() } ?: NODE_LIST
    }
}

enum class FullConfigMode(val wire: String) {
    IMPORTED_GRAPH("imported_graph"),
    RAW_KDL("raw_kdl");
    companion object {
        fun fromWire(raw: String?): FullConfigMode = entries.firstOrNull { it.wire == raw?.trim()?.lowercase() } ?: IMPORTED_GRAPH
    }
}

/**
 * Leaf physical outbound dialer (Workspace v2).
 * `detourTarget` strictly references another leaf outbound ID (DAG, cycle-checked).
 */
data class WorkspaceOutbound(
    val id: String,
    val tag: String = WorkspaceTags.makeCollisionFreeTag("ob_", id),
    val name: String = "",
    val subscriptionId: String = "",
    val kind: OutboundKind = OutboundKind.PROTOCOL,
    val node: NodeConfig = NodeConfig(),
    val customKdl: String = "",
    val detourTarget: String = "",
    val detourBroken: Boolean = false,
    val pinned: Boolean = false,
    val sortOrder: Int = 0,
) {
    val displayName: String get() = name.ifBlank { if (id.startsWith("ob_")) "未命名出站" else id }
}

data class GroupFilter(
    val subscriptionId: String = "*",
    val includeRegex: String = "",
    val excludeRegex: String = "",
)

data class GroupProbeConfig(
    val url: String = "https://www.gstatic.com/generate_204",
    val intervalMs: Long = 300_000L,
    val timeoutMs: Long = 5_000L,
    val toleranceMs: Int = 50,
    val concurrency: Int = 8,
    val idleTimeoutMs: Long = 300_000L,
    val expectedStatus: String = "",
)

/**
 * Policy group (1:1 with Core `OutboundSelector`).
 * Canonical root group has `id = "grp_proxy"`, `tag = "proxy"`, `name = "Proxy"`.
 */
data class WorkspaceGroup(
    val id: String,
    val tag: String = if (id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) {
        WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG
    } else {
        WorkspaceTags.makeCollisionFreeTag("grp_", id)
    },
    val name: String = "",
    val sourceName: String = "",
    val mode: String = "selector",
    val subscriptionId: String = "",
    val staticMembers: List<String> = emptyList(),
    val filters: List<GroupFilter> = emptyList(),
    val probe: GroupProbeConfig = GroupProbeConfig(),
    val interruptExistConnections: Boolean = false,
    val selectedTarget: String = "",
    val sortOrder: Int = 0,
) {
    val displayName: String
        get() = when {
            id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID ||
                tag.equals(WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG, ignoreCase = true) ||
                name.trim().equals("Proxy", ignoreCase = true) -> "默认"
            name.isNotBlank() -> name
            id.startsWith("grp_") -> "未命名策略组"
            else -> id
        }
}

data class SubscriptionUsage(
    val uploadBytes: Long = 0L,
    val downloadBytes: Long = 0L,
    val totalBytes: Long = 0L,
    val expireUnixSec: Long = 0L,
    val profileTitle: String = "",
    val webPageUrl: String = "",
    val supportUrl: String = "",
) {
    val hasQuota: Boolean get() = totalBytes > 0L
    val usedBytes: Long get() = uploadBytes.coerceAtLeast(0L) + downloadBytes.coerceAtLeast(0L)
}

data class SubscriptionItem(
    val id: String,
    val name: String = "",
    val kind: SubscriptionKind = SubscriptionKind.NODE_LIST,
    val fullConfigMode: FullConfigMode = FullConfigMode.IMPORTED_GRAPH,
    val defaultDetourTarget: String = "",
    val defaultDetourBroken: Boolean = false,
    val includeRegex: String = "",
    val excludeRegex: String = "",
    val url: String = "",
    val moreUrls: List<String> = emptyList(),
    val enabled: Boolean = true,
    val autoUpdateMinutes: Int = 0,
    val userAgent: String = "",
    val requestHeaders: Map<String, String> = emptyMap(),
    val usage: SubscriptionUsage = SubscriptionUsage(),
    val updatedAtMs: Long = 0L,
) {
    val displayName: String get() = name.ifBlank { if (id.startsWith("sub_")) "未命名订阅" else id }
}

data class RoutingRuleItem(
    val id: String,
    val enabled: Boolean = true,
    val locked: Boolean = false,
    val scope: String = "both",
    val target: String = WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID,
    val targetMissing: Boolean = false,
    val invert: Boolean = false,
    val domains: List<String> = emptyList(),
    val ips: List<String> = emptyList(),
    val ruleSets: List<String> = emptyList(),
    val ports: List<String> = emptyList(),
    val sourceIps: List<String> = emptyList(),
    val sourcePorts: List<String> = emptyList(),
    val networks: List<String> = emptyList(),
    val protocols: List<String> = emptyList(),
    val desktopProcess: List<String> = emptyList(),
    val androidPackages: List<String> = emptyList(),
    val tlsFragment: Boolean = false,
    val predicateGroupsJson: String = "",
    val orBranchesJson: String = "",
)

data class RoutingSchemeItem(
    val id: String,
    val name: String,
    val sourceSubscriptionId: String = "",
    val domainStrategy: String = "as-is",
    val defaultTarget: String = WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID,
    val rules: List<RoutingRuleItem> = emptyList(),
)

data class DnsServerEntry(
    val tag: String = "",
    val address: String = "",
    val detourTarget: String = "",
    val domains: List<String> = emptyList(),
    val ruleSets: List<String> = emptyList(),
)

data class SimpleDnsConfig(
    val bootstrapDns: String = "223.5.5.5",
    val directDns: List<String> = listOf("local", "223.5.5.5"),
    val remoteDns: List<String> = listOf("https://1.1.1.1/dns-query"),
    val remoteDetourTarget: String = WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID,
    val customServers: List<DnsServerEntry> = emptyList(),
    val fakeIpEnabled: Boolean = false,
    val fakeIpV4Pool: String = "198.18.0.0/16",
    val fakeIpV6Pool: String = "2001:2::/48",
    val blockAaaa: Boolean = false,
    val blockSvcbHttps: Boolean = false,
    val serveStaleSeconds: Int = 0,
    val useSystemHosts: Boolean = false,
    val hosts: Map<String, String> = emptyMap(),
    val strategy: String = "prefer_ipv4",
)

data class DnsConfig(
    val mode: String = "simple",
    val simple: SimpleDnsConfig = SimpleDnsConfig(),
    val rawKdl: String = "",
)

data class RuleSetAsset(
    val tag: String,
    val sourceType: String = "local",
    val format: String = "nxmm",
    val path: String = "",
    val url: String = "",
    val sha256: String = "",
    val httpClient: String = "",
    val sourceSubscriptionId: String = "",
    val updateIntervalMs: Long = 3_600_000L,
)

data class WorkspaceHttpClient(
    val tag: String,
    val detourTarget: String = "direct",
    val domainResolver: String = "",
    val caFile: String = "",
    val sourceSubscriptionId: String = "",
)

data class RawConfigItem(
    val id: String,
    val name: String = "",
    val subscriptionId: String = "",
    val untrusted: Boolean = false,
    val overrideDns: Boolean = false,
    val kdl: String = "",
) {
    val displayName: String get() = name.ifBlank { if (id.startsWith("raw_") || id.startsWith("rc_")) "未命名配置" else id }
}

data class WorkspaceDocument(
    val schemaVersion: Int = SCHEMA_VERSION,
    val revision: Long = 1L,
    val updatedAtMs: Long = 0L,
    val activeConfigMode: String = CONFIG_MODE_WORKSPACE,
    val activeRoutingSchemeId: String = WorkspaceDefaults.DEFAULT_ROUTING_SCHEME_ID,
    val outbounds: List<WorkspaceOutbound> = emptyList(),
    val groups: List<WorkspaceGroup> = listOf(WorkspaceDefaults.canonicalProxyGroup()),
    val subscriptions: List<SubscriptionItem> = emptyList(),
    val routingSchemes: List<RoutingSchemeItem> = WorkspaceDefaults.defaultRoutingSchemes(),
    val dns: DnsConfig = DnsConfig(),
    val ruleSets: List<RuleSetAsset> = emptyList(),
    val httpClients: List<WorkspaceHttpClient> = emptyList(),
    val defaultHttpClient: String = "",
    val rawConfigs: List<RawConfigItem> = emptyList(),
) {
    val activeRawConfigId: String?
        get() = activeConfigMode.takeIf { it.startsWith(RAW_CONFIG_MODE_PREFIX) }
            ?.removePrefix(RAW_CONFIG_MODE_PREFIX)
            ?.takeIf { it.isNotBlank() }

    val isRawConfigActive: Boolean get() = activeRawConfig() != null

    fun activeRawConfig(): RawConfigItem? {
        val rawId = activeRawConfigId ?: return null
        return rawConfigs.firstOrNull { it.id == rawId }
    }

    fun canonicalProxyGroup(): WorkspaceGroup =
        groups.firstOrNull { it.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID }
            ?: groups.firstOrNull()
            ?: WorkspaceDefaults.canonicalProxyGroup()

    fun activeRoutingScheme(): RoutingSchemeItem =
        routingSchemes.firstOrNull { it.id == activeRoutingSchemeId }
            ?: routingSchemes.firstOrNull()
            ?: WorkspaceDefaults.defaultRoutingSchemes().first()

    fun resolveTargetName(targetRef: String): String {
        val norm = WorkspaceTags.normalizeTargetRef(targetRef)
        return when (norm) {
            "", "direct" -> "直连"
            "block" -> "拦截"
            else -> groups.firstOrNull { it.id == norm || it.tag == norm }?.displayName
                ?: outbounds.firstOrNull { it.id == norm || it.tag == norm }?.displayName
                ?: when {
                    norm.startsWith("ob_") -> "未命名出站"
                    norm.startsWith("grp_") -> "未命名策略组"
                    else -> norm
                }
        }
    }

    fun hasDetourCycle(outboundId: String, candidateDetourId: String): Boolean {
        if (candidateDetourId.isBlank()) return false
        if (candidateDetourId == outboundId) return true
        val byId = outbounds.associateBy { it.id }
        val visited = hashSetOf(outboundId)
        var cur: String? = candidateDetourId
        while (!cur.isNullOrBlank()) {
            if (!visited.add(cur)) return true
            cur = byId[cur]?.detourTarget?.takeIf { it.isNotBlank() }
        }
        return false
    }

    companion object {
        const val SCHEMA_VERSION = 2
        const val CONFIG_MODE_WORKSPACE = "workspace"
        const val RAW_CONFIG_MODE_PREFIX = "raw_config:"

        fun rawConfigMode(rawConfigId: String): String = "$RAW_CONFIG_MODE_PREFIX$rawConfigId"
    }
}

object WorkspaceTags {
    fun isCleanTag(tag: String): Boolean =
        tag.isNotEmpty() && tag.length <= 64 && tag.all { it in 'A'..'Z' || it in 'a'..'z' || it in '0'..'9' || it == '-' || it == '_' }

    /**
     * Collision-free immutable tag matching Core `src/provider/workspace_detail.cppm`:
     * `<prefix>` + `slug(id, 44)` + `_` + `sha256(id)[:8]`
     */
    fun makeCollisionFreeTag(prefix: String, id: String): String {
        val sb = StringBuilder(minOf(id.length, 44))
        for (ch in id) {
            if (sb.length >= 44) break
            val c = ch.code
            val isAlnum = c in 'A'.code..'Z'.code || c in 'a'.code..'z'.code || c in '0'.code..'9'.code
            if (isAlnum || ch == '-' || ch == '_') {
                sb.append(ch)
            } else if ((ch == ' ' || ch == '.' || ch == '+' || ch == '/') && sb.isNotEmpty() && sb[sb.length - 1] != '-') {
                sb.append('-')
            }
        }
        val slug = sb.toString().trim('-').ifEmpty { "item" }
        return "$prefix${slug}_${sha256Hex8(id)}"
    }

    fun sha256Hex8(input: String): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(input.toByteArray(Charsets.UTF_8))
        val hex = StringBuilder(8)
        for (i in 0 until 4) {
            val b = digest[i].toInt() and 0xFF
            hex.append(HEX_CHARS[b ushr 4])
            hex.append(HEX_CHARS[b and 0x0F])
        }
        return hex.toString()
    }

    fun normalizeTargetRef(raw: String): String {
        val trimmed = raw.trim()
        return when (trimmed.lowercase()) {
            "direct" -> "direct"
            "block", "reject" -> "block"
            "proxy" -> WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID
            else -> trimmed
        }
    }

    private val HEX_CHARS = "0123456789abcdef".toCharArray()
}

object WorkspaceDefaults {
    const val CANONICAL_PROXY_GROUP_ID = "grp_proxy"
    const val CANONICAL_PROXY_GROUP_TAG = "proxy"
    const val DEFAULT_ROUTING_SCHEME_ID = "rs_default"
    const val DEFAULT_DIRECT_OUTBOUND_ID = "ob_default_direct"

    fun canonicalProxyGroup(selectedTarget: String = ""): WorkspaceGroup = WorkspaceGroup(
        id = CANONICAL_PROXY_GROUP_ID,
        tag = CANONICAL_PROXY_GROUP_TAG,
        name = "Proxy",
        mode = "selector",
        filters = listOf(GroupFilter(subscriptionId = "*")),
        selectedTarget = selectedTarget,
        sortOrder = 0,
    )

    fun defaultRoutingSchemes(): List<RoutingSchemeItem> = listOf(
        RoutingSchemeItem(
            id = DEFAULT_ROUTING_SCHEME_ID,
            name = "默认分流",
            domainStrategy = "as-is",
            defaultTarget = CANONICAL_PROXY_GROUP_ID,
            rules = listOf(
                RoutingRuleItem(
                    id = "private-lan",
                    enabled = true,
                    locked = true,
                    scope = "both",
                    target = "direct",
                    ips = listOf("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"),
                ),
            ),
        ),
    )

    fun fromParsedOutbound(
        id: String,
        parsed: ParsedOutbound,
        subscriptionId: String = "",
        sortOrder: Int = 0,
    ): WorkspaceOutbound = WorkspaceOutbound(
        id = id,
        tag = WorkspaceTags.makeCollisionFreeTag("ob_", id),
        name = parsed.tag.ifBlank { parsed.host.ifBlank { id } },
        subscriptionId = subscriptionId,
        kind = OutboundKind.PROTOCOL,
        node = NodeConfig(
            protocol = parsed.scheme.kdlType,
            server = parsed.host,
            port = parsed.port,
            username = parsed.username,
            password = parsed.secret,
            method = parsed.method,
            flow = parsed.flow,
            encryption = parsed.vlessEncryption,
            packetEncoding = if (parsed.scheme.kdlType == "shadowsocks" && parsed.udp) "v2" else "",
            tls = NodeTlsConfig(
                enabled = parsed.tlsEnabled && parsed.scheme.kdlType != "tor" && (
                    parsed.sni.isNotEmpty() || parsed.realityPublicKey.isNotEmpty() ||
                        parsed.scheme.kdlType in setOf(
                            "vless", "trojan", "anytls", "hysteria2", "tuic", "naive", "http-connect", "shadowtls",
                        )
                    ),
                sni = parsed.sni,
                fingerprint = parsed.fingerprint,
                certSha256 = listOfNotNull(parsed.certificateSha256.takeIf { it.isNotEmpty() }),
                realityPublicKey = parsed.realityPublicKey,
                realityShortId = parsed.realityShortId,
                realityMldsa65Verify = parsed.realityMldsa65Verify,
            ),
            transport = NodeTransportConfig(
                type = NodeTransportConfig.normalizeType(parsed.transport),
                host = parsed.hostHeader,
                path = parsed.path,
                serviceName = if (parsed.transport == "grpc") parsed.path else "",
                authority = if (parsed.transport == "grpc") parsed.hostHeader else "",
                xhttpMode = parsed.xhttpMode,
            ),
            extra = NodeExtraConfig(
                hy2Ports = parsed.hy2Ports,
                hy2HopIntervalMs = parsed.hy2HopIntervalMs,
                hy2UpMbps = parsed.hy2UpMbps,
                hy2DownMbps = parsed.hy2DownMbps,
                hy2SalamanderPassword = if (parsed.obfs.equals("salamander", ignoreCase = true)) {
                    parsed.obfsPassword
                } else {
                    ""
                },
                tuicCongestionControl = parsed.congestionControl,
                tuicUdpOverStream = parsed.udpRelayMode.equals("quic", ignoreCase = true),
                naiveProtocol = parsed.protocolName,
                naivePadding = if (parsed.scheme.kdlType == "naive") parsed.padding else true,
                httpVersion = if (parsed.scheme.kdlType == "http-connect") parsed.httpVersion else "",
                httpUdp = if (parsed.scheme.kdlType == "http-connect") parsed.udp else false,
                snellVersion = parsed.snellVersion,
                snellMode = parsed.snellMode,
                snellObfs = parsed.obfs,
                snellObfsHost = parsed.obfsHost,
                snellUserkey = parsed.snellUserkey,
                shadowtlsStrictTls13 = parsed.strictTls13,
                sshHostKeySha256 = if (parsed.scheme.kdlType == "ssh" && parsed.certificateSha256.isNotEmpty()) {
                    listOf(parsed.certificateSha256)
                } else {
                    emptyList()
                },
                sshClientVersion = parsed.sshClientVersion,
            ),
        ),
        sortOrder = sortOrder,
    )
}
