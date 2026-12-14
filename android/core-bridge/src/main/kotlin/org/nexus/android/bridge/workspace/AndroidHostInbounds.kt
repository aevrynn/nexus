package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject
import org.nexus.android.bridge.model.EndpointParser

data class HostInboundConfig(
    val tag: String = "",
    val type: String,
    val enabled: Boolean = true,
    val listen: String = "",
    val allowLan: Boolean = false,
    val username: String = "",
    val password: String = "",
    val interfaceName: String = "",
    val deviceMode: String = "",
    val mtu: Int = 1500,
    val inet4Address: String = "",
    val inet6Address: String = "",
    val autoRoute: Boolean = false,
    val strictRoute: Boolean = false,
    val routeExcludePrivate: Boolean = true,
    val routeExclude: List<String> = emptyList(),
    val udpMapping: String = "",
    val udpFiltering: String = "",
)

internal object AndroidHostInbounds {
    private val VALID_UDP_NAT_BEHAVIORS = setOf(
        "",
        "endpoint-independent",
        "address-dependent",
        "address-port-dependent",
    )
    fun isIpv6Loopback(rawHost: String): Boolean {
        val bytes = EndpointParser.parseIpv6Bytes(rawHost) ?: return false
        for (i in 0 until 15) if (bytes[i].toInt() != 0) return false
        return bytes[15].toInt() == 1
    }

    fun isLoopbackHost(rawHost: String): Boolean {
        val trimmed = rawHost.trim().lowercase()
        val host = if (trimmed.startsWith('[') && trimmed.endsWith(']') && trimmed.length >= 2) {
            trimmed.substring(1, trimmed.length - 1)
        } else {
            trimmed
        }
        if (host.isEmpty()) return false
        if (host == "localhost") return true
        if (host.contains(':')) return isIpv6Loopback(host)
        val parts = host.split('.')
        if (parts.size != 4) return false
        val octets = parts.map { p ->
            if (p.isEmpty() || p.length > 3 || !p.all { it in '0'..'9' }) return false
            val v = p.toIntOrNull() ?: return false
            if (v !in 0..255) return false
            v
        }
        return octets[0] == 127
    }

    private const val TAG_TUN = "tun-in"
    private const val TAG_MIXED = "local-mixed"
    private const val TAG_HTTP = "local-http"
    private const val TAG_SOCKS = "local-socks"
    private val MANAGED_PROXY_TAGS = setOf(TAG_MIXED, TAG_HTTP, TAG_SOCKS)

    private fun isValidPort(raw: String): Boolean {
        if (raw.isEmpty() || raw.length > 5 || raw[0] == '0' || !raw.all { it in '0'..'9' }) return false
        val port = raw.toIntOrNull() ?: return false
        return port in 1..65535
    }

    fun isLoopbackListen(listen: String): Boolean {
        val trimmed = listen.trim()
        if (trimmed.isEmpty()) return false
        if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close <= 1 || close + 1 >= trimmed.length || trimmed[close + 1] != ':') return false
            if (!isValidPort(trimmed.substring(close + 2))) return false
            val host = trimmed.substring(1, close)
            if (host.contains('[') || host.contains(']')) return false
            return isIpv6Loopback(host)
        }
        val colon = trimmed.lastIndexOf(':')
        if (colon <= 0 || trimmed.indexOf(':') != colon) return false
        if (!isValidPort(trimmed.substring(colon + 1))) return false
        val host = trimmed.substring(0, colon)
        if (host.contains('[') || host.contains(']')) return false
        return isLoopbackHost(host)
    }

    fun isLanExposed(tag: String, listen: String, allowLan: Boolean): Boolean =
        allowLan || tag == "lan-in" || !isLoopbackListen(listen)

    fun clearStaleInboundsOnEdit(prev: AndroidHostConfig, next: AndroidHostConfig): AndroidHostConfig {
        if (next.inbounds.isEmpty() || next.inbounds != prev.inbounds) return next
        val pa = prev.android
        val na = next.android
        val runModeChanged = pa.runMode != na.runMode
        val tunMtuChanged = pa.tunMtu != na.tunMtu
        val tunPolicyChanged = pa.udpMapping != na.udpMapping ||
            pa.udpFiltering != na.udpFiltering ||
            pa.routeExcludeCidrs != na.routeExcludeCidrs
        val mixedChanged = pa.enableLocalProxy != na.enableLocalProxy || pa.localListen != na.localListen
        val httpChanged = pa.enableHttp != na.enableHttp || pa.httpListen != na.httpListen
        val socksChanged = pa.enableSocks != na.enableSocks || pa.socksListen != na.socksListen
        val allowLanChanged = pa.allowLan != na.allowLan
        if (!runModeChanged && !tunMtuChanged && !tunPolicyChanged && !mixedChanged && !httpChanged && !socksChanged && !allowLanChanged) {
            return next
        }

        val updated = next.inbounds.toMutableList()
        val hasExplicitAuthLan = prev.inbounds.any { inb ->
            !inb.type.equals("tun", ignoreCase = true) &&
                isLanExposed(inb.tag, inb.listen, inb.allowLan) &&
                (inb.username.isNotEmpty() || inb.password.isNotEmpty())
        }
        val newProxyAllowLan = na.allowLan && (allowLanChanged || !hasExplicitAuthLan)

        if (runModeChanged || tunMtuChanged || tunPolicyChanged) {
            val tunIndices = updated.indices.filter { updated[it].type.equals("tun", ignoreCase = true) }
            val clampedMtu = na.tunMtu.coerceIn(1280, 9000)
            val normUdpMap = na.udpMapping.trim().lowercase().takeIf { it in VALID_UDP_NAT_BEHAVIORS && it.isNotEmpty() } ?: "address-port-dependent"
            val normUdpFlt = na.udpFiltering.trim().lowercase().takeIf { it in VALID_UDP_NAT_BEHAVIORS }.orEmpty()
            if (tunIndices.isNotEmpty()) {
                for (idx in tunIndices) {
                    var cur = updated[idx]
                    if (tunMtuChanged) cur = cur.copy(mtu = clampedMtu)
                    if (runModeChanged) cur = cur.copy(enabled = na.runMode == AndroidRunMode.VPN)
                    if (tunPolicyChanged) cur = cur.copy(udpMapping = normUdpMap, udpFiltering = normUdpFlt, routeExclude = na.routeExcludeCidrs)
                    updated[idx] = cur
                }
            } else if (na.runMode == AndroidRunMode.VPN) {
                updated.add(
                    0,
                    HostInboundConfig(
                        tag = TAG_TUN,
                        type = "tun",
                        enabled = true,
                        mtu = clampedMtu,
                        routeExclude = na.routeExcludeCidrs,
                        udpMapping = normUdpMap,
                        udpFiltering = normUdpFlt,
                    ),
                )
            }
        }

        fun reconcileManagedProxy(tag: String, type: String, enabled: Boolean, listen: String, defaultListen: String) {
            val idx = updated.indexOfFirst { it.tag == tag }
            val effectiveListen = listen.trim().ifBlank { if (idx >= 0) updated[idx].listen.ifBlank { defaultListen } else defaultListen }
            if (idx >= 0) {
                val cur = updated[idx]
                updated[idx] = cur.copy(enabled = enabled, listen = effectiveListen)
            } else if (enabled && effectiveListen.isNotBlank()) {
                val existingAuth = updated.firstOrNull { it.tag in MANAGED_PROXY_TAGS && (it.username.isNotEmpty() || it.password.isNotEmpty()) }
                updated.add(
                    HostInboundConfig(
                        tag = tag,
                        type = type,
                        enabled = true,
                        listen = effectiveListen,
                        allowLan = newProxyAllowLan,
                        username = existingAuth?.username.orEmpty(),
                        password = existingAuth?.password.orEmpty(),
                    ),
                )
            }
        }

        if (mixedChanged) reconcileManagedProxy(TAG_MIXED, "mixed", na.enableLocalProxy, na.localListen, "127.0.0.1:10808")
        if (httpChanged) reconcileManagedProxy(TAG_HTTP, "http", na.enableHttp, na.httpListen, "")
        if (socksChanged) reconcileManagedProxy(TAG_SOCKS, "socks5", na.enableSocks, na.socksListen, "")

        if (allowLanChanged) {
            for (idx in updated.indices) {
                val cur = updated[idx]
                if (cur.tag !in MANAGED_PROXY_TAGS) continue
                updated[idx] = cur.copy(allowLan = na.allowLan)
            }
        }

        if ((runModeChanged || mixedChanged || httpChanged || socksChanged) &&
            na.runMode == AndroidRunMode.PROXY_ONLY &&
            updated.none { it.enabled }
        ) {
            reconcileManagedProxy(TAG_MIXED, "mixed", true, na.localListen, "127.0.0.1:10808")
        }

        return next.copy(inbounds = updated)
    }

    fun selectActiveInboundTag(android: AndroidHostSection, explicitInbounds: List<HostInboundConfig>): String {
        if (explicitInbounds.isNotEmpty()) {
            val enabled = explicitInbounds.mapIndexedNotNull { idx, inb ->
                if (!inb.enabled) return@mapIndexedNotNull null
                val tp = inb.type.trim().lowercase().let { if (it == "socks") "socks5" else it }
                val tag = inb.tag.ifEmpty { "$tp-in-$idx" }
                tp to tag
            }
            if (enabled.isNotEmpty()) {
                if (android.runMode == AndroidRunMode.VPN) {
                    enabled.firstOrNull { it.first == "tun" }?.let { return it.second }
                }
                return enabled.first().second
            }
        }
        return AndroidHostConfig.selectActiveInboundTag(android)
    }

    fun toJsonArray(
        android: AndroidHostSection,
        explicitInbounds: List<HostInboundConfig> = emptyList(),
        includeAuthPassword: Boolean,
    ): JSONArray {
        val arr = JSONArray()
        if (explicitInbounds.isNotEmpty()) {
            explicitInbounds.forEach { arr.put(encodeInbound(it, includeAuthPassword)) }
            return arr
        }
        if (android.runMode == AndroidRunMode.VPN) {
            val normUdpMap = android.udpMapping.trim().lowercase().takeIf { it in VALID_UDP_NAT_BEHAVIORS && it.isNotEmpty() } ?: "address-port-dependent"
            val normUdpFlt = android.udpFiltering.trim().lowercase().takeIf { it in VALID_UDP_NAT_BEHAVIORS }.orEmpty()
            arr.put(
                JSONObject().apply {
                    put("tag", "tun-in")
                    put("type", "tun")
                    put("enabled", true)
                    put("mtu", android.tunMtu.coerceIn(1280, 9000))
                    if (android.routeExcludeCidrs.isNotEmpty()) {
                        put("route_exclude", WorkspaceJsonCodec.toJsonStringArray(android.routeExcludeCidrs))
                    }
                    put("udp_mapping", normUdpMap)
                    if (normUdpFlt.isNotEmpty()) put("udp_filtering", normUdpFlt)
                },
            )
        }
        val anyLocal = android.enableLocalProxy || android.enableHttp || android.enableSocks
        if (android.enableLocalProxy || (android.runMode == AndroidRunMode.PROXY_ONLY && !anyLocal)) {
            val listen = android.localListen.ifBlank { "127.0.0.1:10808" }
            arr.put(buildProxyInbound("local-mixed", "mixed", listen, android))
        }
        if (android.enableHttp && android.httpListen.isNotBlank()) {
            arr.put(buildProxyInbound("local-http", "http", android.httpListen, android))
        }
        if (android.enableSocks && android.socksListen.isNotBlank()) {
            arr.put(buildProxyInbound("local-socks", "socks5", android.socksListen, android))
        }
        return arr
    }

    fun encodeInbound(inbound: HostInboundConfig, includeAuthPassword: Boolean): JSONObject = JSONObject().apply {
        if (inbound.tag.isNotEmpty()) put("tag", inbound.tag)
        put("type", inbound.type)
        put("enabled", inbound.enabled)
        if (inbound.type.equals("tun", ignoreCase = true)) {
            if (inbound.interfaceName.isNotEmpty()) put("interface_name", inbound.interfaceName)
            if (inbound.deviceMode.isNotEmpty()) put("device_mode", inbound.deviceMode)
            put("mtu", inbound.mtu)
            if (inbound.inet4Address.isNotEmpty()) put("inet4_address", inbound.inet4Address)
            if (inbound.inet6Address.isNotEmpty()) put("inet6_address", inbound.inet6Address)
            put("auto_route", inbound.autoRoute)
            put("strict_route", inbound.strictRoute)
            put("route_exclude_private", inbound.routeExcludePrivate)
            if (inbound.routeExclude.isNotEmpty()) {
                put("route_exclude", WorkspaceJsonCodec.toJsonStringArray(inbound.routeExclude))
            }
            if (inbound.udpMapping.isNotEmpty()) put("udp_mapping", inbound.udpMapping)
            if (inbound.udpFiltering.isNotEmpty()) put("udp_filtering", inbound.udpFiltering)
        } else {
            if (inbound.listen.isNotEmpty()) put("listen", inbound.listen)
            put("allow_lan", inbound.allowLan)
            if (inbound.username.isNotEmpty()) put("username", inbound.username)
            if (includeAuthPassword && inbound.password.isNotEmpty()) put("password", inbound.password)
        }
    }

    fun decodeInbounds(arr: JSONArray): List<HostInboundConfig> = buildList(arr.length()) {
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i)
                ?: throw IllegalArgumentException("host.json inbound at index $i must be a JSON object")
            val type = obj.optString("type", "").trim()
            require(type.isNotEmpty()) { "host.json inbound at index $i missing required type" }
            val mtu = if (obj.has("mtu") && !obj.isNull("mtu")) {
                val rawMtu = obj.opt("mtu")
                val parsed = when (rawMtu) {
                    is Int -> rawMtu
                    is Long -> if (rawMtu in Int.MIN_VALUE..Int.MAX_VALUE) rawMtu.toInt() else -1
                    else -> throw IllegalArgumentException("host.json inbound mtu must be an integer")
                }
                require(parsed in 0..65535) { "host.json inbound mtu out of range (0..65535): $parsed" }
                parsed
            } else {
                1500
            }
            val udpMapping = if (obj.has("udp_mapping") && !obj.isNull("udp_mapping")) {
                val raw = obj.opt("udp_mapping")
                require(raw is String) { "host.json inbound udp_mapping must be string" }
                val norm = raw.trim().lowercase()
                require(norm in VALID_UDP_NAT_BEHAVIORS) { "host.json inbound udp_mapping invalid: $raw" }
                norm
            } else {
                ""
            }
            val udpFiltering = if (obj.has("udp_filtering") && !obj.isNull("udp_filtering")) {
                val raw = obj.opt("udp_filtering")
                require(raw is String) { "host.json inbound udp_filtering must be string" }
                val norm = raw.trim().lowercase()
                require(norm in VALID_UDP_NAT_BEHAVIORS) { "host.json inbound udp_filtering invalid: $raw" }
                norm
            } else {
                ""
            }
            add(
                HostInboundConfig(
                    tag = obj.optString("tag", ""),
                    type = type,
                    enabled = obj.optBoolean("enabled", true),
                    listen = obj.optString("listen", ""),
                    allowLan = obj.optBoolean("allow_lan", false),
                    username = obj.optString("username", ""),
                    password = obj.optString("password", ""),
                    interfaceName = obj.optString("interface_name", ""),
                    deviceMode = obj.optString("device_mode", ""),
                    mtu = mtu,
                    inet4Address = obj.optString("inet4_address", ""),
                    inet6Address = obj.optString("inet6_address", ""),
                    autoRoute = obj.optBoolean("auto_route", false),
                    strictRoute = obj.optBoolean("strict_route", false),
                    routeExcludePrivate = obj.optBoolean("route_exclude_private", true),
                    routeExclude = WorkspaceJsonCodec.readStringList(obj.optJSONArray("route_exclude")),
                    udpMapping = udpMapping,
                    udpFiltering = udpFiltering,
                ),
            )
        }
    }

    private fun buildProxyInbound(
        tag: String,
        type: String,
        listen: String,
        android: AndroidHostSection,
    ): JSONObject = JSONObject().apply {
        put("tag", tag)
        put("type", type)
        put("enabled", true)
        put("listen", listen)
        put("allow_lan", android.allowLan)
    }
}
