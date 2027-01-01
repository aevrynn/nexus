package org.nexus.android.bridge.model

import java.net.URLDecoder
import java.util.Base64
import java.util.Locale

enum class OutboundScheme(val kdlType: String) {
    VLESS("vless"),
    TROJAN("trojan"),
    ANYTLS("anytls"),
    HYSTERIA2("hysteria2"),
    TUIC("tuic"),
    SNELL("snell"),
    SHADOWSOCKS("shadowsocks"),
    SHADOWTLS("shadowtls"),
    SSH("ssh"),
    NAIVE("naive"),
    HTTP_CONNECT("http-connect"),
    TOR("tor"),
}

data class ParsedOutbound(
    val scheme: OutboundScheme,
    val tag: String,
    val host: String,
    val port: Int,
    val secret: String,
    val username: String = "",
    val method: String = "",
    val tlsEnabled: Boolean = true,
    val sni: String = "",
    val fingerprint: String = "",
    val certificateSha256: String = "",
    val flow: String = "",
    val realityPublicKey: String = "",
    val realityShortId: String = "",
    val realityMldsa65Verify: String = "",
    val vlessEncryption: String = "",
    val transport: String = "",
    val path: String = "",
    val hostHeader: String = "",
    val xhttpMode: String = "",
    val snellVersion: Int = 0,
    val snellMode: String = "",
    val snellUserkey: String = "",
    val obfs: String = "",
    val obfsPassword: String = "",
    val obfsHost: String = "",
    val hy2Ports: String = "",
    val hy2HopIntervalMs: Int = 0,
    val hy2UpMbps: Int = 0,
    val hy2DownMbps: Int = 0,
    val strictTls13: Boolean = true,
    val congestionControl: String = "",
    val udpRelayMode: String = "",
    val privateKeyFile: String = "",
    val sshClientVersion: String = "",
    val protocolName: String = "",
    val httpVersion: String = "",
    val padding: Boolean = false,
    val udp: Boolean = false,
)

/**
 * Parses standard proxy share URIs (vless://, trojan://, anytls://, hy2://, tuic://, snell://,
 * ss:// [SS-2022 only], shadowtls://, ssh://, naive+https://, naive+quic://, https://, tor://)
 * aligned with Core `src/app/provider/uri_parser.cpp`.
 */
object ShareLinkParser {
    private val SS2022_METHODS = setOf(
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    )

    fun parse(rawUri: String): Result<ParsedOutbound> = runCatching {
        val trimmed = rawUri.trim()
        val sep = trimmed.indexOf("://")
        require(sep > 0) { "Missing URI scheme" }
        val schemeStr = trimmed.substring(0, sep).lowercase(Locale.ROOT)
        var naiveProto = ""
        val scheme = when (schemeStr) {
            "vless" -> OutboundScheme.VLESS
            "trojan" -> OutboundScheme.TROJAN
            "anytls" -> OutboundScheme.ANYTLS
            "hy2", "hysteria2" -> OutboundScheme.HYSTERIA2
            "tuic" -> OutboundScheme.TUIC
            "snell" -> OutboundScheme.SNELL
            "ss" -> OutboundScheme.SHADOWSOCKS
            "shadowtls", "stls" -> OutboundScheme.SHADOWTLS
            "ssh" -> OutboundScheme.SSH
            "tor" -> OutboundScheme.TOR
            "naive+https", "naive+h2" -> {
                naiveProto = "h2"
                OutboundScheme.NAIVE
            }
            "naive+quic", "naive+h3" -> {
                naiveProto = "h3"
                OutboundScheme.NAIVE
            }
            "https" -> OutboundScheme.HTTP_CONNECT
            else -> error("Unsupported URI scheme")
        }

        var rest = trimmed.substring(sep + 3)
        val fragment = rest.indexOf('#').let { idx ->
            if (idx >= 0) {
                val frag = decodePercent(rest.substring(idx + 1))
                rest = rest.substring(0, idx)
                frag
            } else ""
        }
        val fields = rest.indexOf('?').let { idx ->
            if (idx >= 0) {
                val q = parseQuery(rest.substring(idx + 1))
                rest = rest.substring(0, idx)
                q
            } else emptyList()
        }
        val query = fields.toMap()

        val at = rest.lastIndexOf('@')
        val allowAnonymous = scheme == OutboundScheme.HTTP_CONNECT || scheme == OutboundScheme.TOR
        val userinfo: String
        val host: String
        val port: Int
        var authorityHy2Ports = ""
        if (at > 0) {
            userinfo = decodePercent(rest.substring(0, at))
            val rawAuthority = rest.substring(at + 1).substringBefore('/')
            val hy2Auth = if (scheme == OutboundScheme.HYSTERIA2) parseHy2Authority(rawAuthority) else null
            if (hy2Auth != null) {
                host = hy2Auth.first
                port = hy2Auth.second
                authorityHy2Ports = hy2Auth.third
            } else {
                val hp = splitHostPort(rawAuthority)
                host = hp.first
                port = hp.second
            }
        } else {
            require(allowAnonymous) { "Missing userinfo@host:port" }
            userinfo = ""
            val rawHp = rest.substringBefore('/')
            if (rawHp.isEmpty() && scheme == OutboundScheme.TOR) {
                host = "127.0.0.1"
                port = 9050
            } else {
                val hp = splitHostPort(rawHp)
                host = hp.first
                port = hp.second
            }
        }
        val tag = sanitizeTag(fragment, "$schemeStr-$host")

        if (scheme == OutboundScheme.SHADOWSOCKS) {
            val decoded = if (userinfo.contains(':')) userinfo else decodeBase64Url(userinfo)
            val colon = decoded.indexOf(':')
            require(colon > 0 && colon + 1 < decoded.length) { "Invalid ss:// method:key" }
            val method = decoded.substring(0, colon)
            require(method in SS2022_METHODS) {
                "Unsupported Shadowsocks cipher (expected SS-2022)"
            }
            return@runCatching ParsedOutbound(
                scheme = scheme,
                tag = tag,
                host = host,
                port = port,
                secret = decoded.substring(colon + 1),
                method = method,
                udp = isTruthy(query["uot"].orEmpty()),
            )
        }

        if (!allowAnonymous) require(userinfo.isNotEmpty()) { "Empty credential in share URI" }
        var username = ""
        var secret = userinfo
        if ((scheme == OutboundScheme.TUIC || scheme == OutboundScheme.NAIVE) && userinfo.contains(':')) {
            val colon = userinfo.indexOf(':')
            username = userinfo.substring(0, colon)
            secret = userinfo.substring(colon + 1)
            require(username.isNotEmpty() && secret.isNotEmpty()) { "Invalid user:password credential" }
        } else if (scheme == OutboundScheme.TUIC) {
            error("tuic:// requires uuid:password")
        } else if (scheme == OutboundScheme.NAIVE) {
            error("naive:// requires user:password")
        } else if (scheme == OutboundScheme.SSH || scheme == OutboundScheme.HTTP_CONNECT) {
            if (userinfo.isNotEmpty()) {
                if (userinfo.contains(':')) {
                    val colon = userinfo.indexOf(':')
                    username = userinfo.substring(0, colon)
                    secret = userinfo.substring(colon + 1)
                } else {
                    username = userinfo
                    secret = ""
                }
                if (scheme == OutboundScheme.SSH) require(username.isNotEmpty()) { "Invalid ssh:// username" }
            }
        }
        val selectedType = fields.asReversed().firstNotNullOfOrNull { (key, value) ->
            if (key == "type") value.trim { it == ' ' || it in '\t'..'\r' }.ifEmpty { null } else null
        }
        val rawTransport = if (selectedType.equals("grpc", ignoreCase = true)) {
            "grpc"
        } else query["type"].orEmpty().lowercase(Locale.ROOT)
        val transport = when (rawTransport) {
            "ws", "websocket" -> "websocket"
            "httpupgrade" -> "httpupgrade"
            "grpc" -> "grpc"
            "xhttp", "splithttp" -> "xhttp"
            else -> rawTransport
        }
        val certPin = firstQuery(
            query,
            "host-key-sha256",
            "host_key_sha256",
            "certificate-sha256",
            "certificate_sha256",
            "certificate-public-key-sha256",
            "certificate_public_key_sha256",
            "pinsha256",
            "pcs",
        )
        val snellVer = if (scheme == OutboundScheme.SNELL) {
            when (firstQuery(query, "version", "v")) {
                "", "5" -> 5
                "4" -> 4
                "6" -> 6
                else -> error("Unsupported Snell version")
            }
        } else 0
        val snellMode = if (scheme == OutboundScheme.SNELL) query["mode"].orEmpty() else ""
        val snellUserkey = if (scheme == OutboundScheme.SNELL) firstQuery(query, "userkey", "user_key", "user-key") else ""
        val strictTls13 = if (scheme == OutboundScheme.SHADOWTLS) {
            val st = firstQuery(query, "strict-tls13", "strict_tls13").lowercase(Locale.ROOT)
            st != "0" && st != "false" && st != "off"
        } else true
        // Reject untrusted filesystem paths from share URIs (prevents arbitrary local file disclosure via ssh://).
        val privateKeyFile = ""
        val sshClientVersion = if (scheme == OutboundScheme.SSH) {
            firstQuery(query, "client-version", "client_version")
        } else ""
        val cipher = if (scheme == OutboundScheme.SSH) query["cipher"].orEmpty() else ""
        val padRaw = query["padding"]?.lowercase(Locale.ROOT).orEmpty()
        val paddingEnabled = if (scheme == OutboundScheme.NAIVE) {
            padRaw != "0" && padRaw != "false" && padRaw != "off"
        } else false
        var httpVer = ""
        var enableUdp = false
        if (scheme == OutboundScheme.HTTP_CONNECT) {
            val hv = firstQuery(query, "http-version", "ver").lowercase(Locale.ROOT)
            httpVer = when {
                hv == "h3" || hv == "3" || isTruthy(query["h3"].orEmpty()) -> "h3"
                hv == "h2" || hv == "2" || isTruthy(query["h2"].orEmpty()) -> "h2"
                hv == "h1" || hv == "1.1" -> "h1"
                else -> "auto"
            }
            enableUdp = isTruthy(query["udp"].orEmpty()) && httpVer == "h3"
        }
        val vlessEncryption = if (scheme == OutboundScheme.VLESS) {
            query["encryption"].orEmpty().takeIf { it.isNotEmpty() && !it.equals("none", ignoreCase = true) }.orEmpty()
        } else ""
        val realityMldsa65 = firstQuery(query, "pqv", "mldsa65verify", "mldsa65-verify")
        val obfsPassword = firstQuery(query, "obfs-password", "obfs_password")
        var hy2Ports = ""
        var hy2HopIntervalMs = 0
        var hy2UpMbps = 0
        var hy2DownMbps = 0
        if (scheme == OutboundScheme.HYSTERIA2) {
            hy2Ports = firstQuery(query, "mport", "ports").ifEmpty { authorityHy2Ports }
            val hiMs = parsePositiveInt(firstQuery(query, "hop-interval-ms", "hop_interval_ms"))
            val hiSec = parsePositiveInt(firstQuery(query, "hop-interval", "hop_interval"))
            hy2HopIntervalMs = when {
                hiMs > 0 -> hiMs
                hiSec > 0 -> (hiSec.toLong() * 1000L).coerceAtMost(86_400_000L).toInt()
                else -> 0
            }
            hy2UpMbps = parsePositiveInt(firstQuery(query, "upmbps", "up"))
            hy2DownMbps = parsePositiveInt(firstQuery(query, "downmbps", "down"))
        }
        val realityPublicKey = query["pbk"].orEmpty()
        val securityParam = query["security"].orEmpty().lowercase(Locale.ROOT)
        val explicitNoTls = securityParam == "none" || securityParam == "off" || securityParam == "plain"
        val tlsEnabled = when {
            scheme == OutboundScheme.TOR || scheme == OutboundScheme.SSH || scheme == OutboundScheme.SNELL -> false
            realityPublicKey.isNotEmpty() -> true
            explicitNoTls && (scheme == OutboundScheme.VLESS || scheme == OutboundScheme.HTTP_CONNECT) -> false
            else -> true
        }
        val resolvedSni = if (tlsEnabled) firstQuery(query, "sni", "peer").ifEmpty { host } else ""
        ParsedOutbound(
            scheme = scheme,
            tag = tag,
            host = host,
            port = port,
            secret = secret,
            username = username,
            method = cipher,
            tlsEnabled = tlsEnabled,
            sni = resolvedSni,
            fingerprint = query["fp"].orEmpty(),
            certificateSha256 = certPin,
            flow = query["flow"].orEmpty(),
            realityPublicKey = realityPublicKey,
            realityShortId = query["sid"].orEmpty(),
            realityMldsa65Verify = realityMldsa65,
            vlessEncryption = vlessEncryption,
            transport = transport,
            path = if (transport == "grpc") grpcService(fields) else firstQuery(query, "path", "servicename", "service-name"),
            hostHeader = firstQuery(query, "host", "authority"),
            xhttpMode = if (transport == "grpc") "" else query["mode"].orEmpty(),
            snellVersion = if (scheme == OutboundScheme.SNELL) snellVer else 0,
            snellMode = snellMode,
            snellUserkey = snellUserkey,
            obfs = firstQuery(query, "obfs", "obfs-mode"),
            obfsPassword = obfsPassword,
            obfsHost = firstQuery(query, "obfs-host", "obfs_host"),
            hy2Ports = hy2Ports,
            hy2HopIntervalMs = hy2HopIntervalMs,
            hy2UpMbps = hy2UpMbps,
            hy2DownMbps = hy2DownMbps,
            strictTls13 = strictTls13,
            congestionControl = firstQuery(query, "congestion_control", "cc"),
            udpRelayMode = query["udp_relay_mode"].orEmpty(),
            privateKeyFile = privateKeyFile,
            sshClientVersion = sshClientVersion,
            protocolName = naiveProto,
            httpVersion = httpVer,
            padding = paddingEnabled,
            udp = enableUdp,
        )
    }

    private fun firstQuery(query: Map<String, String>, vararg keys: String): String {
        for (k in keys) {
            val v = query[k]
            if (!v.isNullOrEmpty()) return v
        }
        return ""
    }

    private fun isTruthy(v: String): Boolean {
        val l = v.trim().lowercase(Locale.ROOT)
        return l == "1" || l == "true" || l == "yes"
    }

    private fun parsePositiveInt(raw: String): Int {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return 0
        val digits = trimmed.takeWhile { it in '0'..'9' }
        val v = digits.toLongOrNull() ?: return 0
        return if (v > 0L) v.coerceAtMost(Int.MAX_VALUE.toLong()).toInt() else 0
    }

    private fun parseHy2Authority(authority: String): Triple<String, Int, String>? {
        val rbr = authority.lastIndexOf(']')
        val colon = authority.lastIndexOf(':')
        if (colon >= 0 && (rbr < 0 || colon > rbr)) {
            val portPart = authority.substring(colon + 1)
            if (portPart.none { it == ',' || it == '-' }) return null
            val rawHost = authority.substring(0, colon)
            val isBracketed = rawHost.startsWith("[") && rawHost.endsWith("]") && rawHost.length >= 2
            val host = if (isBracketed) rawHost.substring(1, rawHost.length - 1) else rawHost
            validateHost(host, isBracketed)
            val firstTok = portPart.substringBefore(',').substringBefore('-')
            val firstPort = firstTok.toIntOrNull()
            require(firstPort != null && firstPort in 1..65535) { "Invalid Hysteria2 host:ports" }
            return Triple(host, firstPort, portPart)
        }
        val isBracketed = authority.startsWith("[") && authority.endsWith("]") && authority.length >= 2
        val host = if (isBracketed) authority.substring(1, authority.length - 1) else authority
        validateHost(host, isBracketed)
        return Triple(host, 443, "")
    }

    private fun decodePercent(s: String): String = try {
        URLDecoder.decode(s.replace("+", "%2B"), Charsets.UTF_8.name())
    } catch (_: IllegalArgumentException) {
        throw IllegalArgumentException("Invalid URI encoding")
    }

    private fun decodeBase64Url(s: String): String {
        val norm = s.replace('-', '+').replace('_', '/').let {
            it + "=".repeat((4 - it.length % 4) % 4)
        }
        return try {
            String(Base64.getDecoder().decode(norm), Charsets.UTF_8)
        } catch (_: IllegalArgumentException) {
            throw IllegalArgumentException("Invalid ss:// base64 userinfo")
        }
    }

    private val multiModeKeys = setOf("multimode", "multi-mode", "multi_mode")
    private val disabledMultiMode = setOf("0", "false", "no")

    private fun parseQuery(q: String): List<Pair<String, String>> =
        q.split('&').mapNotNull { part ->
            val idx = part.indexOf('=')
            if (idx == 0 || part.isEmpty()) return@mapNotNull null
            if (idx < 0) {
                val key = try {
                    decodePercent(part).lowercase(Locale.ROOT)
                } catch (_: IllegalArgumentException) {
                    return@mapNotNull null
                }
                if (key in multiModeKeys) key to "" else null
            } else decodePercent(part.substring(0, idx)).lowercase(Locale.ROOT) to decodePercent(part.substring(idx + 1))
        }

    // Validate every occurrence before treating serviceName and path as aliases.
    private fun grpcService(fields: List<Pair<String, String>>): String {
        var service: String? = null
        for ((key, raw) in fields) {
            when (key) {
                in multiModeKeys -> require(raw.lowercase(Locale.ROOT) in disabledMultiMode) {
                    "Unsupported gRPC multiMode (expected false)"
                }
                "mode" -> require(raw.isEmpty() || raw.equals("gun", true)) {
                    "Unsupported gRPC mode (only gun is supported)"
                }
                "servicename", "service-name", "service_name", "path" -> {
                    if (raw.isEmpty()) continue
                    val name = if (raw.startsWith('/')) {
                        require(raw.length >= 5 && raw.endsWith("/Tun")) { "Unsupported custom gRPC path" }
                        raw.substring(1, raw.length - 4)
                    } else raw
                    require(name.length <= 255 && name.all {
                        it in 'a'..'z' || it in 'A'..'Z' || it in '0'..'9' || it in "_.-"
                    }) { "Unsupported gRPC service name or custom path" }
                    require(service == null || service == name) { "Conflicting gRPC service names or paths" }
                    service = name
                }
            }
        }
        return service.orEmpty()
    }

    private fun validateHost(host: String, isBracketed: Boolean) {
        require(host.isNotEmpty() && host.length <= 253) { "Invalid server host" }
        for (ch in host) {
            val valid = ch.isLetterOrDigit() || ch == '.' || ch == '-' || ch == '_' || (isBracketed && (ch == ':' || ch == '%'))
            require(valid) { "Invalid character in server host" }
        }
    }

    private fun splitHostPort(hp: String): Pair<String, Int> {
        val isBracketed = hp.startsWith("[")
        val (host, portStr) = if (isBracketed) {
            val end = hp.indexOf(']')
            require(end > 1 && end + 2 <= hp.length && hp[end + 1] == ':') { "Invalid IPv6 host:port" }
            hp.substring(1, end) to hp.substring(end + 2)
        } else {
            val colon = hp.lastIndexOf(':')
            require(colon > 0) { "Missing server port" }
            hp.substring(0, colon) to hp.substring(colon + 1)
        }
        validateHost(host, isBracketed)
        val port = portStr.toIntOrNull()
        require(port != null && port in 1..65535) { "Invalid server port" }
        return host to port
    }

    private fun filterTagChars(raw: String): String = raw
        .map { if (it.isLetterOrDigit() || it == '-' || it == '_') it else if (it == ' ' || it == '.' || it == '+') '-' else '\u0000' }
        .filter { it != '\u0000' }
        .joinToString("")
        .trimStart('-')
        .take(48)

    private fun sanitizeTag(raw: String, fallback: String): String =
        filterTagChars(raw).ifEmpty { filterTagChars(fallback).ifEmpty { "node" } }
}
