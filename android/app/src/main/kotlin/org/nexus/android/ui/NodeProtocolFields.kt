package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.minimumInteractiveComponentSize
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.ui.theme.NexusTheme

internal val ALL_NEXUS_PROTOCOLS = listOf(
    "vless" to "VLESS",
    "trojan" to "Trojan",
    "anytls" to "AnyTLS",
    "shadowsocks" to "Shadowsocks",
    "hysteria2" to "Hysteria2",
    "tuic" to "TUIC",
    "naive" to "Naive",
    "snell" to "Snell",
    "shadowtls" to "ShadowTLS",
    "ssh" to "SSH",
    "socks5" to "SOCKS5",
    "http-connect" to "HTTP",
    "tor" to "Tor",
    "wireguard" to "WireGuard",
    "tailscale" to "Tailscale",
    "openvpn-client" to "OpenVPN",
    "openconnect" to "OpenConnect",
    "masque-client" to "MASQUE IP",
    "masque" to "MASQUE",
)

internal val SS_METHODS = listOf(
    "2022-blake3-aes-128-gcm",
    "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305",
)

private val UTLS_FINGERPRINTS = listOf("" to "默认", "chrome" to "Chrome", "firefox" to "Firefox", "safari" to "Safari", "ios" to "iOS", "android" to "Android", "edge" to "Edge", "randomized" to "随机", "tls13-grease" to "TLS1.3 GREASE", "native" to "Native")
private val PQ_KEMS = listOf("" to "默认曲线", "x25519-mlkem768" to "X25519-MLKEM768 (抗量子)", "x25519-mlkem768-only" to "MLKEM768 Only", "x25519" to "X25519")
private val TRANSPORTS = listOf("" to "TCP", "websocket" to "WebSocket", "grpc" to "gRPC", "httpupgrade" to "HTTPUpgrade", "xhttp" to "XHTTP")
private val MUX_PROTOS = listOf("h2mux", "smux-v2")

/**
 * Complete multi-protocol NodeConfig form covering all 13 Nexus outbound protocols,
 * TLS / REALITY / ECH / Post-Quantum KEM / Fragment, 5 transports, and 2 multiplexers.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun NodeProtocolFields(
    node: NodeConfig,
    onChange: (NodeConfig) -> Unit,
    onRequestImportOvpn: () -> Unit = {},
) {
    val ext = NexusTheme.colors
    val proto = if (node.protocol == "http") "http-connect" else node.protocol.lowercase()
    val usesTls = proto !in setOf("wireguard", "tailscale", "shadowsocks", "snell", "ssh", "socks5", "tor")
    val usesTransport = proto in setOf("vless", "trojan", "anytls")
    val usesMux = proto in setOf("vless", "trojan", "shadowsocks", "snell")
    val supportsReality = proto == "vless"
    val supportsEch = usesTls && proto !in setOf("shadowtls", "openvpn-client", "openconnect")
    val supportsTlsFrag = usesTls && proto !in setOf("hysteria2", "tuic", "masque", "masque-client") && !(proto == "naive" && node.extra.naiveProtocol == "h3")

    Text("协议", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
    FlowRow(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
        ALL_NEXUS_PROTOCOLS.forEach { (key, label) ->
            EditorChoiceChip(label, selected = proto == key) {
                val defaultPort = when (key) {
                    "wireguard" -> 51820
                    "openvpn-client" -> 1194
                    "ssh" -> 22
                    "socks5" -> 1080
                    "tor" -> 9050
                    else -> 443
                }
                val nextServer = if (key == "tor" && node.server.isBlank()) "127.0.0.1" else node.server
                val nextPort = if (node.port <= 0 || key == "tor" || key == "wireguard" || key == "openvpn-client") defaultPort else node.port
                val nextMethod = if (key == "shadowsocks" && node.method.isBlank()) SS_METHODS.first() else node.method
                onChange(node.copy(protocol = key, server = nextServer, port = nextPort, method = nextMethod))
            }
        }
    }

    Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = node.server,
            onValueChange = { onChange(node.copy(server = it)) },
            label = { Text("服务器地址") },
            placeholder = { Text("edge.example.com") },
            shape = RoundedCornerShape(8.dp),
            singleLine = true,
            modifier = Modifier.weight(0.68f),
        )
        OutlinedTextField(
            value = if (node.port > 0) "${node.port}" else "",
            onValueChange = { raw -> onChange(node.copy(port = raw.filter(Char::isDigit).toIntOrNull()?.coerceIn(1, 65535) ?: 0)) },
            label = { Text("端口") },
            shape = RoundedCornerShape(8.dp),
            singleLine = true,
            modifier = Modifier.weight(0.32f),
        )
    }

    when (proto) {
        "vless" -> {
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text("UUID") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                EditorChoiceChip("无流控", node.flow.isEmpty()) { onChange(node.copy(flow = "")) }
                EditorChoiceChip("xtls-rprx-vision", node.flow == "xtls-rprx-vision") { onChange(node.copy(flow = "xtls-rprx-vision")) }
                EditorChoiceChip("UDP: xudp", node.packetEncoding.ifBlank { "xudp" } == "xudp") { onChange(node.copy(packetEncoding = "xudp")) }
                EditorChoiceChip("UDP: packetaddr", node.packetEncoding == "packetaddr") { onChange(node.copy(packetEncoding = "packetaddr")) }
                EditorChoiceChip("UDP: fixed", node.packetEncoding == "fixed") { onChange(node.copy(packetEncoding = "fixed")) }
                EditorChoiceChip("UDP: 无", node.packetEncoding == "none") { onChange(node.copy(packetEncoding = "none")) }
            }
            OutlinedTextField(node.encryption, { onChange(node.copy(encryption = it)) }, label = { Text("VLESS 抗量子加密 (可选)") }, placeholder = { Text("mlkem768x25519plus.native.0rtt...") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
        }
        "trojan", "anytls", "shadowtls" -> {
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text("认证密码") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            if (proto == "shadowtls") {
                EditorSwitchRow("严格 TLS 1.3", node.extra.shadowtlsStrictTls13) {
                    onChange(node.copy(extra = node.extra.copy(shadowtlsStrictTls13 = it)))
                }
            }
        }
        "hysteria2" -> {
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text("认证密码") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.extra.hy2Ports, { onChange(node.copy(extra = node.extra.copy(hy2Ports = it))) }, label = { Text("跳跃端口 (如 20000-40000)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.6f))
                OutlinedTextField(node.extra.hy2HopIntervalMs.takeIf { it > 0 }?.toString().orEmpty(), { onChange(node.copy(extra = node.extra.copy(hy2HopIntervalMs = it.filter(Char::isDigit).toIntOrNull() ?: 0))) }, label = { Text("跳跃间隔 ms") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.4f))
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.extra.hy2UpMbps.takeIf { it > 0 }?.toString().orEmpty(), { onChange(node.copy(extra = node.extra.copy(hy2UpMbps = it.filter(Char::isDigit).toIntOrNull() ?: 0))) }, label = { Text("上行 Mbps") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.35f))
                OutlinedTextField(node.extra.hy2DownMbps.takeIf { it > 0 }?.toString().orEmpty(), { onChange(node.copy(extra = node.extra.copy(hy2DownMbps = it.filter(Char::isDigit).toIntOrNull() ?: 0))) }, label = { Text("下行 Mbps") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.35f))
                OutlinedTextField(node.extra.hy2SalamanderPassword, { onChange(node.copy(extra = node.extra.copy(hy2SalamanderPassword = it))) }, label = { Text("Salamander") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.3f))
            }
        }
        "tuic" -> {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.username, { onChange(node.copy(username = it)) }, label = { Text("UUID") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text("密码") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("bbr", "cubic", "reno").forEach { cc ->
                    val curCc = if (node.extra.tuicCongestionControl == "new_reno") "reno" else node.extra.tuicCongestionControl.ifBlank { "bbr" }
                    EditorChoiceChip("拥塞: $cc", curCc == cc) { onChange(node.copy(extra = node.extra.copy(tuicCongestionControl = cc))) }
                }
                EditorChoiceChip("UDP over Stream", node.extra.tuicUdpOverStream) { onChange(node.copy(extra = node.extra.copy(tuicUdpOverStream = !node.extra.tuicUdpOverStream))) }
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("" to "Mask: 无", "salamander" to "Salamander", "dtls" to "DTLS", "srtp" to "SRTP", "utp" to "uTP", "wireguard" to "WG", "dns" to "DNS").forEach { (k, l) ->
                    EditorChoiceChip(l, node.extra.finalmaskType == k) { onChange(node.copy(extra = node.extra.copy(finalmaskType = k))) }
                }
            }
            if (node.extra.finalmaskType == "salamander" || node.extra.finalmaskType == "dns") {
                OutlinedTextField(node.extra.finalmaskParam, { onChange(node.copy(extra = node.extra.copy(finalmaskParam = it))) }, label = { Text(if (node.extra.finalmaskType == "salamander") "FinalMask 密码" else "FinalMask DNS 域名") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            }
        }
        "wireguard", "tailscale", "openvpn-client", "openconnect", "masque", "masque-client" -> {
            EndpointProtocolFields(
                proto = proto,
                node = node,
                onChange = onChange,
                onRequestImportOvpn = onRequestImportOvpn,
            )
        }
        "shadowsocks" -> {
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                SS_METHODS.forEach { m ->
                    EditorChoiceChip(m, node.method.ifBlank { SS_METHODS.first() } == m) { onChange(node.copy(method = m)) }
                }
            }
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text("Base64 PSK 密钥") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("" to "UDP: 默认", "v2" to "UoT v2", "native" to "Native UDP").forEach { (k, l) ->
                    EditorChoiceChip(l, node.packetEncoding == k) { onChange(node.copy(packetEncoding = k)) }
                }
            }
        }
        "naive" -> {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                EditorChoiceChip("HTTP/2 (h2)", node.extra.naiveProtocol.ifBlank { "h2" } == "h2") { onChange(node.copy(extra = node.extra.copy(naiveProtocol = "h2"))) }
                EditorChoiceChip("HTTP/3 QUIC (h3)", node.extra.naiveProtocol == "h3") { onChange(node.copy(extra = node.extra.copy(naiveProtocol = "h3"))) }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.username, { onChange(node.copy(username = it)) }, label = { Text("用户名") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text("密码") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
            }
        }
        "snell" -> {
            val snellVer = if (node.extra.snellVersion == 6) 6 else 4
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text("PSK 密钥") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(4 to "v4", 6 to "v6").forEach { (ver, lbl) ->
                    EditorChoiceChip(lbl, snellVer == ver) { onChange(node.copy(extra = node.extra.copy(snellVersion = ver))) }
                }
                if (snellVer != 6) {
                    listOf("" to "无混淆", "http" to "OBFS HTTP", "tls" to "OBFS TLS").forEach { (k, l) ->
                        EditorChoiceChip(l, node.extra.snellObfs == k) { onChange(node.copy(extra = node.extra.copy(snellObfs = k))) }
                    }
                } else {
                    listOf("default" to "默认", "unshaped" to "不限速", "unsafe-raw" to "原始直通").forEach { (k, l) ->
                        EditorChoiceChip(l, node.extra.snellMode.ifBlank { "default" } == k) {
                            onChange(node.copy(extra = node.extra.copy(snellMode = k)))
                        }
                    }
                }
            }
            if (snellVer != 6 && node.extra.snellObfs.isNotEmpty()) {
                OutlinedTextField(node.extra.snellObfsHost, { onChange(node.copy(extra = node.extra.copy(snellObfsHost = it))) }, label = { Text("混淆 Host") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            }
            if (snellVer == 6) {
                OutlinedTextField(node.extra.snellUserkey, { onChange(node.copy(extra = node.extra.copy(snellUserkey = it))) }, label = { Text("v6 UserKey (可选)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            }
        }
        "tor" -> {
            Text(
                "本地 Tor SOCKS5 · 127.0.0.1:9050",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        else -> {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.username, { onChange(node.copy(username = it)) }, label = { Text("用户名 (可选)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text(if (proto == "ssh") "密码 / 私钥" else "密码 (可选)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
            }
            if (proto == "ssh") {
                OutlinedTextField(node.extra.sshHostKeySha256.joinToString(", "), { raw -> onChange(node.copy(extra = node.extra.copy(sshHostKeySha256 = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }))) }, label = { Text("Host Key SHA256 (逗号分隔)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(node.extra.sshPrivateKeyPassphrase, { onChange(node.copy(extra = node.extra.copy(sshPrivateKeyPassphrase = it))) }, label = { Text("私钥口令 (可选)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(node.extra.sshClientVersion, { onChange(node.copy(extra = node.extra.copy(sshClientVersion = it))) }, label = { Text("Client Version") }, placeholder = { Text("SSH-2.0-OpenSSH_9.6") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                }
            }
        }
    }

    if (usesTransport) {
        Text("传输层", style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            TRANSPORTS.filter { it.first != "xhttp" || proto == "vless" }.forEach { (k, l) ->
                EditorChoiceChip(l, node.transport.type == k) { onChange(node.copy(transport = node.transport.copy(type = k))) }
            }
        }
            if (node.transport.type.isNotEmpty()) {
                val isGrpc = node.transport.type == "grpc"
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        value = if (isGrpc) node.transport.authority else node.transport.host,
                        onValueChange = { v -> onChange(node.copy(transport = if (isGrpc) node.transport.copy(authority = v) else node.transport.copy(host = v))) },
                        label = { Text(if (isGrpc) "Authority" else "Host") },
                        shape = RoundedCornerShape(8.dp),
                        singleLine = true,
                        modifier = Modifier.weight(0.5f),
                    )
                    OutlinedTextField(
                        value = if (isGrpc) node.transport.serviceName else node.transport.path,
                        onValueChange = { v -> onChange(node.copy(transport = if (isGrpc) node.transport.copy(serviceName = v) else node.transport.copy(path = v))) },
                        label = { Text(if (isGrpc) "ServiceName" else "Path") },
                        shape = RoundedCornerShape(8.dp),
                        singleLine = true,
                        modifier = Modifier.weight(0.5f),
                    )
                }
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("" to "FinalMask: 无", "http" to "HTTP 伪装", "fragment" to "TLS 分片").forEach { (k, l) ->
                    EditorChoiceChip(l, node.extra.finalmaskType == k) { onChange(node.copy(extra = node.extra.copy(finalmaskType = k))) }
                }
            }
            if (node.extra.finalmaskType.isNotEmpty()) {
                OutlinedTextField(node.extra.finalmaskParam, { onChange(node.copy(extra = node.extra.copy(finalmaskParam = it))) }, label = { Text(if (node.extra.finalmaskType == "http") "FinalMask Host (可选)" else "分片长度如 50-100") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            }
    }

    if (usesTls) {
        Surface(shape = RoundedCornerShape(8.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorSwitchRow("TLS / REALITY", node.tls.enabled) { onChange(node.copy(tls = node.tls.copy(enabled = it))) }
                if (node.tls.enabled) {
                    OutlinedTextField(node.tls.sni, { onChange(node.copy(tls = node.tls.copy(sni = it))) }, label = { Text("SNI") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        UTLS_FINGERPRINTS.forEach { (k, l) -> EditorChoiceChip("uTLS: $l", node.tls.fingerprint == k) { onChange(node.copy(tls = node.tls.copy(fingerprint = k))) } }
                    }
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        PQ_KEMS.forEach { (k, l) -> EditorChoiceChip(l, node.tls.keyExchange == k) { onChange(node.copy(tls = node.tls.copy(keyExchange = k))) } }
                    }
                    if (supportsReality) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(node.tls.realityPublicKey, { onChange(node.copy(tls = node.tls.copy(realityPublicKey = it))) }, label = { Text("REALITY PublicKey") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.65f))
                            OutlinedTextField(node.tls.realityShortId, { onChange(node.copy(tls = node.tls.copy(realityShortId = it))) }, label = { Text("ShortId") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.35f))
                        }
                        if (node.tls.realityPublicKey.isNotBlank()) {
                            OutlinedTextField(node.tls.realityMldsa65Verify, { onChange(node.copy(tls = node.tls.copy(realityMldsa65Verify = it))) }, label = { Text("ML-DSA-65 验签公钥 (可选)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                        }
                    }
                    if (supportsEch) {
                        val echModeNorm = node.tls.echMode.lowercase().ifBlank { if (node.tls.echConfig.isNotBlank()) "config" else "" }
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("" to "ECH: 关闭", "dns" to "ECH: DNS", "config" to "ECH: 静态配置").forEach { (m, l) ->
                                EditorChoiceChip(l, echModeNorm == m) { onChange(node.copy(tls = node.tls.copy(echMode = m))) }
                            }
                        }
                        if (echModeNorm == "dns") {
                            OutlinedTextField(node.tls.echQueryServerName, { onChange(node.copy(tls = node.tls.copy(echQueryServerName = it))) }, label = { Text("ECH 查询域名 (可选)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                        } else if (echModeNorm == "config") {
                            OutlinedTextField(node.tls.echConfig, { onChange(node.copy(tls = node.tls.copy(echConfig = it))) }, label = { Text("ECH Config (Base64)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                        }
                    }
                    OutlinedTextField(node.tls.certSha256.joinToString(","), { raw -> onChange(node.copy(tls = node.tls.copy(certSha256 = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }))) }, label = { Text("证书 SHA256 (可选)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(node.tls.caPem, { onChange(node.copy(tls = node.tls.copy(caPem = it))) }, label = { Text("自定义 CA PEM (可选)") }, shape = RoundedCornerShape(8.dp), maxLines = 3, modifier = Modifier.fillMaxWidth())
                    if (proto in setOf("openvpn-client", "openconnect")) {
                        OutlinedTextField(node.tls.clientCertPem, { onChange(node.copy(tls = node.tls.copy(clientCertPem = it))) }, label = { Text("mTLS 客户端证书 PEM (可选)") }, shape = RoundedCornerShape(8.dp), maxLines = 3, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(node.tls.clientKeyPem, { onChange(node.copy(tls = node.tls.copy(clientKeyPem = it))) }, label = { Text("mTLS 客户端私钥 PEM (可选)") }, shape = RoundedCornerShape(8.dp), maxLines = 3, modifier = Modifier.fillMaxWidth())
                    }
                    if (supportsTlsFrag) {
                        HorizontalDivider(color = ext.hairline)
                        EditorSwitchRow("ClientHello 分片", node.tls.fragment) { onChange(node.copy(tls = node.tls.copy(fragment = it))) }
                        EditorSwitchRow("Record 分片", node.tls.recordFragment) { onChange(node.copy(tls = node.tls.copy(recordFragment = it))) }
                    }
                }
            }
        }
    }

    if (usesMux) {
        Surface(shape = RoundedCornerShape(8.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorSwitchRow("多路复用", node.multiplex.enabled) { onChange(node.copy(multiplex = node.multiplex.copy(enabled = it, protocol = node.multiplex.protocol.ifBlank { "h2mux" }))) }
                if (node.multiplex.enabled) {
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        MUX_PROTOS.forEach { mp -> EditorChoiceChip(mp, node.multiplex.protocol.ifBlank { "h2mux" } == mp) { onChange(node.copy(multiplex = node.multiplex.copy(protocol = mp))) } }
                        EditorChoiceChip("填充", node.multiplex.padding) { onChange(node.copy(multiplex = node.multiplex.copy(padding = !node.multiplex.padding))) }
                    }
                }
            }
        }
    }
}

@Composable
internal fun EditorChoiceChip(label: String, selected: Boolean, onClick: () -> Unit) {
    val ext = NexusTheme.colors
    val scheme = MaterialTheme.colorScheme
    Surface(
        onClick = onClick,
        shape = RoundedCornerShape(9.dp),
        color = if (selected) scheme.primary else ext.wellSurface,
        border = if (!selected) BorderStroke(0.75.dp, ext.hairline) else null,
        modifier = Modifier.minimumInteractiveComponentSize().heightIn(min = 38.dp),
    ) {
        Text(
            text = label,
            style = MaterialTheme.typography.labelMedium,
            fontWeight = if (selected) FontWeight.Bold else FontWeight.Medium,
            color = if (selected) scheme.onPrimary else scheme.onSurfaceVariant,
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 9.dp),
        )
    }
}

@Composable
internal fun EditorSwitchRow(title: String, checked: Boolean, onCheckedChange: (Boolean) -> Unit) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .heightIn(min = 48.dp)
            .toggleable(value = checked, role = Role.Switch, onValueChange = onCheckedChange)
            .padding(vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(title, style = MaterialTheme.typography.bodySmall, fontWeight = FontWeight.SemiBold, modifier = Modifier.weight(1f))
        Switch(checked = checked, onCheckedChange = null)
    }
}
