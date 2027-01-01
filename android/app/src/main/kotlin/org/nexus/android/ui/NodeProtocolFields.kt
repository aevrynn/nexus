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

private val UTLS_FINGERPRINTS = listOf("" to "Default", "chrome" to "Chrome", "firefox" to "Firefox", "safari" to "Safari", "ios" to "iOS", "android" to "Android", "edge" to "Edge", "randomized" to "Random", "tls13-grease" to "TLS1.3 GREASE", "native" to "Native")
private val PQ_KEMS = listOf("" to "Default curve", "x25519-mlkem768" to "X25519-MLKEM768", "x25519-mlkem768-only" to "MLKEM768 Only", "x25519" to "X25519")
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
    val proto = node.protocol.lowercase().let { if (it == "http") "http-connect" else it }
    val usesTls = when (proto) {
        "wireguard", "tailscale", "shadowsocks", "snell", "ssh", "socks5", "tor" -> false
        else -> true
    }
    val usesTransport = proto == "vless" || proto == "trojan" || proto == "anytls"
    val usesMux = proto == "vless" || proto == "trojan" || proto == "shadowsocks" || proto == "snell"
    val supportsReality = proto == "vless"
    val supportsEch = usesTls && (proto != "shadowtls" && proto != "openvpn-client" && proto != "openconnect")
    val supportsTlsFrag = usesTls && when (proto) {
        "hysteria2", "tuic", "masque", "masque-client" -> false
        "naive" -> node.extra.naiveProtocol != "h3"
        else -> true
    }

    Text(nxT("协议", "Protocol"), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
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
                val next = node.copy(protocol = key, server = nextServer, port = nextPort, method = nextMethod)
                // The native Tailscale importer also accepts a legacy password.
                // Do not repurpose another protocol's password as an enrollment key.
                if ((proto == "tailscale") != (key == "tailscale")) {
                    onChange(next.copy(password = "", extra = next.extra.copy(tsAuthKey = "", tsStateDir = "")))
                } else onChange(next)
            }
        }
    }

    if (proto != "tailscale") Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
        OutlinedTextField(
            value = node.server,
            onValueChange = { onChange(node.copy(server = it)) },
            label = { Text(nxT("服务器地址", "Server")) },
            placeholder = { Text("edge.example.com") },
            shape = RoundedCornerShape(8.dp),
            singleLine = true,
            modifier = Modifier.weight(0.68f),
        )
        OutlinedTextField(
            value = if (node.port > 0) "${node.port}" else "",
            onValueChange = { raw -> onChange(node.copy(port = raw.filter(Char::isDigit).toIntOrNull()?.coerceIn(1, 65535) ?: 0)) },
            label = { Text(nxT("端口", "Port")) },
            shape = RoundedCornerShape(8.dp),
            singleLine = true,
            modifier = Modifier.weight(0.32f),
        )
    }

    when (proto) {
        "vless" -> {
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text("UUID") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                EditorChoiceChip(nxT("无流控", "No flow"), node.flow.isEmpty()) { onChange(node.copy(flow = "")) }
                EditorChoiceChip("xtls-rprx-vision", node.flow == "xtls-rprx-vision") { onChange(node.copy(flow = "xtls-rprx-vision")) }
                EditorChoiceChip("UDP: xudp", node.packetEncoding.ifBlank { "xudp" } == "xudp") { onChange(node.copy(packetEncoding = "xudp")) }
                EditorChoiceChip("UDP: packetaddr", node.packetEncoding == "packetaddr") { onChange(node.copy(packetEncoding = "packetaddr")) }
                EditorChoiceChip("UDP: fixed", node.packetEncoding == "fixed") { onChange(node.copy(packetEncoding = "fixed")) }
                EditorChoiceChip(nxT("关闭 UDP", "UDP off"), node.packetEncoding == "none") { onChange(node.copy(packetEncoding = "none")) }
            }
            OutlinedTextField(node.encryption, { onChange(node.copy(encryption = it)) }, label = { Text(nxT("VLESS 抗量子加密 (可选)", "VLESS encryption (optional)")) }, placeholder = { Text("mlkem768x25519plus.native.0rtt...") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
        }
        "trojan", "anytls", "shadowtls" -> {
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text(nxT("认证密码", "Password")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            if (proto == "shadowtls") {
                EditorSwitchRow(nxT("严格 TLS 1.3", "Require TLS 1.3"), node.extra.shadowtlsStrictTls13) {
                    onChange(node.copy(extra = node.extra.copy(shadowtlsStrictTls13 = it)))
                }
            }
        }
        "hysteria2" -> {
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text(nxT("认证密码", "Password")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.extra.hy2Ports, { onChange(node.copy(extra = node.extra.copy(hy2Ports = it))) }, label = { Text(nxT("跳跃端口 (如 20000-40000)", "Port range (e.g. 20000–40000)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.6f))
                OutlinedTextField(node.extra.hy2HopIntervalMs.takeIf { it > 0 }?.toString().orEmpty(), { onChange(node.copy(extra = node.extra.copy(hy2HopIntervalMs = it.filter(Char::isDigit).toIntOrNull() ?: 0))) }, label = { Text(nxT("跳跃间隔 ms", "Hop interval (ms)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.4f))
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.extra.hy2UpMbps.takeIf { it > 0 }?.toString().orEmpty(), { onChange(node.copy(extra = node.extra.copy(hy2UpMbps = it.filter(Char::isDigit).toIntOrNull() ?: 0))) }, label = { Text(nxT("上行 Mbps", "Upload (Mbps)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.35f))
                OutlinedTextField(node.extra.hy2DownMbps.takeIf { it > 0 }?.toString().orEmpty(), { onChange(node.copy(extra = node.extra.copy(hy2DownMbps = it.filter(Char::isDigit).toIntOrNull() ?: 0))) }, label = { Text(nxT("下行 Mbps", "Download (Mbps)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.35f))
                OutlinedTextField(node.extra.hy2SalamanderPassword, { onChange(node.copy(extra = node.extra.copy(hy2SalamanderPassword = it))) }, label = { Text("Salamander") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.3f))
            }
        }
        "tuic" -> {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.username, { onChange(node.copy(username = it)) }, label = { Text("UUID") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text(nxT("密码", "Password")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("bbr", "cubic", "reno").forEach { cc ->
                    val curCc = if (node.extra.tuicCongestionControl == "new_reno") "reno" else node.extra.tuicCongestionControl.ifBlank { "bbr" }
                    EditorChoiceChip(nxT("拥塞控制 · $cc", "Congestion control · $cc"), curCc == cc) { onChange(node.copy(extra = node.extra.copy(tuicCongestionControl = cc))) }
                }
                EditorChoiceChip("UDP over Stream", node.extra.tuicUdpOverStream) { onChange(node.copy(extra = node.extra.copy(tuicUdpOverStream = !node.extra.tuicUdpOverStream))) }
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("" to nxT("无掩码", "No mask"), "salamander" to "Salamander", "dtls" to "DTLS", "srtp" to "SRTP", "utp" to "uTP", "wireguard" to "WG", "dns" to "DNS").forEach { (k, l) ->
                    EditorChoiceChip(l, node.extra.finalmaskType == k) { onChange(node.copy(extra = node.extra.copy(finalmaskType = k))) }
                }
            }
            if (node.extra.finalmaskType == "salamander" || node.extra.finalmaskType == "dns") {
                OutlinedTextField(node.extra.finalmaskParam, { onChange(node.copy(extra = node.extra.copy(finalmaskParam = it))) }, label = { Text(if (node.extra.finalmaskType == "salamander") nxT("FinalMask 密码", "FinalMask password") else nxT("FinalMask DNS 域名", "FinalMask DNS domain")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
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
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text(nxT("Base64 PSK 密钥", "Pre-shared key (Base64)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("" to nxT("默认 UDP", "Default UDP"), "v2" to "UoT v2", "native" to "Native UDP").forEach { (k, l) ->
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
                OutlinedTextField(node.username, { onChange(node.copy(username = it)) }, label = { Text(nxT("用户名", "Username")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text(nxT("密码", "Password")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
            }
        }
        "snell" -> {
            val snellVer = if (node.extra.snellVersion == 6) 6 else 4
            OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text(nxT("PSK 密钥", "Pre-shared key")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf(4 to "v4", 6 to "v6").forEach { (ver, lbl) ->
                    EditorChoiceChip(lbl, snellVer == ver) { onChange(node.copy(extra = node.extra.copy(snellVersion = ver))) }
                }
                if (snellVer != 6) {
                    listOf("" to nxT("无混淆", "No obfuscation"), "http" to "OBFS HTTP", "tls" to "OBFS TLS").forEach { (k, l) ->
                        EditorChoiceChip(l, node.extra.snellObfs == k) { onChange(node.copy(extra = node.extra.copy(snellObfs = k))) }
                    }
                } else {
                    listOf("default" to nxT("默认", "Default"), "unshaped" to nxT("不限速", "Unlimited"), "unsafe-raw" to nxT("原始直通", "Raw passthrough")).forEach { (k, l) ->
                        EditorChoiceChip(l, node.extra.snellMode.ifBlank { "default" } == k) {
                            onChange(node.copy(extra = node.extra.copy(snellMode = k)))
                        }
                    }
                }
            }
            if (snellVer != 6 && node.extra.snellObfs.isNotEmpty()) {
                OutlinedTextField(node.extra.snellObfsHost, { onChange(node.copy(extra = node.extra.copy(snellObfsHost = it))) }, label = { Text(nxT("混淆 Host", "Obfuscation host")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            }
            if (snellVer == 6) {
                OutlinedTextField(node.extra.snellUserkey, { onChange(node.copy(extra = node.extra.copy(snellUserkey = it))) }, label = { Text(nxT("v6 UserKey (可选)", "v6 UserKey (optional)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            }
        }
        "tor" -> {
            Text(
                nxT("本地 Tor SOCKS5 · 127.0.0.1:9050", "Local Tor SOCKS5 · 127.0.0.1:9050"),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        else -> {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(node.username, { onChange(node.copy(username = it)) }, label = { Text(nxT("用户名 (可选)", "Username (optional)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                OutlinedTextField(node.password, { onChange(node.copy(password = it)) }, label = { Text(if (proto == "ssh") nxT("密码 / 私钥", "Password or private key") else nxT("密码 (可选)", "Password (optional)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
            }
            if (proto == "ssh") {
                OutlinedTextField(node.extra.sshHostKeySha256.joinToString(", "), { raw -> onChange(node.copy(extra = node.extra.copy(sshHostKeySha256 = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }))) }, label = { Text(nxT("Host Key SHA256 (逗号分隔)", "Host key SHA-256 (comma-separated)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(node.extra.sshPrivateKeyPassphrase, { onChange(node.copy(extra = node.extra.copy(sshPrivateKeyPassphrase = it))) }, label = { Text(nxT("私钥口令 (可选)", "Key passphrase (optional)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                    OutlinedTextField(node.extra.sshClientVersion, { onChange(node.copy(extra = node.extra.copy(sshClientVersion = it))) }, label = { Text("Client Version") }, placeholder = { Text("SSH-2.0-OpenSSH_9.6") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(1f))
                }
            }
        }
    }

    if (usesTransport) {
        Text(nxT("传输层", "Transport"), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
            TRANSPORTS.forEach { (k, l) ->
                if (k == "xhttp" && proto != "vless") return@forEach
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
                listOf("" to nxT("关闭 FinalMask", "No FinalMask"), "http" to nxT("HTTP 伪装", "HTTP camouflage"), "fragment" to nxT("TLS 分片", "TLS fragmentation")).forEach { (k, l) ->
                    EditorChoiceChip(l, node.extra.finalmaskType == k) { onChange(node.copy(extra = node.extra.copy(finalmaskType = k))) }
                }
            }
            if (node.extra.finalmaskType.isNotEmpty()) {
                OutlinedTextField(node.extra.finalmaskParam, { onChange(node.copy(extra = node.extra.copy(finalmaskParam = it))) }, label = { Text(if (node.extra.finalmaskType == "http") nxT("FinalMask Host (可选)", "FinalMask host (optional)") else nxT("分片长度如 50-100", "Fragment size (e.g. 50–100)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
            }
    }

    if (usesTls) {
        Surface(shape = RoundedCornerShape(8.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorSwitchRow("TLS / REALITY", node.tls.enabled) { onChange(node.copy(tls = node.tls.copy(enabled = it))) }
                if (node.tls.enabled) {
                    OutlinedTextField(node.tls.sni, { onChange(node.copy(tls = node.tls.copy(sni = it))) }, label = { Text("SNI") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        UTLS_FINGERPRINTS.forEach { (key, name) ->
                            val label = when (key) {
                                "" -> nxT("默认", name)
                                "randomized" -> nxT("随机", name)
                                else -> name
                            }
                            EditorChoiceChip("uTLS: $label", node.tls.fingerprint == key) {
                                onChange(node.copy(tls = node.tls.copy(fingerprint = key)))
                            }
                        }
                    }
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        PQ_KEMS.forEach { (key, name) ->
                            EditorChoiceChip(if (key.isEmpty()) nxT("默认曲线", name) else name, node.tls.keyExchange == key) {
                                onChange(node.copy(tls = node.tls.copy(keyExchange = key)))
                            }
                        }
                    }
                    if (supportsReality) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(node.tls.realityPublicKey, { onChange(node.copy(tls = node.tls.copy(realityPublicKey = it))) }, label = { Text("REALITY PublicKey") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.65f))
                            OutlinedTextField(node.tls.realityShortId, { onChange(node.copy(tls = node.tls.copy(realityShortId = it))) }, label = { Text("ShortId") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.weight(0.35f))
                        }
                        if (node.tls.realityPublicKey.isNotBlank()) {
                            OutlinedTextField(node.tls.realityMldsa65Verify, { onChange(node.copy(tls = node.tls.copy(realityMldsa65Verify = it))) }, label = { Text(nxT("ML-DSA-65 验签公钥 (可选)", "ML-DSA-65 verification key (optional)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                        }
                    }
                    if (supportsEch) {
                        val echModeNorm = node.tls.echMode.lowercase().ifBlank { if (node.tls.echConfig.isNotBlank()) "config" else "" }
                        Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                            listOf("" to nxT("关闭 ECH", "ECH off"), "dns" to "ECH: DNS", "config" to nxT("静态 ECH", "Static ECH")).forEach { (m, l) ->
                                EditorChoiceChip(l, echModeNorm == m) { onChange(node.copy(tls = node.tls.copy(echMode = m))) }
                            }
                        }
                        if (echModeNorm == "dns") {
                            OutlinedTextField(node.tls.echQueryServerName, { onChange(node.copy(tls = node.tls.copy(echQueryServerName = it))) }, label = { Text(nxT("ECH 查询域名 (可选)", "ECH query name (optional)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                        } else if (echModeNorm == "config") {
                            OutlinedTextField(node.tls.echConfig, { onChange(node.copy(tls = node.tls.copy(echConfig = it))) }, label = { Text("ECH Config (Base64)") }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                        }
                    }
                    OutlinedTextField(node.tls.certSha256.joinToString(","), { raw -> onChange(node.copy(tls = node.tls.copy(certSha256 = raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }))) }, label = { Text(nxT("证书 SHA256 (可选)", "Certificate SHA-256 (optional)")) }, shape = RoundedCornerShape(8.dp), singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(node.tls.caPem, { onChange(node.copy(tls = node.tls.copy(caPem = it))) }, label = { Text(nxT("自定义 CA PEM (可选)", "Custom CA PEM (optional)")) }, shape = RoundedCornerShape(8.dp), maxLines = 3, modifier = Modifier.fillMaxWidth())
                    if (proto == "openvpn-client" || proto == "openconnect") {
                        OutlinedTextField(node.tls.clientCertPem, { onChange(node.copy(tls = node.tls.copy(clientCertPem = it))) }, label = { Text(nxT("mTLS 客户端证书 PEM (可选)", "mTLS client certificate PEM (optional)")) }, shape = RoundedCornerShape(8.dp), maxLines = 3, modifier = Modifier.fillMaxWidth())
                        OutlinedTextField(node.tls.clientKeyPem, { onChange(node.copy(tls = node.tls.copy(clientKeyPem = it))) }, label = { Text(nxT("mTLS 客户端私钥 PEM (可选)", "mTLS client key PEM (optional)")) }, shape = RoundedCornerShape(8.dp), maxLines = 3, modifier = Modifier.fillMaxWidth())
                    }
                    if (supportsTlsFrag) {
                        HorizontalDivider(color = ext.hairline)
                        EditorSwitchRow(nxT("ClientHello 分片", "Fragment ClientHello"), node.tls.fragment) { onChange(node.copy(tls = node.tls.copy(fragment = it))) }
                        EditorSwitchRow(nxT("Record 分片", "Fragment TLS records"), node.tls.recordFragment) { onChange(node.copy(tls = node.tls.copy(recordFragment = it))) }
                    }
                }
            }
        }
    }

    if (usesMux) {
        Surface(shape = RoundedCornerShape(8.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                EditorSwitchRow(nxT("多路复用", "Multiplexing"), node.multiplex.enabled) { onChange(node.copy(multiplex = node.multiplex.copy(enabled = it, protocol = node.multiplex.protocol.ifBlank { "h2mux" }))) }
                if (node.multiplex.enabled) {
                    Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                        MUX_PROTOS.forEach { mp -> EditorChoiceChip(mp, node.multiplex.protocol.ifBlank { "h2mux" } == mp) { onChange(node.copy(multiplex = node.multiplex.copy(protocol = mp))) } }
                        EditorChoiceChip(nxT("填充", "Padding"), node.multiplex.padding) { onChange(node.copy(multiplex = node.multiplex.copy(padding = !node.multiplex.padding))) }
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
