package org.nexus.android.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.TAILSCALE_CONTROL_URL
import org.nexus.android.ui.theme.NexusTheme

/**
 * L3 Endpoint protocol fields for Android NodeConfig editor:
 * WireGuard, Tailscale, OpenVPN Client (with `.ovpn` import shortcut), OpenConnect, and MASQUE Client.
 */
@Composable
internal fun EndpointProtocolFields(
    proto: String,
    node: NodeConfig,
    onChange: (NodeConfig) -> Unit,
    onRequestImportOvpn: () -> Unit = {},
) {
    val ext = NexusTheme.colors
    when (proto) {
        "wireguard" -> {
            OutlinedTextField(
                node.password,
                { onChange(node.copy(password = it)) },
                label = { Text(nxT("本机私钥 (Base64)", "Local private key (Base64)")) },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                node.extra.wgPeerPublicKey,
                { onChange(node.copy(extra = node.extra.copy(wgPeerPublicKey = it))) },
                label = { Text(nxT("对端公钥 (Base64)", "Peer public key (Base64)")) },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    node.extra.wgLocalAddresses.joinToString(", "),
                    { raw ->
                        onChange(node.copy(extra = node.extra.copy(wgLocalAddresses = splitCsvList(raw))))
                    },
                    label = { Text(nxT("本地地址 CIDR", "Local address (CIDR)")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.65f),
                )
                OutlinedTextField(
                    (node.extra.wgMtu.takeIf { it > 0 } ?: 1420).toString(),
                    { onChange(node.copy(extra = node.extra.copy(wgMtu = it.filter(Char::isDigit).toIntOrNull() ?: 1420))) },
                    label = { Text("MTU") },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.35f),
                )
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    node.extra.wgPresharedKey,
                    { onChange(node.copy(extra = node.extra.copy(wgPresharedKey = it))) },
                    label = { Text(nxT("预共享密钥", "Pre-shared key")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.6f),
                )
                OutlinedTextField(
                    node.extra.wgReserved,
                    { onChange(node.copy(extra = node.extra.copy(wgReserved = it))) },
                    label = { Text(nxT("Reserved (如 1,2,3)", "Reserved (e.g. 1,2,3)")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.4f),
                )
            }
        }

        "tailscale" -> {
            OutlinedTextField(
                node.extra.tsAuthKey.ifEmpty { node.password },
                { onChange(node.copy(password = "", extra = node.extra.copy(tsAuthKey = it))) },
                label = { Text(nxT("授权密钥（可选）", "Auth key (optional)")) },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
                visualTransformation = PasswordVisualTransformation(),
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                node.extra.tsControlUrl,
                { onChange(node.copy(extra = node.extra.copy(tsControlUrl = it))) },
                label = { Text(nxT("控制服务器地址", "Control URL")) },
                placeholder = { Text(TAILSCALE_CONTROL_URL) },
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    node.extra.tsHostname,
                    { onChange(node.copy(extra = node.extra.copy(tsHostname = it))) },
                    label = { Text(nxT("主机名", "Hostname")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.5f),
                )
                OutlinedTextField(
                    node.extra.tsExitNode,
                    { onChange(node.copy(extra = node.extra.copy(tsExitNode = it))) },
                    label = { Text(nxT("出口设备", "Exit node")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.5f),
                )
            }
            OutlinedTextField(
                node.extra.tsAdvertiseRoutes.joinToString(", "),
                { raw -> onChange(node.copy(extra = node.extra.copy(tsAdvertiseRoutes = splitCsvList(raw)))) },
                label = { Text(nxT("宣告子网 CIDR", "Advertised subnets (CIDR)")) },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                EditorChoiceChip(nxT("接受路由", "Accept routes"), node.extra.tsAcceptRoutes) {
                    onChange(node.copy(extra = node.extra.copy(tsAcceptRoutes = !node.extra.tsAcceptRoutes)))
                }
                EditorChoiceChip(nxT("允许局域网", "Allow LAN access"), node.extra.tsExitNodeAllowLan) {
                    onChange(node.copy(extra = node.extra.copy(tsExitNodeAllowLan = !node.extra.tsExitNodeAllowLan)))
                }
                EditorChoiceChip(nxT("临时设备", "Ephemeral device"), node.extra.tsEphemeral) {
                    onChange(node.copy(extra = node.extra.copy(tsEphemeral = !node.extra.tsEphemeral)))
                }
            }
        }

        "openvpn-client" -> {
            OutlinedButton(
                onClick = onRequestImportOvpn,
                shape = RoundedCornerShape(8.dp),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Text(nxT("导入 .ovpn 配置", "Import .ovpn"), fontWeight = FontWeight.SemiBold)
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                EditorChoiceChip("UDP", node.extra.ovpnTransport != "tcp") {
                    onChange(node.copy(extra = node.extra.copy(ovpnTransport = "udp")))
                }
                EditorChoiceChip("TCP", node.extra.ovpnTransport == "tcp") {
                    onChange(node.copy(extra = node.extra.copy(ovpnTransport = "tcp")))
                }
                listOf("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305").forEach { c ->
                    EditorChoiceChip(c, node.extra.ovpnCipher.ifBlank { "AES-256-GCM" } == c) {
                        onChange(node.copy(extra = node.extra.copy(ovpnCipher = c)))
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    node.username,
                    { onChange(node.copy(username = it)) },
                    label = { Text(nxT("用户名", "Username")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedTextField(
                    node.password,
                    { onChange(node.copy(password = it)) },
                    label = { Text(nxT("密码", "Password")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                listOf("" to nxT("无静态密钥", "No static key"), "tls-auth" to "tls-auth", "tls-crypt" to "tls-crypt", "tls-crypt-v2" to "tls-crypt-v2").forEach { (k, l) ->
                    EditorChoiceChip(l, node.extra.ovpnTlsAuthMode == k) {
                        onChange(node.copy(extra = node.extra.copy(ovpnTlsAuthMode = k)))
                    }
                }
            }
            if (node.extra.ovpnTlsAuthMode.isNotEmpty()) {
                OutlinedTextField(
                    node.extra.ovpnStaticKeyPem,
                    { onChange(node.copy(extra = node.extra.copy(ovpnStaticKeyPem = it))) },
                    label = { Text(nxT("静态密钥 PEM (${node.extra.ovpnTlsAuthMode})", "Static key PEM (${node.extra.ovpnTlsAuthMode})")) },
                    shape = RoundedCornerShape(8.dp),
                    maxLines = 4,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    node.extra.ovpnMtu.takeIf { it > 0 }?.toString().orEmpty(),
                    { onChange(node.copy(extra = node.extra.copy(ovpnMtu = it.filter(Char::isDigit).toIntOrNull() ?: 0))) },
                    label = { Text("MTU") },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.5f),
                )
                OutlinedTextField(
                    node.extra.ovpnMssFix.takeIf { it > 0 }?.toString().orEmpty(),
                    { onChange(node.copy(extra = node.extra.copy(ovpnMssFix = it.filter(Char::isDigit).toIntOrNull() ?: 0))) },
                    label = { Text("MSSFix") },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.5f),
                )
            }
        }

        "openconnect" -> {
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    node.username,
                    { onChange(node.copy(username = it)) },
                    label = { Text(nxT("用户名", "Username")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedTextField(
                    node.password,
                    { onChange(node.copy(password = it)) },
                    label = { Text(nxT("密码", "Password")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    node.extra.ocGroup,
                    { onChange(node.copy(extra = node.extra.copy(ocGroup = it))) },
                    label = { Text(nxT("认证组", "Authentication group")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.65f),
                )
                OutlinedTextField(
                    node.extra.ocMtu.takeIf { it > 0 }?.toString().orEmpty(),
                    { onChange(node.copy(extra = node.extra.copy(ocMtu = it.filter(Char::isDigit).toIntOrNull() ?: 0))) },
                    label = { Text("MTU") },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.35f),
                )
            }
            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                EditorChoiceChip("DTLS", node.extra.ocDtls) {
                    onChange(node.copy(extra = node.extra.copy(ocDtls = !node.extra.ocDtls)))
                }
                listOf("" to nxT("无 OTP", "No OTP"), "totp" to "TOTP", "hotp" to "HOTP").forEach { (k, l) ->
                    EditorChoiceChip(l, node.extra.ocTokenMode == k) {
                        onChange(node.copy(extra = node.extra.copy(ocTokenMode = k)))
                    }
                }
            }
            if (node.extra.ocTokenMode.isNotEmpty()) {
                OutlinedTextField(
                    node.extra.ocTokenSecret,
                    { onChange(node.copy(extra = node.extra.copy(ocTokenSecret = it))) },
                    label = { Text("OTP Secret") },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }

        "masque", "masque-client" -> {
            val isMasqueIp = proto == "masque-client" || node.extra.masqueMode == "connect-ip"
            if (proto == "masque") {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    EditorChoiceChip("CONNECT-UDP", !isMasqueIp) {
                        onChange(node.copy(extra = node.extra.copy(masqueMode = "connect-udp")))
                    }
                    EditorChoiceChip("CONNECT-IP", isMasqueIp) {
                        onChange(node.copy(extra = node.extra.copy(masqueMode = "connect-ip")))
                    }
                }
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(
                    node.extra.masqueAuthority,
                    { onChange(node.copy(extra = node.extra.copy(masqueAuthority = it))) },
                    label = { Text("Authority") },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.55f),
                )
                OutlinedTextField(
                    node.password,
                    { onChange(node.copy(password = it)) },
                    label = { Text(nxT("私钥 / Bearer", "Private key or bearer token")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.weight(0.45f),
                )
            }
            if (isMasqueIp) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(
                        node.extra.masquePath,
                        { onChange(node.copy(extra = node.extra.copy(masquePath = it))) },
                        label = { Text(nxT("URI 模板路径", "URI template path")) },
                        shape = RoundedCornerShape(8.dp),
                        singleLine = true,
                        modifier = Modifier.weight(0.65f),
                    )
                    OutlinedTextField(
                        node.extra.masqueMtu.takeIf { it > 0 }?.toString().orEmpty(),
                        { onChange(node.copy(extra = node.extra.copy(masqueMtu = it.filter(Char::isDigit).toIntOrNull() ?: 0))) },
                        label = { Text("MTU") },
                        shape = RoundedCornerShape(8.dp),
                        singleLine = true,
                        modifier = Modifier.weight(0.35f),
                    )
                }
                OutlinedTextField(
                    node.extra.masqueLocalAddresses.joinToString(", "),
                    { raw -> onChange(node.copy(extra = node.extra.copy(masqueLocalAddresses = splitCsvList(raw)))) },
                    label = { Text(nxT("CONNECT-IP 本地地址 CIDR", "CONNECT-IP local address (CIDR)")) },
                    shape = RoundedCornerShape(8.dp),
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            OutlinedTextField(
                node.extra.masqueRemotePublicKey,
                { onChange(node.copy(extra = node.extra.copy(masqueRemotePublicKey = it))) },
                label = { Text(nxT("服务端公钥 (可选)", "Server public key (optional)")) },
                shape = RoundedCornerShape(8.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }

    val isL3 = NodeConfig.isL3EndpointProtocol(proto) || (proto == "masque" && node.extra.masqueMode == "connect-ip")
    val isMasqueIp = proto == "masque-client" || (proto == "masque" && node.extra.masqueMode == "connect-ip")
    if (isL3 && proto != "tailscale") {
        Surface(shape = RoundedCornerShape(8.dp), color = ext.wellSurface, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.fillMaxWidth().padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(nxT("端点选项", "Endpoint options"), style = MaterialTheme.typography.labelMedium, fontWeight = FontWeight.SemiBold, color = MaterialTheme.colorScheme.onSurfaceVariant)
                EditorSwitchRow(nxT("系统接口", "System interface"), node.extra.endpointSystem) { enabled ->
                    onChange(node.copy(extra = node.extra.copy(
                        endpointSystem = enabled,
                        endpointOnDemand = node.extra.endpointOnDemand && (proto == "wireguard" || (isMasqueIp && !enabled)),
                    )))
                }
                if (proto == "wireguard" || (isMasqueIp && !node.extra.endpointSystem)) {
                    EditorSwitchRow(nxT("按需启动", "Start on demand"), node.extra.endpointOnDemand) { enabled ->
                        onChange(node.copy(extra = node.extra.copy(endpointOnDemand = enabled)))
                    }
                }
                if (node.extra.endpointSystem) {
                    OutlinedTextField(
                        node.extra.endpointInterfaceName,
                        { onChange(node.copy(extra = node.extra.copy(endpointInterfaceName = it))) },
                        label = { Text(nxT("接口名称", "Interface name")) },
                        shape = RoundedCornerShape(8.dp),
                        singleLine = true,
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            }
        }
    }
}

private fun splitCsvList(raw: String): List<String> =
    raw.split(',').map { it.trim() }.filter { it.isNotEmpty() }
