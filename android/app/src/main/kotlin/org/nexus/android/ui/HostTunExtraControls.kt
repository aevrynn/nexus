package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.input.TextFieldState
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedSecureTextField
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.AndroidRunMode
import org.nexus.android.bridge.workspace.HostInboundConfig
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

private val UDP_MAPPING_OPTIONS = listOf(
    "endpoint-independent" to "EIM",
    "address-dependent" to "ADM",
    "address-port-dependent" to "APDM",
)

private val UDP_FILTERING_OPTIONS = listOf(
    "" to "默认 (严格)",
    "endpoint-independent" to "EIF",
    "address-dependent" to "ADF",
    "address-port-dependent" to "APDF",
)

/**
 * Explicit per-inbound HTTP/SOCKS5 credentials section (honoring M-6 zero-legacy LAN auth).
 * Passwords are stored strictly in `0600` `.sync-secrets.json` (`inbound_passwords`), never SQLite.
 */
@Composable
internal fun LanAuthSection(
    hostConfig: AndroidHostConfig,
    onApplyAuth: (AndroidHostConfig) -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val currentProxy = hostConfig.inbounds.firstOrNull { !it.type.equals("tun", true) && (it.username.isNotEmpty() || it.password.isNotEmpty()) }
    val savedUser = currentProxy?.username.orEmpty()
    val savedPass = currentProxy?.password.orEmpty()
    var userDraft by retain(savedUser) { mutableStateOf(savedUser) }
    val passDraft = retain(savedPass) { TextFieldState(savedPass) }
    val dirty = userDraft.trim() != savedUser || !passDraft.text.contentEquals(savedPass)

    Surface(
        shape = RoundedCornerShape(12.dp),
        color = ext.wellSurface,
        border = BorderStroke(0.75.dp, ext.hairline),
        modifier = modifier.fillMaxWidth(),
    ) {
        Column(
            modifier = Modifier.fillMaxWidth().padding(12.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Text(
                text = nxT("本地入站认证（可选）", "Inbound Auth (Optional)"),
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = userDraft,
                    onValueChange = { userDraft = it },
                    label = { Text(nxT("用户名", "Username"), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    shape = RoundedCornerShape(10.dp),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                OutlinedSecureTextField(
                    state = passDraft,
                    label = { Text(nxT("密码", "Password"), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                    shape = RoundedCornerShape(10.dp),
                    modifier = Modifier.weight(1f),
                )
            }
            if (dirty) {
                FilledTonalButton(
                    onClick = { onApplyAuth(applyExplicitInboundCredentials(hostConfig, userDraft.trim(), passDraft.text.toString())) },
                    shape = RoundedCornerShape(10.dp),
                    contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp),
                    modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Text(nxT("保存认证", "Save Credentials"), maxLines = 1)
                }
            }
        }
    }
}

internal fun applyExplicitInboundCredentials(
    host: AndroidHostConfig,
    username: String,
    password: String,
): AndroidHostConfig {
    val a = host.android
    val base = if (host.inbounds.isNotEmpty()) host.inbounds else buildList {
        if (a.runMode == AndroidRunMode.VPN) {
            val safeUdpFilter = a.udpFiltering.trim().lowercase().takeUnless { it == "default" }.orEmpty()
            add(HostInboundConfig(tag = "tun-in", type = "tun", enabled = true, mtu = a.tunMtu.coerceIn(1280, 9000), routeExclude = a.routeExcludeCidrs, udpMapping = a.udpMapping, udpFiltering = safeUdpFilter))
        }
        if (a.enableLocalProxy) add(HostInboundConfig(tag = "local-mixed", type = "mixed", enabled = true, listen = a.localListen.ifBlank { "127.0.0.1:10808" }, allowLan = a.allowLan))
        if (a.enableHttp && a.httpListen.isNotBlank()) add(HostInboundConfig(tag = "local-http", type = "http", enabled = true, listen = a.httpListen, allowLan = a.allowLan))
        if (a.enableSocks && a.socksListen.isNotBlank()) add(HostInboundConfig(tag = "local-socks", type = "socks5", enabled = true, listen = a.socksListen, allowLan = a.allowLan))
    }
    val managed = setOf("local-mixed", "local-http", "local-socks")
    val next = base.map { inb ->
        if (inb.tag in managed) inb.copy(username = username, password = password) else inb
    }
    return host.copy(inbounds = next)
}

/**
 * Advanced TUN route exclusions (`routeExcludeCidrs`) and NAT UDP mapping / filtering selectors.
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun TunAdvancedRoutingSection(
    host: AndroidHostSection,
    onApplyExcludeCidrs: (List<String>) -> Unit,
    onSelectUdpMapping: (String) -> Unit,
    onSelectUdpFiltering: (String) -> Unit,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val savedCidrs = host.routeExcludeCidrs.joinToString(", ")
    var cidrsDraft by rememberSaveable(savedCidrs) { mutableStateOf(savedCidrs) }
    val parsedDraft = cidrsDraft.split(',', '\n', ';', ' ').map { it.trim() }.filter { it.isNotEmpty() }.distinct()
    val cidrsDirty = parsedDraft != host.routeExcludeCidrs

    Column(
        modifier = modifier.fillMaxWidth().padding(horizontal = 12.dp, vertical = 10.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = nxT("排除路由 CIDR", "Exclude Route CIDRs"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                OutlinedTextField(
                    value = cidrsDraft,
                    onValueChange = { cidrsDraft = it },
                    placeholder = { Text("192.168.0.0/16, 10.0.0.0/8", style = NexusNumericStyles.monoBadge) },
                    shape = RoundedCornerShape(10.dp),
                    singleLine = true,
                    modifier = Modifier.weight(1f),
                )
                if (cidrsDirty) {
                    FilledTonalButton(
                        onClick = { onApplyExcludeCidrs(parsedDraft) },
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.heightIn(min = 48.dp),
                    ) { Text(nxT("应用", "Apply"), maxLines = 1) }
                }
            }
        }

        HorizontalDivider(color = ext.hairline)

        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = nxT("UDP NAT 映射", "UDP NAT Mapping"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                UDP_MAPPING_OPTIONS.forEach { (wire, label) ->
                    EditorChoiceChip(
                        label = label,
                        selected = host.udpMapping.equals(wire, ignoreCase = true),
                        onClick = { onSelectUdpMapping(wire) },
                    )
                }
            }
        }

        Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(
                text = nxT("UDP NAT 过滤", "UDP NAT Filtering"),
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FlowRow(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(6.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                val normFilter = host.udpFiltering.trim().lowercase().takeUnless { it == "default" }.orEmpty()
                UDP_FILTERING_OPTIONS.forEach { (wire, label) ->
                    EditorChoiceChip(
                        label = label,
                        selected = normFilter == wire,
                        onClick = { onSelectUdpFiltering(wire) },
                    )
                }
            }
        }
    }
}

/**
 * Compact About card for Settings showing app version and local control status.
 */
@Composable
internal fun AboutSettingsCard(
    running: Boolean,
    controlListen: String,
    modifier: Modifier = Modifier,
) {
    val ext = NexusTheme.colors
    val context = LocalContext.current
    val versionName = runCatching {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName.orEmpty()
    }.getOrDefault("").ifBlank { "1.0" }

    OpticalCard(cornerRadius = 16.dp, modifier = modifier.fillMaxWidth()) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = nxT("关于 Nexus", "About Nexus"),
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                )
                StatusPill(
                    text = "v$versionName",
                    containerColor = ext.wellSurface,
                    contentColor = MaterialTheme.colorScheme.onSurfaceVariant,
                    mono = true,
                )
            }
            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                        Text(nxT("引擎状态", "Core Status"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        Text(
                            text = if (running) nxT("运行中", "Running") else nxT("已停止", "Stopped"),
                            style = NexusNumericStyles.monoBadge,
                            fontWeight = FontWeight.Bold,
                            color = if (running) ext.success else ext.muted,
                        )
                    }
                    if (controlListen.isNotBlank()) {
                        HorizontalDivider(color = ext.hairline)
                        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
                            Text(nxT("本地控制", "Local Control"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            Text(controlListen, style = NexusNumericStyles.monoBadge, color = MaterialTheme.colorScheme.onSurface)
                        }
                    }
                }
            }
        }
    }
}
