package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.bridge.model.EndpointParser
import org.nexus.android.bridge.workspace.DnsConfig
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.ui.theme.NexusTheme

private val FULL_DNS_STRATEGIES = listOf(
    "prefer_ipv4" to "优先 IPv4",
    "prefer_ipv6" to "优先 IPv6",
    "ipv4_only" to "仅 IPv4",
    "ipv6_only" to "仅 IPv6",
)

internal fun formatHostsPairs(hosts: Map<String, String>): String =
    hosts.entries.joinToString(", ") { "${it.key}=${it.value}" }

internal fun parseHostsPairs(raw: String): Map<String, String> =
    raw.split(',', '\n')
        .mapNotNull { entry ->
            val trimmed = entry.trim()
            val eq = trimmed.indexOf('=')
            if (eq <= 0 || eq >= trimmed.lastIndex) null
            else trimmed.substring(0, eq).trim() to trimmed.substring(eq + 1).trim()
        }
        .filter { it.first.isNotEmpty() && it.second.isNotEmpty() }
        .toMap()

/**
 * Workspace v2 Structured DNS Card (100% KDL-unaware).
 * Dead v1 toggles (`parallel_query`, `fake_ip_global`, `direct_expected_rule_sets`) are removed.
 */
@Composable
internal fun DnsConfigurationCard(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val cur = state.document.dns

    var bootstrap by rememberSaveable(cur.simple.bootstrapDns) { mutableStateOf(cur.simple.bootstrapDns) }
    var directDns by rememberSaveable(cur.simple.directDns) { mutableStateOf(cur.simple.directDns.joinToString(", ")) }
    var remoteDns by rememberSaveable(cur.simple.remoteDns) { mutableStateOf(cur.simple.remoteDns.joinToString(", ")) }
    var remoteDetour by rememberSaveable(cur.simple.remoteDetourTarget) {
        mutableStateOf(cur.simple.remoteDetourTarget.ifBlank { WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID })
    }
    var strategy by rememberSaveable(cur.simple.strategy) { mutableStateOf(cur.simple.strategy) }
    var fakeIp by rememberSaveable(cur.simple.fakeIpEnabled) { mutableStateOf(cur.simple.fakeIpEnabled) }
    var fakeV4 by rememberSaveable(cur.simple.fakeIpV4Pool) { mutableStateOf(cur.simple.fakeIpV4Pool) }
    var fakeV6 by rememberSaveable(cur.simple.fakeIpV6Pool) { mutableStateOf(cur.simple.fakeIpV6Pool) }
    var blockAaaa by rememberSaveable(cur.simple.blockAaaa) { mutableStateOf(cur.simple.blockAaaa) }
    var blockSvcb by rememberSaveable(cur.simple.blockSvcbHttps) { mutableStateOf(cur.simple.blockSvcbHttps) }
    var useSysHosts by rememberSaveable(cur.simple.useSystemHosts) { mutableStateOf(cur.simple.useSystemHosts) }
    var hostsText by rememberSaveable(cur.simple.hosts) { mutableStateOf(formatHostsPairs(cur.simple.hosts)) }
    var showDetourPicker by rememberSaveable { mutableStateOf(false) }

    val detourOptions = remember(state.document) {
        buildRoutingTargetOptions(state.document).filterNot { it.id == "block" }
    }
    val detourLabel = remember(remoteDetour, state.document) {
        state.document.resolveTargetName(remoteDetour)
    }

    OpticalCard(cornerRadius = 16.dp) {
        Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Text("DNS 设置", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)

            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedTextField(bootstrap, { bootstrap = it }, label = { Text("引导 DNS") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.45f))
                OutlinedTextField(directDns, { directDns = it }, label = { Text("直连 DNS") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.55f))
            }
            OutlinedTextField(remoteDns, { remoteDns = it }, label = { Text("远程 DNS") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.fillMaxWidth())

            PickerTriggerRow(
                label = "远程前置",
                valueText = detourLabel,
                onClick = { showDetourPicker = true },
            )

            Row(modifier = Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FULL_DNS_STRATEGIES.forEach { (k, l) ->
                    EditorChoiceChip(l, strategy == k) { strategy = k }
                }
            }

            Surface(
                shape = RoundedCornerShape(12.dp),
                color = ext.wellSurface,
                border = BorderStroke(0.75.dp, ext.hairline),
                modifier = Modifier.fillMaxWidth(),
            ) {
                Column(modifier = Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    EditorSwitchRow("FakeIP", fakeIp) { fakeIp = it }
                    if (fakeIp) {
                        Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            OutlinedTextField(fakeV4, { fakeV4 = it }, label = { Text("IPv4 池") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(1f))
                            OutlinedTextField(
                                fakeV6,
                                { fakeV6 = it },
                                label = { Text("IPv6 池") },
                                placeholder = { Text("2001:2::/48") },
                                shape = RoundedCornerShape(10.dp),
                                singleLine = true,
                                modifier = Modifier.weight(1f),
                            )
                        }
                    }
                    HorizontalDivider(color = ext.hairline)
                    EditorSwitchRow("屏蔽 AAAA", blockAaaa) { blockAaaa = it }
                    HorizontalDivider(color = ext.hairline)
                    EditorSwitchRow("屏蔽 HTTPS / SVCB", blockSvcb) { blockSvcb = it }
                    HorizontalDivider(color = ext.hairline)
                    EditorSwitchRow("系统 Hosts", useSysHosts) { useSysHosts = it }
                }
            }

            OutlinedTextField(
                value = hostsText,
                onValueChange = { hostsText = it },
                label = { Text("静态 Hosts") },
                placeholder = { Text("router.local=192.168.1.1") },
                shape = RoundedCornerShape(10.dp),
                singleLine = true,
                modifier = Modifier.fillMaxWidth(),
            )

            Button(
                shape = RoundedCornerShape(10.dp),
                modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp),
                onClick = {
                    val resolvedV6 = fakeV6.trim().ifEmpty { "2001:2::/48" }
                    if (fakeIp && !EndpointParser.isValidFakeIpv6Pool(resolvedV6)) {
                        onFeedback("IPv6 池无效")
                        return@Button
                    }
                    val next = DnsConfig(
                        mode = "simple",
                        simple = cur.simple.copy(
                            bootstrapDns = bootstrap.trim().ifEmpty { "223.5.5.5" },
                            directDns = directDns.split(',').map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("local") },
                            remoteDns = remoteDns.split(',').map { it.trim() }.filter { it.isNotEmpty() }.ifEmpty { listOf("https://1.1.1.1/dns-query") },
                            remoteDetourTarget = remoteDetour.ifBlank { WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID },
                            fakeIpEnabled = fakeIp,
                            fakeIpV4Pool = fakeV4.trim().ifEmpty { "198.18.0.0/16" },
                            fakeIpV6Pool = resolvedV6,
                            blockAaaa = blockAaaa,
                            blockSvcbHttps = blockSvcb,
                            useSystemHosts = useSysHosts,
                            hosts = parseHostsPairs(hostsText),
                            strategy = strategy,
                        ),
                        rawKdl = cur.rawKdl,
                    )
                    scope.launch { onFeedback(actions.onUpdateDns(next)) }
                },
            ) { Text("保存", fontWeight = FontWeight.Bold) }
        }
    }

    if (showDetourPicker) {
        SingleTargetPickerModal(
            title = "选择远程前置",
            options = detourOptions,
            selectedId = remoteDetour,
            onSelect = { remoteDetour = it },
            onDismiss = { showDetourPicker = false },
        )
    }
}
