package org.nexus.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.retain.retain
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import kotlinx.coroutines.launch
import org.nexus.android.R
import org.nexus.android.bridge.workspace.RuleSetAsset
import org.nexus.android.ui.theme.NexusNumericStyles
import org.nexus.android.ui.theme.NexusTheme

private val DOMAIN_STRATEGIES = listOf(
    "as-is" to "保持",
    "ip-if-non-match" to "未命中解析",
    "ip-on-demand" to "按需解析",
)

private fun formatRuleScopeLabel(scope: String): String = when (scope.trim().lowercase()) {
    "routing_only" -> "仅路由"
    "dns_only" -> "仅 DNS"
    else -> "路由+DNS"
}

private fun formatRuleSetSourceLabel(sourceType: String): String = when (sourceType.trim().lowercase()) {
    "remote" -> "远程"
    "local" -> "本地"
    else -> sourceType
}

/**
 * Routing -> Schemes (`方案`) pane:
 * Switch, create, duplicate, delete `RoutingSchemeItem`, set arbitrary `defaultTarget` & `domainStrategy`.
 * Orthogonal to `Rule | Global | Direct` mode (switching resets Mode -> `rule`).
 */
@OptIn(ExperimentalLayoutApi::class)
@Composable
internal fun RoutingSchemesPane(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    onFeedback: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val doc = state.document
    val active = doc.activeRoutingScheme()

    var newSchemeName by rememberSaveable { mutableStateOf("") }
    var showDefaultTargetPicker by rememberSaveable { mutableStateOf(false) }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        OpticalCard(cornerRadius = 16.dp) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("路由方案", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)

                doc.routingSchemes.forEach { scheme ->
                    val isSelected = scheme.id == active.id
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = if (isSelected) MaterialTheme.colorScheme.primary.copy(alpha = if (ext.isDark) 0.16f else 0.10f) else ext.wellSurface,
                        border = if (isSelected) BorderStroke(1.5.dp, MaterialTheme.colorScheme.primary) else BorderStroke(0.75.dp, ext.hairline),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(end = 6.dp),
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Column(
                                modifier = Modifier
                                    .weight(1f)
                                    .heightIn(min = 52.dp)
                                    .clip(RoundedCornerShape(12.dp))
                                    .clickable { scope.launch { onFeedback(actions.onSelectRoutingScheme(scheme.id)) } }
                                    .padding(start = 14.dp, end = 6.dp, top = 10.dp, bottom = 10.dp),
                                verticalArrangement = Arrangement.spacedBy(2.dp, Alignment.CenterVertically),
                            ) {
                                Text(
                                    text = scheme.name,
                                    style = MaterialTheme.typography.titleSmall,
                                    fontWeight = if (isSelected) FontWeight.Bold else FontWeight.SemiBold,
                                    color = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                val defaultLabel = formatCanonicalGroupLabel(scheme.defaultTarget, doc.resolveTargetName(scheme.defaultTarget))
                                val summaryText = if (defaultLabel == "默认") "${scheme.rules.size} 条 · 默认出口" else "${scheme.rules.size} 条 · 默认 $defaultLabel"
                                Text(
                                    text = summaryText,
                                    style = NexusNumericStyles.monoBadge,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                            }
                            IconButton(onClick = { scope.launch { onFeedback(actions.onDuplicateRoutingScheme(scheme.id)) } }) {
                                Icon(painterResource(R.drawable.ic_copy), "复制", tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                            if (doc.routingSchemes.size > 1) {
                                IconButton(onClick = { scope.launch { onFeedback(actions.onDeleteRoutingScheme(scheme.id)) } }) {
                                    Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                                }
                            }
                        }
                    }
                }

                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(
                        value = newSchemeName,
                        onValueChange = { newSchemeName = it },
                        placeholder = { Text("方案名称") },
                        shape = RoundedCornerShape(10.dp),
                        singleLine = true,
                        modifier = Modifier.weight(1f),
                    )
                    FilledTonalButton(
                        enabled = newSchemeName.isNotBlank(),
                        shape = RoundedCornerShape(10.dp),
                        modifier = Modifier.heightIn(min = 48.dp),
                        onClick = {
                            val n = newSchemeName.trim()
                            newSchemeName = ""
                            scope.launch {
                                onFeedback(actions.onCreateRoutingScheme(n, active.domainStrategy, active.defaultTarget))
                            }
                        },
                    ) { Text("新建") }
                }
            }
        }

        OpticalCard(cornerRadius = 16.dp) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                PickerTriggerRow(
                    label = "默认出站",
                    valueText = formatCanonicalGroupLabel(active.defaultTarget, doc.resolveTargetName(active.defaultTarget)),
                    onClick = { showDefaultTargetPicker = true },
                )
                Text("域名策略", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                FlowRow(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    verticalArrangement = Arrangement.spacedBy(6.dp),
                ) {
                    DOMAIN_STRATEGIES.forEach { (k, l) ->
                        EditorChoiceChip(l, active.domainStrategy.ifBlank { "as-is" } == k) {
                            scope.launch {
                                onFeedback(actions.onUpdateRoutingScheme(active.id, k, active.defaultTarget))
                            }
                        }
                    }
                }
            }
        }
    }

    if (showDefaultTargetPicker) {
        SingleTargetPickerModal(
            title = "选择默认出站",
            options = remember(doc) { buildRoutingTargetOptions(doc) },
            selectedId = active.defaultTarget,
            onSelect = { targetId ->
                scope.launch {
                    onFeedback(actions.onUpdateRoutingScheme(active.id, active.domainStrategy, targetId))
                }
            },
            onDismiss = { showDefaultTargetPicker = false },
        )
    }
}

/**
 * Routing -> Rules (`规则`) pane: rules table + rule-sets manager.
 */
@Composable
internal fun RoutingRulesPane(
    state: WorkspaceUiState,
    actions: WorkspaceUiActions,
    onOpenAddRuleModal: () -> Unit,
    onOpenDiagnostics: (() -> Unit)? = null,
    onProbeDomain: ((String) -> Unit)? = null,
    onFeedback: (String) -> Unit,
) {
    val scope = rememberCoroutineScope()
    val ext = NexusTheme.colors
    val doc = state.document
    val active = doc.activeRoutingScheme()

    var rsTag by retain { mutableStateOf("") }
    var rsFormat by retain { mutableStateOf("srs") }
    var rsUrl by retain { mutableStateOf("") }
    var rsIntervalMin by retain { mutableStateOf("1440") }
    var quickProbeInput by rememberSaveable { mutableStateOf("") }

    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        OpticalCard(cornerRadius = 16.dp) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onOpenAddRuleModal, shape = RoundedCornerShape(10.dp), modifier = Modifier.weight(1f).heightIn(min = 48.dp)) {
                        Icon(painterResource(R.drawable.ic_add), null, Modifier.size(16.dp))
                        Spacer(Modifier.width(4.dp))
                        Text(nxT("添加规则", "Add Rule"))
                    }
                    if (onOpenDiagnostics != null) {
                        OutlinedButton(onClick = onOpenDiagnostics, shape = RoundedCornerShape(10.dp), modifier = Modifier.weight(1f).heightIn(min = 48.dp)) {
                            Icon(painterResource(R.drawable.ic_search), null, Modifier.size(15.dp))
                            Spacer(Modifier.width(4.dp))
                            Text(nxT("规则诊断", "Diagnostics"))
                        }
                    }
                }
                if (onProbeDomain != null) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        OutlinedTextField(
                            value = quickProbeInput,
                            onValueChange = { quickProbeInput = it },
                            placeholder = { Text(nxT("输入域名或 IP 快速测试命中…", "Test domain or IP match…"), maxLines = 1, overflow = TextOverflow.Ellipsis) },
                            shape = RoundedCornerShape(10.dp),
                            singleLine = true,
                            modifier = Modifier.weight(1f),
                        )
                        FilledTonalButton(
                            enabled = quickProbeInput.trim().isNotEmpty(),
                            onClick = { onProbeDomain(quickProbeInput.trim()) },
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.heightIn(min = 48.dp),
                        ) { Text(nxT("探测", "Test"), maxLines = 1) }
                    }
                }

                if (active.rules.isEmpty()) {
                    Text(nxT("暂无规则", "No rules"), style = MaterialTheme.typography.bodySmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                } else {
                    active.rules.forEachIndexed { idx, r ->
                        val matchSummary = when {
                            r.domains.isNotEmpty() -> r.domains.joinToString(", ")
                            r.ips.isNotEmpty() -> r.ips.joinToString(", ")
                            r.ruleSets.isNotEmpty() -> "@" + r.ruleSets.joinToString(", @")
                            r.androidPackages.isNotEmpty() -> "pkg:" + r.androidPackages.joinToString(",")
                            r.ports.isNotEmpty() -> "port:" + r.ports.joinToString(",")
                            r.protocols.isNotEmpty() -> "proto:" + r.protocols.joinToString(",")
                            else -> r.networks.joinToString(",")
                        }
                        val targetLabel = formatCanonicalGroupLabel(r.target, doc.resolveTargetName(r.target))
                        val isDirectTarget = targetLabel == "直连" || r.target.equals("direct", ignoreCase = true)
                        val probeDomain = remember(r.domains) { extractProbeDomainFromRule(r) }
                        Surface(
                            shape = RoundedCornerShape(12.dp),
                            color = ext.wellSurface,
                            border = BorderStroke(0.75.dp, ext.hairline),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Row(
                                modifier = Modifier.fillMaxWidth().heightIn(min = 52.dp).padding(start = 12.dp, end = 6.dp, top = 6.dp, bottom = 6.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Switch(
                                    checked = r.enabled,
                                    enabled = !r.locked,
                                    onCheckedChange = { en -> scope.launch { onFeedback(actions.onToggleRoutingRule(r.id, en)) } },
                                )
                                val rowMod = if (probeDomain != null && onProbeDomain != null) {
                                    Modifier
                                        .weight(1f)
                                        .heightIn(min = 48.dp)
                                        .clip(RoundedCornerShape(9.dp))
                                        .clickable { onProbeDomain(probeDomain) }
                                        .padding(horizontal = 4.dp, vertical = 4.dp)
                                } else {
                                    Modifier.weight(1f)
                                }
                                Column(
                                    modifier = rowMod,
                                    verticalArrangement = Arrangement.Center,
                                ) {
                                    Text("#${idx + 1} · ${matchSummary.ifBlank { "规则" }}", style = NexusNumericStyles.monoBadge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                    val scopeSuffix = buildString {
                                        append(formatRuleScopeLabel(r.scope))
                                        if (r.tlsFragment) append(" · TLS 分片")
                                        if (probeDomain != null && onProbeDomain != null) append(" · 点击探测")
                                    }
                                    Text(
                                        text = scopeSuffix,
                                        style = MaterialTheme.typography.labelSmall,
                                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                                if (r.targetMissing) {
                                    StatusPill("目标缺失", ext.dangerContainer, ext.danger)
                                } else {
                                    StatusPill(
                                        text = targetLabel,
                                        containerColor = if (isDirectTarget) ext.successContainer else ext.cardSurface,
                                        contentColor = if (isDirectTarget) ext.success else MaterialTheme.colorScheme.primary,
                                    )
                                }
                                if (!r.locked) {
                                    IconButton(onClick = { scope.launch { onFeedback(actions.onDeleteRoutingRule(r.id)) } }) {
                                        Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        OpticalCard(cornerRadius = 16.dp) {
            Column(modifier = Modifier.padding(18.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                Text("规则集", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    EditorChoiceChip("srs", rsFormat == "srs") { rsFormat = "srs" }
                    EditorChoiceChip("nxmm", rsFormat == "nxmm") { rsFormat = "nxmm" }
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    OutlinedTextField(rsTag, { rsTag = it }, label = { Text("标签") }, placeholder = { Text("geosite-cn") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.42f))
                    OutlinedTextField(rsUrl, { rsUrl = it }, label = { Text("规则集 URL") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.58f))
                }
                Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp), verticalAlignment = Alignment.CenterVertically) {
                    OutlinedTextField(rsIntervalMin, { rsIntervalMin = it.filter(Char::isDigit) }, label = { Text("更新间隔 (分)") }, shape = RoundedCornerShape(10.dp), singleLine = true, modifier = Modifier.weight(0.5f))
                    FilledTonalButton(
                        enabled = rsTag.isNotBlank() && rsUrl.isNotBlank(),
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 10.dp),
                        modifier = Modifier.weight(0.5f).heightIn(min = 48.dp),
                        onClick = {
                            val asset = RuleSetAsset(
                                tag = rsTag.trim(),
                                sourceType = "remote",
                                format = rsFormat,
                                path = "",
                                url = rsUrl.trim(),
                                updateIntervalMs = (rsIntervalMin.toLongOrNull() ?: 1440L) * 60_000L,
                            )
                            rsTag = ""; rsUrl = ""
                            scope.launch { onFeedback(actions.onSaveRuleSetAsset(asset)) }
                        },
                    ) { Text("添加") }
                }

                doc.ruleSets.forEach { rs ->
                    Surface(
                        shape = RoundedCornerShape(12.dp),
                        color = ext.wellSurface,
                        border = BorderStroke(0.75.dp, ext.hairline),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Row(modifier = Modifier.fillMaxWidth().heightIn(min = 50.dp).padding(start = 12.dp, end = 6.dp, top = 6.dp, bottom = 6.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                            StatusPill("@${rs.tag}", ext.telemetryDownloadContainer, ext.telemetryDownload, mono = true)
                            Column(modifier = Modifier.weight(1f)) {
                                val displaySource = rs.url.ifBlank {
                                    rs.path.substringAfterLast('/').substringAfterLast('\\').ifBlank { "本地规则集" }
                                }
                                Text(displaySource, style = NexusNumericStyles.monoBadge, maxLines = 1, overflow = TextOverflow.Ellipsis)
                                Text("${rs.format.uppercase()} · ${formatRuleSetSourceLabel(rs.sourceType)}", style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
                            }
                            IconButton(onClick = { scope.launch { onFeedback(actions.onDeleteRuleSetAsset(rs.tag)) } }) {
                                Icon(painterResource(R.drawable.ic_delete), "删除", tint = ext.muted, modifier = Modifier.size(18.dp))
                            }
                        }
                    }
                }
            }
        }
    }
}
