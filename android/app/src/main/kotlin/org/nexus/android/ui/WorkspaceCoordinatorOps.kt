package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.DnsConfig
import org.nexus.android.bridge.workspace.RawConfigItem
import org.nexus.android.bridge.workspace.RoutingRuleItem
import org.nexus.android.bridge.workspace.RoutingSchemeItem
import org.nexus.android.bridge.workspace.RuleSetAsset
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceGroup
import org.nexus.android.bridge.workspace.WorkspaceStore
import org.nexus.android.bridge.workspace.WorkspaceTags
import org.nexus.android.bridge.ignoreFailure

/**
 * Extended Workspace v2 mutations for [WorkspaceCoordinator]:
 * - Policy Groups CRUD, Subscriptions CRUD & batch refresh
 * - Routing Schemes (switch resets Mode -> `rule` + 1ms reload, create/duplicate/delete/edit)
 * - Rules, Rule-Sets, DNS, and Settings -> Advanced Raw Configs
 */
suspend fun WorkspaceCoordinator.saveGroup(
    group: WorkspaceGroup,
    isEdit: Boolean,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val savedGroup = withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val exists = isEdit && doc.groups.any { it.id == group.id }
        val resolved = if (exists) {
            if (group.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) {
                group.copy(tag = WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG)
            } else group
        } else {
            val uid = WorkspaceStore.makeUniqueId(
                group.id.ifBlank { WorkspaceStore.newGroupId("grp") },
                doc.groups.map { it.id }.toSet(),
            )
            group.copy(
                id = uid,
                tag = WorkspaceTags.makeCollisionFreeTag("grp_", uid),
                sortOrder = doc.groups.size,
            )
        }
        val nextGroups = if (exists) {
            doc.groups.map { if (it.id == resolved.id) resolved else it }
        } else {
            doc.groups + resolved
        }
        workspaceStore.save(doc.copy(groups = nextGroups))
        resolved
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已保存 · ${savedGroup.displayName}"
}

suspend fun WorkspaceCoordinator.deleteGroup(
    groupId: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    if (groupId == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) {
        return@guardWorkspaceMutation loadInitialState() to "默认组不可删除"
    }
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val nextGroups = doc.groups.filterNot { it.id == groupId }.map { g ->
            g.copy(
                staticMembers = g.staticMembers.filterNot { it == groupId },
                selectedTarget = if (g.selectedTarget == groupId) "" else g.selectedTarget,
            )
        }
        val nextSchemes = doc.routingSchemes.map { sc ->
            sc.copy(
                defaultTarget = if (sc.defaultTarget == groupId) WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID else sc.defaultTarget,
                rules = sc.rules.map { r -> if (r.target == groupId) r.copy(targetMissing = true) else r },
            )
        }
        workspaceStore.save(doc.copy(groups = nextGroups, routingSchemes = nextSchemes))
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已删除策略组"
}

suspend fun WorkspaceCoordinator.saveSubscription(
    sub: SubscriptionItem,
    fetchNow: Boolean,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val savedSub = withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val existing = doc.subscriptions.firstOrNull { it.id == sub.id }
        val resolved = if (existing != null) {
            sub.copy(updatedAtMs = existing.updatedAtMs, usage = existing.usage, defaultDetourBroken = false)
        } else {
            val uid = WorkspaceStore.makeUniqueId(sub.name.ifBlank { "sub" }, doc.subscriptions.map { it.id }.toSet())
            sub.copy(id = uid, name = sub.name.ifBlank { uid }, defaultDetourBroken = false)
        }
        val nextSubs = if (existing != null) {
            doc.subscriptions.map { if (it.id == resolved.id) resolved else it }
        } else {
            doc.subscriptions + resolved
        }
        workspaceStore.save(doc.copy(subscriptions = nextSubs))
        resolved
    }
    if (fetchNow && savedSub.url.isNotBlank()) {
        return@guardWorkspaceMutation refreshSubscription(savedSub.id, running)
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已保存 · ${savedSub.displayName}"
}

suspend fun WorkspaceCoordinator.deleteSubscription(
    subId: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val nextSubs = doc.subscriptions.filterNot { it.id == subId }
        val nextOutbounds = doc.outbounds.filterNot { it.subscriptionId == subId }
        val removedIds = doc.outbounds.filter { it.subscriptionId == subId }.mapTo(hashSetOf()) { it.id }
        val nextGroups = doc.groups.filterNot { it.subscriptionId == subId && it.id != WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID }
            .map { g ->
                g.copy(
                    staticMembers = g.staticMembers.filterNot { it in removedIds },
                    selectedTarget = if (g.selectedTarget in removedIds) nextOutbounds.firstOrNull()?.id.orEmpty() else g.selectedTarget,
                )
            }
        val nextSchemes = doc.routingSchemes.filterNot { it.sourceSubscriptionId == subId }
            .ifEmpty { WorkspaceDefaults.defaultRoutingSchemes() }
        val nextActiveScheme = doc.activeRoutingSchemeId
            .takeIf { id -> nextSchemes.any { it.id == id } }
            ?: nextSchemes.first().id
        val nextRuleSets = doc.ruleSets.filterNot { it.sourceSubscriptionId == subId }
        val nextHttpClients = doc.httpClients.filterNot { it.sourceSubscriptionId == subId }
        val nextDefaultHttpClient = doc.defaultHttpClient.takeIf { tag ->
            tag.isBlank() || tag == "ruleset-http" || nextHttpClients.any { it.tag == tag }
        }.orEmpty()
        val nextRaw = doc.rawConfigs.filterNot { it.subscriptionId == subId }
        val nextMode = if (doc.activeRawConfigId != null && nextRaw.none { it.id == doc.activeRawConfigId }) {
            WorkspaceDocument.CONFIG_MODE_WORKSPACE
        } else doc.activeConfigMode
        workspaceStore.save(
            doc.copy(
                subscriptions = nextSubs,
                outbounds = nextOutbounds,
                groups = nextGroups,
                routingSchemes = nextSchemes,
                activeRoutingSchemeId = nextActiveScheme,
                ruleSets = nextRuleSets,
                httpClients = nextHttpClients,
                defaultHttpClient = nextDefaultHttpClient,
                rawConfigs = nextRaw,
                activeConfigMode = nextMode,
            ),
        )
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已删除订阅"
}

suspend fun WorkspaceCoordinator.refreshAllSubscriptions(running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val subs = withContext(Dispatchers.IO) {
        workspaceStore.loadOrInit().subscriptions.filter { it.enabled && it.url.isNotBlank() }
    }
    if (subs.isEmpty()) return@guardWorkspaceMutation loadInitialState() to "无可用订阅"
    var okCount = 0
    var lastMsg = ""
    for (sub in subs) {
        val (_, msg) = refreshSubscription(sub.id, running = false)
        lastMsg = msg
        if (!msg.contains("失败") && !msg.contains("无有效") && !msg.contains("未找到")) okCount++
    }
    if (running && okCount > 0) reloadCurrentRunning()
    val summary = if (okCount > 0) "已更新 $okCount/${subs.size} 订阅" else lastMsg.ifBlank { "更新失败" }
    loadInitialState() to summary
}

suspend fun WorkspaceCoordinator.selectRoutingScheme(
    schemeId: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val schemeName = withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val found = doc.routingSchemes.firstOrNull { it.id == schemeId } ?: return@withContext ""
        workspaceStore.save(doc.copy(activeRoutingSchemeId = found.id))
        telemetryStore.setOutboundMode("rule")
        found.name
    }
    if (schemeName.isEmpty()) return@guardWorkspaceMutation loadInitialState() to "未找到方案"
    if (running) {
        reloadCurrentRunning()
        controlClient.setOutboundMode("rule", WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG)
    }
    loadInitialState() to "方案 · $schemeName"
}

suspend fun WorkspaceCoordinator.createRoutingScheme(
    name: String,
    domainStrategy: String,
    defaultTarget: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val cleanName = name.trim().ifBlank { "新方案" }
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val newId = WorkspaceStore.makeUniqueId(WorkspaceStore.newSchemeId("rs"), doc.routingSchemes.map { it.id }.toSet())
        val created = RoutingSchemeItem(
            id = newId,
            name = cleanName,
            domainStrategy = domainStrategy.ifBlank { "as-is" },
            defaultTarget = WorkspaceTags.normalizeTargetRef(defaultTarget.ifBlank { WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID }),
        )
        workspaceStore.save(
            doc.copy(
                routingSchemes = doc.routingSchemes + created,
                activeRoutingSchemeId = created.id,
            ),
        )
        telemetryStore.setOutboundMode("rule")
    }
    if (running) {
        reloadCurrentRunning()
        controlClient.setOutboundMode("rule", WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG)
    }
    loadInitialState() to "已新建 · $cleanName"
}

suspend fun WorkspaceCoordinator.duplicateRoutingScheme(
    schemeId: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val copyName = withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val src = doc.routingSchemes.firstOrNull { it.id == schemeId } ?: return@withContext ""
        val newId = WorkspaceStore.makeUniqueId(WorkspaceStore.newSchemeId("rs"), doc.routingSchemes.map { it.id }.toSet())
        val dup = src.copy(id = newId, name = "${src.name} 副本", sourceSubscriptionId = "")
        workspaceStore.save(doc.copy(routingSchemes = doc.routingSchemes + dup, activeRoutingSchemeId = dup.id))
        telemetryStore.setOutboundMode("rule")
        dup.name
    }
    if (copyName.isEmpty()) return@guardWorkspaceMutation loadInitialState() to "复制失败"
    if (running) reloadCurrentRunning()
    loadInitialState() to "已复制 · $copyName"
}

suspend fun WorkspaceCoordinator.deleteRoutingScheme(
    schemeId: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val deleted = withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        if (doc.routingSchemes.size <= 1) return@withContext false
        val next = doc.routingSchemes.filterNot { it.id == schemeId }
        val nextActive = if (doc.activeRoutingSchemeId == schemeId) next.first().id else doc.activeRoutingSchemeId
        workspaceStore.save(doc.copy(routingSchemes = next, activeRoutingSchemeId = nextActive))
        true
    }
    if (!deleted) return@guardWorkspaceMutation loadInitialState() to "至少保留一个方案"
    if (running) reloadCurrentRunning()
    loadInitialState() to "已删除方案"
}

suspend fun WorkspaceCoordinator.updateRoutingScheme(
    schemeId: String,
    domainStrategy: String,
    defaultTarget: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val next = doc.routingSchemes.map { sc ->
            if (sc.id == schemeId) {
                sc.copy(
                    domainStrategy = domainStrategy.ifBlank { "as-is" },
                    defaultTarget = WorkspaceTags.normalizeTargetRef(defaultTarget.ifBlank { WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID }),
                )
            } else sc
        }
        workspaceStore.save(doc.copy(routingSchemes = next))
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "方案已保存"
}

suspend fun WorkspaceCoordinator.addRoutingRule(rule: RoutingRuleItem, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val active = doc.activeRoutingScheme()
        val next = doc.routingSchemes.map { sc ->
            if (sc.id == active.id) sc.copy(rules = listOf(rule) + sc.rules) else sc
        }
        workspaceStore.save(doc.copy(routingSchemes = next))
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已添加规则"
}

suspend fun WorkspaceCoordinator.toggleRoutingRule(ruleId: String, enabled: Boolean, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val active = doc.activeRoutingScheme()
        val next = doc.routingSchemes.map { sc ->
            if (sc.id == active.id) {
                sc.copy(rules = sc.rules.map { r -> if (r.id == ruleId && !r.locked) r.copy(enabled = enabled) else r })
            } else sc
        }
        workspaceStore.save(doc.copy(routingSchemes = next))
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to if (enabled) "已启用规则" else "已停用规则"
}

suspend fun WorkspaceCoordinator.deleteRoutingRule(ruleId: String, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val active = doc.activeRoutingScheme()
        val next = doc.routingSchemes.map { sc ->
            if (sc.id == active.id) sc.copy(rules = sc.rules.filterNot { r -> r.id == ruleId && !r.locked }) else sc
        }
        workspaceStore.save(doc.copy(routingSchemes = next))
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已删除规则"
}

suspend fun WorkspaceCoordinator.saveRuleSetAsset(asset: RuleSetAsset, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val tag = asset.tag.trim()
    if (tag.isEmpty()) return@guardWorkspaceMutation loadInitialState() to "标签不能为空"
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val filtered = doc.ruleSets.filterNot { it.tag == tag }
        workspaceStore.save(doc.copy(ruleSets = filtered + asset.copy(tag = tag)))
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已保存 · @$tag"
}

suspend fun WorkspaceCoordinator.deleteRuleSetAsset(tag: String, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        workspaceStore.save(doc.copy(ruleSets = doc.ruleSets.filterNot { it.tag == tag }))
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已删除 · @$tag"
}

suspend fun WorkspaceCoordinator.updateDns(
    dns: DnsConfig,
    running: Boolean,
    onRestartNeeded: (() -> Unit)? = null,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val needsTunRestart = withContext(Dispatchers.IO) {
        workspaceMutex.withLock {
            val prevDoc = workspaceStore.loadOrInit()
            val nextDoc = prevDoc.copy(dns = dns)
            val hostSection = hostStore.load(socketPaths).android
            val prevFakeV6 = AndroidHostConfig.needsFakeIpv6Route(prevDoc, hostSection)
            val nextFakeV6 = AndroidHostConfig.needsFakeIpv6Route(nextDoc, hostSection)
            val prevPool = prevDoc.dns.simple.fakeIpV6Pool.trim()
            val nextPool = nextDoc.dns.simple.fakeIpV6Pool.trim()
            workspaceStore.save(nextDoc)
            prevFakeV6 != nextFakeV6 || (nextFakeV6 && prevPool != nextPool)
        }
    }
    if (running) {
        if (needsTunRestart) {
            onRestartNeeded?.invoke()
            return@guardWorkspaceMutation loadInitialState() to "DNS 已保存 · 正在重连"
        }
        val reload = reloadCurrentRunning()
        if (reload?.restartRequired == true) {
            onRestartNeeded?.invoke()
            return@guardWorkspaceMutation loadInitialState() to "DNS 已保存 · 正在重连"
        }
    }
    loadInitialState() to "DNS 已保存"
}

suspend fun WorkspaceCoordinator.saveRawConfig(
    rawConfig: RawConfigItem,
    isEdit: Boolean,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    if (rawConfig.kdl.isBlank()) return@guardWorkspaceMutation loadInitialState() to "配置内容为空"
    val (saved, isActive) = withContext(Dispatchers.IO) {
        workspaceMutex.withLock {
            val doc = workspaceStore.loadOrInit()
            val exists = isEdit && doc.rawConfigs.any { it.id == rawConfig.id }
            val resolved = if (exists) {
                rawConfig
            } else {
                val uid = WorkspaceStore.makeUniqueId(
                    rawConfig.id.ifBlank { WorkspaceStore.newRawConfigId("raw") },
                    doc.rawConfigs.map { it.id }.toSet(),
                )
                rawConfig.copy(id = uid, name = rawConfig.name.ifBlank { uid })
            }
            val next = if (exists) doc.rawConfigs.map { if (it.id == resolved.id) resolved else it } else doc.rawConfigs + resolved
            workspaceStore.save(doc.copy(rawConfigs = next))
            resolved to (doc.activeRawConfigId == resolved.id)
        }
    }
    if (running && isActive) reloadCurrentRunning()
    loadInitialState() to "已保存 · ${saved.displayName}"
}

suspend fun WorkspaceCoordinator.deleteRawConfig(rawId: String, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val wasActive = withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        val active = doc.activeRawConfigId == rawId
        val nextMode = if (active) WorkspaceDocument.CONFIG_MODE_WORKSPACE else doc.activeConfigMode
        workspaceStore.save(doc.copy(rawConfigs = doc.rawConfigs.filterNot { it.id == rawId }, activeConfigMode = nextMode))
        active
    }
    if (running && wasActive) reloadCurrentRunning()
    loadInitialState() to "已删除配置"
}

suspend fun WorkspaceCoordinator.activateRawConfig(rawId: String, running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val prevMode = withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        if (doc.rawConfigs.none { it.id == rawId }) return@withContext null
        val prev = doc.activeConfigMode
        workspaceStore.save(doc.copy(activeConfigMode = WorkspaceDocument.rawConfigMode(rawId)))
        prev
    } ?: return@guardWorkspaceMutation loadInitialState() to "未找到配置"
    val compose = composeForLaunch()
    if (!compose.ok) {
        withContext(Dispatchers.IO) {
            val doc = workspaceStore.loadOrInit()
            workspaceStore.save(doc.copy(activeConfigMode = prevMode), bumpRevision = false)
        }
        return@guardWorkspaceMutation loadInitialState() to "校验失败: ${compose.errors.firstOrNull() ?: "格式无效"}"
    }
    if (running) performReload()
    loadInitialState() to "已启用原始配置"
}

suspend fun WorkspaceCoordinator.exitRawConfig(running: Boolean): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    withContext(Dispatchers.IO) {
        val doc = workspaceStore.loadOrInit()
        workspaceStore.save(doc.copy(activeConfigMode = WorkspaceDocument.CONFIG_MODE_WORKSPACE))
    }
    if (running) reloadCurrentRunning()
    loadInitialState() to "已退出原始配置"
}

internal suspend fun WorkspaceCoordinator.switchOutboundMode(
    mode: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val prevMode = withContext(Dispatchers.IO) {
        val prev = telemetryStore.load().outboundMode
        telemetryStore.setOutboundMode(mode)
        prev
    }
    val label = when (mode) {
        "global" -> "全局"
        "direct" -> "直连"
        else -> "规则"
    }
    if (running) {
        val reply = controlClient.setOutboundMode(mode, WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG)
        if (!reply.ok) {
            withContext(Dispatchers.IO) { telemetryStore.setOutboundMode(prevMode) }
            return@guardWorkspaceMutation loadInitialState() to "模式切换失败"
        }
    }
    loadInitialState() to "模式 · $label"
}

internal suspend fun WorkspaceCoordinator.clearCache(
    running: Boolean,
): Pair<WorkspaceUiState, String> {
    val freed = withContext(Dispatchers.IO) {
        if (running) ignoreFailure { controlClient.clearCache("all") }
        storagePaths?.clearCache() ?: 0L
    }
    return loadInitialState() to "已清理 ${formatCompactBytes(freed)}"
}

internal suspend fun WorkspaceCoordinator.importPortableWorkspaceJson(
    raw: String,
    running: Boolean,
): Pair<WorkspaceUiState, String> = guardWorkspaceMutation {
    val (ok, msg) = withContext(Dispatchers.IO) {
        runCatching {
            val imported = workspaceStore.importPortableJson(raw)
            true to "已导入 · ${imported.outbounds.size} 出站"
        }.getOrElse { err -> false to "导入失败: ${err.message}" }
    }
    if (running && ok) reloadCurrentRunning()
    loadInitialState() to msg
}
