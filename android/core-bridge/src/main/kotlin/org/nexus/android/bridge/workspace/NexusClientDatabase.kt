package org.nexus.android.bridge.workspace

import android.content.Context
import org.json.JSONArray
import org.json.JSONObject
import org.nexus.android.bridge.model.AndroidStoragePaths
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Unified Android SQLite 3 (WAL) Client Store implementing Schema v2 (`PRAGMA user_version = 2`),
 * matching Core / Desktop / Apple Workspace v2 tables identically:
 * - Vertical split: `outbounds` (index) + `outbound_payloads` (`ON DELETE CASCADE`)
 * - `groups`, `subscriptions`, `routing_schemes`, `raw_configs`, `workspace_meta`
 * - `node_telemetry(outbound_id)`, `traffic_ledger(bucket_hour, outbound_id)`
 * - `host_kv` (host-only, NEVER synced; WebDAV/E2EE secrets NEVER enter SQLite)
 */
class NexusClientDatabase internal constructor(
    internal val executor: SqlExecutor,
    private val registryKey: String? = null,
) : AutoCloseable {
    val dbFile: File? get() = executor.dbFile

    fun hasWorkspaceData(): Boolean = executor.inReadTransaction { executor.hasWorkspaceData() }

    fun loadWorkspace(): WorkspaceDocument? = executor.inReadTransaction { readWorkspaceLocked() }

    private fun readWorkspaceLocked(): WorkspaceDocument? {
        val meta = executor.getWorkspaceMeta()
        val subs = executor.listSubscriptions()
        val outboundsWithPayloads = executor.listOutboundsWithPayloads()
        val groups = executor.listGroups()
        val schemes = executor.listRoutingSchemes()
        val rawConfigs = executor.listRawConfigs()
        if (meta.isEmpty() && subs.isEmpty() && outboundsWithPayloads.isEmpty() &&
            groups.isEmpty() && schemes.isEmpty() && rawConfigs.isEmpty()
        ) {
            return null
        }

        val version = meta[META_SCHEMA_VERSION]?.trim()?.toIntOrNull() ?: WorkspaceDocument.SCHEMA_VERSION
        require(version == WorkspaceDocument.SCHEMA_VERSION) {
            "Unsupported workspace schema_version in SQLite: $version"
        }
        val revision = meta[META_SYNC_REVISION]?.trim()?.toLongOrNull()?.coerceAtLeast(1L) ?: 1L
        val updatedAtMs = meta[META_UPDATED_AT_MS]?.trim()?.toLongOrNull()?.coerceAtLeast(0L) ?: 0L
        val activeConfigMode = meta[META_ACTIVE_CONFIG_MODE]?.let { decodeJsonString(it) }
            .orEmpty().ifBlank { WorkspaceDocument.CONFIG_MODE_WORKSPACE }
        val activeRoutingSchemeId = meta[META_ACTIVE_ROUTING_SCHEME_ID]?.let { decodeJsonString(it) }.orEmpty()

        val decodedSubs = subs.map { WorkspaceJsonCodec.decodeSubscription(JSONObject(it.payloadJson)) }
        val decodedOutbounds = outboundsWithPayloads.map { (idxRow, payloadJson) ->
            val ob = WorkspaceJsonCodec.decodeOutbound(payloadJson)
            ob.copy(pinned = idxRow.pinned, sortOrder = idxRow.sortOrder)
        }
        val decodedGroups = groups.map { row ->
            val g = WorkspaceJsonCodec.decodeGroup(JSONObject(row.payloadJson))
            if (row.selectedTarget == g.selectedTarget) g else g.copy(selectedTarget = row.selectedTarget)
        }.ifEmpty { listOf(WorkspaceDefaults.canonicalProxyGroup()) }
        val decodedSchemes = schemes.map { WorkspaceJsonCodec.decodeRoutingScheme(JSONObject(it.payloadJson)) }
            .ifEmpty { WorkspaceDefaults.defaultRoutingSchemes() }
        val resolvedActiveSchemeId = activeRoutingSchemeId
            .takeIf { id -> decodedSchemes.any { it.id == id } }
            ?: decodedSchemes.first().id
        val dns = meta[META_DNS]?.takeIf { it.isNotBlank() }
            ?.let { WorkspaceJsonCodec.decodeDns(JSONObject(it)) } ?: DnsConfig()
        val ruleSets = meta[META_RULE_SETS]?.takeIf { it.isNotBlank() }
            ?.let { raw ->
                val arr = JSONArray(raw)
                buildList(arr.length()) {
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.let { add(WorkspaceJsonCodec.decodeRuleSetAsset(it)) }
                    }
                }
            }.orEmpty()
        val httpClients = meta[META_HTTP_CLIENTS]?.takeIf { it.isNotBlank() }
            ?.let { raw ->
                val arr = JSONArray(raw)
                buildList(arr.length()) {
                    for (i in 0 until arr.length()) {
                        arr.optJSONObject(i)?.let { add(WorkspaceJsonCodec.decodeHttpClient(it)) }
                    }
                }
            }.orEmpty()
        val defaultHttpClient = meta[META_DEFAULT_HTTP_CLIENT]?.let { decodeJsonString(it) }.orEmpty()
        val decodedRawConfigs = rawConfigs.map { r ->
            RawConfigItem(
                id = r.id,
                name = r.name,
                subscriptionId = r.subscriptionId,
                untrusted = r.untrusted,
                overrideDns = r.overrideDns,
                kdl = r.kdl,
            )
        }

        return WorkspaceDocument(
            schemaVersion = WorkspaceDocument.SCHEMA_VERSION,
            revision = revision,
            updatedAtMs = updatedAtMs,
            activeConfigMode = activeConfigMode,
            activeRoutingSchemeId = resolvedActiveSchemeId,
            outbounds = decodedOutbounds,
            groups = decodedGroups,
            subscriptions = decodedSubs,
            routingSchemes = decodedSchemes,
            dns = dns,
            ruleSets = ruleSets,
            httpClients = httpClients,
            defaultHttpClient = defaultHttpClient,
            rawConfigs = decodedRawConfigs,
        )
    }

    fun saveWorkspace(doc: WorkspaceDocument) {
        executor.inTransaction { writeWorkspaceLocked(doc) }
    }

    // Selection and pin changes need not increment the portable revision. Compare
    // the complete snapshot in the transaction that publishes its replacement.
    internal fun commitWorkspaceIfUnchanged(
        expected: WorkspaceDocument,
        replacement: WorkspaceDocument?,
        syncHost: AndroidHostConfig? = null,
        previousHost: String? = null,
        beforeCommit: () -> Unit = {},
    ): Boolean {
        val publicHost = syncHost?.toJson(indentSpaces = 0, includeSecrets = false)
        require(publicHost == null || !containsForbiddenSyncSecret(publicHost))
        return executor.inTransaction {
            if (publicHost != null && executor.getHostKv(KV_ANDROID_HOST_CONFIG) != previousHost) return@inTransaction false
            if (readWorkspaceLocked() != expected) return@inTransaction false
            beforeCommit()
            if (replacement != null) writeWorkspaceLocked(replacement)
            if (publicHost != null) executor.setHostKv(KV_ANDROID_HOST_CONFIG, publicHost)
            true
        }
    }

    fun saveWorkspaceIfEmpty(doc: WorkspaceDocument): Boolean = executor.inTransaction {
        if (executor.hasWorkspaceData()) return@inTransaction false
        writeWorkspaceLocked(doc)
        true
    }

    private fun writeWorkspaceLocked(doc: WorkspaceDocument) {
        val now = doc.updatedAtMs
        val subRows = doc.subscriptions.mapIndexed { idx, s ->
            SubscriptionRow(
                id = s.id,
                name = s.name,
                kind = s.kind.wire,
                fullConfigMode = s.fullConfigMode.wire,
                defaultDetourTarget = s.defaultDetourTarget,
                url = s.url,
                enabled = s.enabled,
                sortOrder = idx,
                payloadJson = WorkspaceJsonCodec.encodeSubscription(s).toString(),
                updatedAt = s.updatedAtMs,
            )
        }
        val obIndexRows = doc.outbounds.mapIndexed { idx, ob ->
            OutboundIndexRow(
                id = ob.id,
                tag = ob.tag.ifBlank { WorkspaceTags.makeCollisionFreeTag("ob_", ob.id) },
                name = ob.name,
                subscriptionId = ob.subscriptionId,
                kind = ob.kind.wire,
                protocol = ob.node.protocol,
                server = ob.node.server,
                port = ob.node.port,
                detourTarget = ob.detourTarget,
                detourBroken = ob.detourBroken,
                pinned = ob.pinned,
                sortOrder = idx,
                updatedAt = now,
            )
        }
        val obPayloads = doc.outbounds.associate { ob ->
            ob.id to WorkspaceJsonCodec.encodeOutbound(ob).toString()
        }
        val normalizedGroups = if (doc.groups.isEmpty()) listOf(WorkspaceDefaults.canonicalProxyGroup()) else doc.groups
        val groupRows = normalizedGroups.mapIndexed { idx, g ->
            GroupRow(
                id = g.id,
                tag = if (g.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID) {
                    WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG
                } else {
                    g.tag.ifBlank { WorkspaceTags.makeCollisionFreeTag("grp_", g.id) }
                },
                name = g.name,
                sourceName = g.sourceName,
                mode = g.mode,
                subscriptionId = g.subscriptionId,
                selectedTarget = g.selectedTarget,
                sortOrder = idx,
                payloadJson = WorkspaceJsonCodec.encodeGroup(g).toString(),
                updatedAt = now,
            )
        }
        val schemeRows = doc.routingSchemes.mapIndexed { idx, sc ->
            RoutingSchemeRow(
                id = sc.id,
                name = sc.name,
                sourceSubscriptionId = sc.sourceSubscriptionId,
                sortOrder = idx,
                payloadJson = WorkspaceJsonCodec.encodeRoutingScheme(sc).toString(),
                updatedAt = now,
            )
        }
        val rawRows = doc.rawConfigs.map { rc ->
            RawConfigRow(
                id = rc.id,
                name = rc.name,
                subscriptionId = rc.subscriptionId,
                untrusted = rc.untrusted,
                overrideDns = rc.overrideDns,
                kdl = rc.kdl,
                updatedAt = now,
            )
        }
        executor.replaceSubscriptions(subRows)
        executor.replaceOutbounds(obIndexRows, obPayloads)
        executor.replaceGroups(groupRows)
        executor.replaceRoutingSchemes(schemeRows)
        executor.replaceRawConfigs(rawRows)
        executor.replaceWorkspaceMeta(buildMetaEntries(doc))
    }

    /**
     * Fast index-only listing of outbound metadata from `outbounds` (NEVER reads `outbound_payloads`).
     */
    fun listOutboundSummaries(): List<OutboundSummary> = executor.listOutboundsSummaries()

    fun setOutboundPinned(outboundId: String, pinned: Boolean) {
        executor.inTransaction { executor.setOutboundPinned(outboundId, pinned) }
    }

    /**
     * Fast single-row persistence of `groups.selected_target` upon 1ms `PUT /v1/groups/{tag}`.
     */
    fun updateGroupSelectedTarget(groupId: String, selectedTarget: String, updatedAtMs: Long = System.currentTimeMillis()) {
        executor.inTransaction {
            val row = executor.listGroups().firstOrNull { it.id == groupId || it.tag == groupId } ?: return@inTransaction
            val decoded = WorkspaceJsonCodec.decodeGroup(JSONObject(row.payloadJson))
                .copy(selectedTarget = selectedTarget)
            executor.updateGroupSelectedTarget(
                groupId = row.id,
                selectedTarget = selectedTarget,
                payloadJson = WorkspaceJsonCodec.encodeGroup(decoded).toString(),
                updatedAt = updatedAtMs,
            )
        }
    }

    fun loadTelemetry(): TelemetryDocument = executor.inReadTransaction {
        val stateObj = executor.getHostKv(KV_TELEMETRY_STATE)
            ?.let { runCatching { JSONObject(it) }.getOrNull() }
        val nodeRows = executor.listNodeTelemetry().associateBy { it.outboundId }
        val trafficTotals = hashMapOf<String, Pair<Long, Long>>()
        for (entry in executor.queryTrafficLedger(0L)) {
            val cur = trafficTotals[entry.outboundId] ?: (0L to 0L)
            trafficTotals[entry.outboundId] = (cur.first + entry.uploadBytes) to (cur.second + entry.downloadBytes)
        }
        val allIds = linkedSetOf<String>().apply {
            addAll(nodeRows.keys)
            addAll(trafficTotals.keys)
        }
        val outbounds = linkedMapOf<String, OutboundTelemetryEntry>()
        for (id in allIds) {
            val n = nodeRows[id]
            val t = trafficTotals[id] ?: (0L to 0L)
            outbounds[id] = OutboundTelemetryEntry(
                latencyMs = n?.latencyMs ?: -1L,
                lastTestedMs = n?.testedAtMs ?: 0L,
                uploadBytes = t.first,
                downloadBytes = t.second,
            )
        }
        TelemetryDocument(
            outboundMode = stateObj?.optString("outbound_mode", "rule").orEmpty().ifBlank { "rule" },
            unreadUnexpectedCrash = stateObj?.optBoolean("unread_unexpected_crash", false) ?: false,
            lastCrashTimestampMs = stateObj?.optLong("last_crash_timestamp_ms", 0L) ?: 0L,
            lastCrashReason = stateObj?.optString("last_crash_reason", "").orEmpty(),
            outbounds = outbounds,
        )
    }

    fun saveTelemetry(doc: TelemetryDocument) {
        executor.inTransaction { saveTelemetryLocked(doc) }
    }

    private fun saveTelemetryLocked(doc: TelemetryDocument) {
        val stateJson = JSONObject().apply {
            put("outbound_mode", doc.outboundMode)
            put("unread_unexpected_crash", doc.unreadUnexpectedCrash)
            put("last_crash_timestamp_ms", doc.lastCrashTimestampMs)
            put("last_crash_reason", doc.lastCrashReason)
        }.toString()
        val prevNodes = executor.listNodeTelemetry().associateBy { it.outboundId }
        val nodeRows = doc.outbounds.map { (id, e) ->
            val prev = prevNodes[id]
            val preserveRich = prev != null && prev.latencyMs == e.latencyMs && prev.testedAtMs == e.lastTestedMs
            NodeTelemetryRecord(
                outboundId = id,
                latencyMs = e.latencyMs,
                ewmaMs = if (preserveRich) prev.ewmaMs else e.latencyMs,
                statusCode = if (preserveRich) prev.statusCode else if (e.latencyMs >= 0L) 204 else 0,
                state = if (preserveRich) prev.state else if (e.latencyMs >= 0L) "healthy" else "",
                testedAtMs = e.lastTestedMs,
            )
        }
        executor.setHostKv(KV_TELEMETRY_STATE, stateJson)
        executor.replaceNodeTelemetry(nodeRows)
        val trafficByOutbound = executor.queryTrafficLedger(0L).groupBy { it.outboundId }
        doc.outbounds.forEach { (id, e) ->
            if (e.uploadBytes > 0L || e.downloadBytes > 0L) {
                val existing = trafficByOutbound[id].orEmpty()
                val curUp = existing.sumOf { it.uploadBytes }
                val curDown = existing.sumOf { it.downloadBytes }
                val dUp = (e.uploadBytes - curUp).coerceAtLeast(0L)
                val dDown = (e.downloadBytes - curDown).coerceAtLeast(0L)
                if (dUp > 0L || dDown > 0L) {
                    executor.recordTrafficDelta(0L, id, dUp, dDown)
                }
            }
        }
    }

    fun upsertNodeTelemetry(record: NodeTelemetryRecord) {
        executor.inTransaction { executor.upsertNodeTelemetry(record) }
    }

    fun updateNodeLatency(outboundId: String, latencyMs: Long, testedAtMs: Long = System.currentTimeMillis()) {
        executor.inTransaction { executor.updateNodeLatency(outboundId, latencyMs, testedAtMs) }
    }

    fun listNodeTelemetry(): List<NodeTelemetryRecord> = executor.listNodeTelemetry()

    fun recordTrafficDelta(bucketHour: Long, outboundId: String, uploadBytes: Long, downloadBytes: Long) {
        if (outboundId.isBlank()) return
        executor.recordTrafficDelta(bucketHour, outboundId, uploadBytes.coerceAtLeast(0L), downloadBytes.coerceAtLeast(0L))
    }

    fun queryTrafficLedger(sinceHour: Long = 0L): List<TrafficLedgerEntry> =
        executor.queryTrafficLedger(sinceHour)

    fun getHostKv(key: String): String? = executor.getHostKv(key)

    fun setHostKv(key: String, valueJson: String) {
        require(!containsForbiddenSyncSecret(valueJson)) {
            "WebDAV password and E2EE sync passphrase must NEVER be stored in SQLite host_kv"
        }
        executor.inTransaction { executor.setHostKv(key, valueJson) }
    }

    fun deleteHostKv(key: String) {
        executor.inTransaction { executor.deleteHostKv(key) }
    }

    fun shrinkMemory() {
        executor.shrinkMemory()
    }

    override fun close() {
        registryKey?.let { processInstances.remove(it, this) }
        executor.close()
    }

    companion object {
        const val META_SCHEMA_VERSION = "schema_version"
        const val META_SYNC_REVISION = "sync_revision"
        const val META_UPDATED_AT_MS = "updated_at_ms"
        const val META_ACTIVE_CONFIG_MODE = "active_config_mode"
        const val META_ACTIVE_ROUTING_SCHEME_ID = "active_routing_scheme_id"
        const val META_DNS = "dns"
        const val META_RULE_SETS = "rule_sets"
        const val META_HTTP_CLIENTS = "http_clients"
        const val META_DEFAULT_HTTP_CLIENT = "default_http_client"

        const val KV_ANDROID_HOST_CONFIG = "android_host_config"
        const val KV_TELEMETRY_STATE = "telemetry_state"

        private val processInstances = ConcurrentHashMap<String, NexusClientDatabase>()

        internal fun buildMetaEntries(doc: WorkspaceDocument): Map<String, String> {
            val ruleSetArr = JSONArray().apply {
                doc.ruleSets.forEach { put(WorkspaceJsonCodec.encodeRuleSetAsset(it)) }
            }
            val httpClientArr = JSONArray().apply {
                doc.httpClients.forEach { put(WorkspaceJsonCodec.encodeHttpClient(it)) }
            }
            return linkedMapOf(
                META_SCHEMA_VERSION to WorkspaceDocument.SCHEMA_VERSION.toString(),
                META_SYNC_REVISION to doc.revision.coerceAtLeast(1L).toString(),
                META_UPDATED_AT_MS to doc.updatedAtMs.coerceAtLeast(0L).toString(),
                META_ACTIVE_CONFIG_MODE to JSONObject.quote(doc.activeConfigMode.ifBlank { WorkspaceDocument.CONFIG_MODE_WORKSPACE }),
                META_ACTIVE_ROUTING_SCHEME_ID to JSONObject.quote(doc.activeRoutingScheme().id),
                META_DNS to WorkspaceJsonCodec.encodeDns(doc.dns).toString(),
                META_RULE_SETS to ruleSetArr.toString(),
                META_HTTP_CLIENTS to httpClientArr.toString(),
                META_DEFAULT_HTTP_CLIENT to JSONObject.quote(doc.defaultHttpClient),
            )
        }

        fun open(
            context: Context,
            dbFile: File? = null,
        ): NexusClientDatabase {
            val resolvedFile = if (dbFile != null) {
                dbFile
            } else {
                val storage = AndroidStoragePaths.fromContext(context)
                storage.ensureDirectories()
                storage.dbFile
            }
            val key = runCatching { resolvedFile.canonicalPath }.getOrDefault(resolvedFile.absolutePath)
            return processInstances.computeIfAbsent(key) {
                NexusClientDatabase(AndroidSqliteExecutor(context.applicationContext, resolvedFile), registryKey = key)
            }
        }

        fun inMemory(
            dbFile: File? = null,
            userVersion: Int = NexusClientSchema.SCHEMA_VERSION,
            preexistingObjectsOnV0: Collection<String> = emptyList(),
            existingTablesOnV2: Set<String> = NexusClientSchema.REQUIRED_V2_TABLES,
            existingColumnsOnV2: Map<String, Set<String>> = NexusClientSchema.REQUIRED_V2_COLUMNS,
            deferValidation: Boolean = false,
        ): NexusClientDatabase = NexusClientDatabase(
            InMemorySqlExecutor(
                dbFile = dbFile,
                userVersion = userVersion,
                preexistingObjectsOnV0 = preexistingObjectsOnV0,
                existingTablesOnV2 = existingTablesOnV2,
                existingColumnsOnV2 = existingColumnsOnV2,
                deferValidation = deferValidation,
            ),
        )

        internal fun containsForbiddenSyncSecret(rawJson: String): Boolean {
            val root = runCatching { JSONObject(rawJson) }.getOrNull() ?: return false
            fun scan(node: Any?, depth: Int): Boolean {
                if (depth > 6 || node == null) return false
                when (node) {
                    is JSONObject -> {
                        if (node.optString("webdav_password", "").isNotEmpty() ||
                            node.optString("sync_passphrase", "").isNotEmpty() ||
                            node.optString("lan_password", "").isNotEmpty()
                        ) return true
                        val keys = node.keys()
                        while (keys.hasNext()) {
                            if (scan(node.opt(keys.next()), depth + 1)) return true
                        }
                    }
                    is JSONArray -> {
                        for (i in 0 until node.length()) {
                            if (scan(node.opt(i), depth + 1)) return true
                        }
                    }
                }
                return false
            }
            return scan(root, 0)
        }

        private fun decodeJsonString(raw: String): String {
            val t = raw.trim()
            if (t.startsWith("\"") && t.endsWith("\"")) {
                return runCatching { JSONArray("[$t]").getString(0) }.getOrDefault(t.removeSurrounding("\""))
            }
            return t
        }
    }
}
