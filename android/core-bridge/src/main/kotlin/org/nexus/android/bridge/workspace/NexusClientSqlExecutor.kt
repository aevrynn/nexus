package org.nexus.android.bridge.workspace

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import android.os.Build
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import org.nexus.android.bridge.ignoreFailure

/**
 * Production Android `SQLiteOpenHelper` / `SQLiteDatabase` implementation of [SqlExecutor] for
 * Workspace v2 (`PRAGMA user_version = 2`). Initializes clean v2 schema on fresh databases and
 * rejects any unsupported schema version (`user_version != 2`) fail-closed.
 */
internal class AndroidSqliteExecutor(
    context: Context,
    override val dbFile: File,
) : SqlExecutor {
    private val appContext = context.applicationContext
    private val dirPrepared = AtomicBoolean(false)

    private val helper: SQLiteOpenHelper by lazy {
        object : SQLiteOpenHelper(
            appContext,
            dbFile.absolutePath,
            null,
            NexusClientSchema.SCHEMA_VERSION,
        ) {
            override fun onConfigure(db: SQLiteDatabase) {
                db.enableWriteAheadLogging()
                db.setForeignKeyConstraintsEnabled(true)
                applyTuningPragmas(db)
            }

            override fun onCreate(db: SQLiteDatabase) {
                val existingObjects = mutableListOf<String>()
                db.rawQuery(
                    "SELECT name FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_' AND name != 'android_metadata'",
                    null,
                ).use { c ->
                    while (c.moveToNext()) existingObjects.add(c.getString(0))
                }
                NexusClientSchema.verifyFreshUserVersionZero(existingObjects)
                NexusClientSchema.DDL_STATEMENTS.forEach { db.execSQL(it) }
            }

            override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
                throw UnsupportedDatabaseVersionException(oldVersion, newVersion)
            }

            override fun onDowngrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
                throw UnsupportedDatabaseVersionException(oldVersion, newVersion)
            }

            override fun onOpen(db: SQLiteDatabase) {
                super.onOpen(db)
                val existingTables = hashSetOf<String>()
                db.rawQuery("SELECT name FROM sqlite_master WHERE type = 'table'", null).use { c ->
                    while (c.moveToNext()) existingTables.add(c.getString(0))
                }
                NexusClientSchema.verifyRequiredTables(existingTables)
                val tableCols = buildMap<String, Set<String>>(NexusClientSchema.REQUIRED_V2_COLUMNS.size) {
                    for (table in NexusClientSchema.REQUIRED_V2_COLUMNS.keys) {
                        val cols = hashSetOf<String>()
                        db.rawQuery("PRAGMA table_info($table)", null).use { c ->
                            while (c.moveToNext()) cols.add(c.getString(1))
                        }
                        put(table, cols)
                    }
                }
                NexusClientSchema.verifyRequiredColumns(tableCols)
                enforceDbPermissions0600()
            }
        }
    }

    private fun ensureDirPrepared() {
        if (dirPrepared.compareAndSet(false, true)) {
            dbFile.parentFile?.let { parent ->
                parent.mkdirs()
                SecretFileIO.restrictDir0700(parent)
            }
        }
    }

    private fun readableDb(): SQLiteDatabase {
        ensureDirPrepared()
        return helper.readableDatabase
    }

    private fun writableDb(): SQLiteDatabase {
        ensureDirPrepared()
        return helper.writableDatabase
    }

    private fun applyTuningPragmas(db: SQLiteDatabase) {
        NexusClientSchema.PRAGMA_STATEMENTS
            .filterNot { it.contains("journal_mode", ignoreCase = true) || it.contains("foreign_keys", ignoreCase = true) }
            .forEach { pragma -> db.rawQuery(pragma, null).use { it.moveToFirst() } }
    }

    private fun enforceDbPermissions0600() {
        SecretFileIO.restrictFile0600(dbFile)
        SecretFileIO.restrictFile0600(File("${dbFile.path}-wal"))
        SecretFileIO.restrictFile0600(File("${dbFile.path}-shm"))
    }

    override fun <T> inTransaction(block: () -> T): T {
        val db = writableDb()
        db.beginTransactionNonExclusive()
        return try {
            val result = block()
            db.setTransactionSuccessful()
            result
        } finally {
            db.endTransaction()
            enforceDbPermissions0600()
        }
    }

    override fun <T> inReadTransaction(block: () -> T): T {
        val db = readableDb()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.VANILLA_ICE_CREAM) {
            db.beginTransactionReadOnly()
        } else {
            db.beginTransactionNonExclusive()
        }
        return try {
            val result = block()
            db.setTransactionSuccessful()
            result
        } finally {
            db.endTransaction()
        }
    }

    private fun tableHasRow(db: SQLiteDatabase, table: String): Boolean =
        db.rawQuery("SELECT 1 FROM $table LIMIT 1", null).use { it.moveToFirst() }

    override fun hasWorkspaceData(): Boolean {
        val db = readableDb()
        return tableHasRow(db, "workspace_meta") ||
            tableHasRow(db, "outbounds") ||
            tableHasRow(db, "groups") ||
            tableHasRow(db, "subscriptions") ||
            tableHasRow(db, "routing_schemes") ||
            tableHasRow(db, "raw_configs")
    }

    override fun listOutboundsSummaries(): List<OutboundSummary> =
        readableDb().rawQuery(
            "SELECT id, tag, name, subscription_id, kind, protocol, server, port, detour_target, detour_broken, pinned, sort_order, updated_at FROM outbounds ORDER BY sort_order ASC, id ASC",
            null,
        ).use { c ->
            buildList {
                while (c.moveToNext()) {
                    add(
                        OutboundSummary(
                            id = c.getString(0),
                            tag = c.getString(1),
                            name = c.getString(2),
                            subscriptionId = c.getString(3),
                            kind = OutboundKind.fromWire(c.getString(4)),
                            protocol = c.getString(5),
                            server = c.getString(6),
                            port = c.getInt(7),
                            detourTarget = c.getString(8),
                            detourBroken = c.getInt(9) != 0,
                            pinned = c.getInt(10) != 0,
                            sortOrder = c.getInt(11),
                            updatedAtMs = c.getLong(12),
                        ),
                    )
                }
            }
        }

    override fun listOutboundsWithPayloads(): List<Pair<OutboundIndexRow, String>> =
        readableDb().rawQuery(
            """
            SELECT o.id, o.tag, o.name, o.subscription_id, o.kind, o.protocol, o.server, o.port,
                   o.detour_target, o.detour_broken, o.pinned, o.sort_order, o.updated_at, op.payload_json
            FROM outbounds o
            INNER JOIN outbound_payloads op ON o.id = op.outbound_id
            ORDER BY o.sort_order ASC, o.id ASC
            """.trimIndent(),
            null,
        ).use { c ->
            buildList {
                while (c.moveToNext()) {
                    val row = OutboundIndexRow(
                        c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getString(4),
                        c.getString(5), c.getString(6), c.getInt(7), c.getString(8),
                        c.getInt(9) != 0, c.getInt(10) != 0, c.getInt(11), c.getLong(12),
                    )
                    add(row to c.getString(13))
                }
            }
        }

    override fun replaceOutbounds(indexRows: List<OutboundIndexRow>, payloads: Map<String, String>) {
        val seenIds = hashSetOf<String>()
        val seenTags = hashSetOf<String>()
        for (r in indexRows) {
            require(seenIds.add(r.id)) { "Duplicate outbound id in replaceOutbounds: ${r.id}" }
            require(seenTags.add(r.tag)) { "Duplicate outbound tag in replaceOutbounds: ${r.tag}" }
        }
        val db = writableDb()
        db.execSQL("DELETE FROM outbounds")
        db.compileStatement(
            "INSERT INTO outbounds(id, tag, name, subscription_id, kind, protocol, server, port, detour_target, detour_broken, pinned, sort_order, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ).use { os ->
            db.compileStatement("INSERT INTO outbound_payloads(outbound_id, payload_json) VALUES(?, ?)").use { ps ->
                for (r in indexRows) {
                    os.clearBindings()
                    os.bindString(1, r.id); os.bindString(2, r.tag); os.bindString(3, r.name)
                    os.bindString(4, r.subscriptionId); os.bindString(5, r.kind); os.bindString(6, r.protocol)
                    os.bindString(7, r.server); os.bindLong(8, r.port.toLong()); os.bindString(9, r.detourTarget)
                    os.bindLong(10, if (r.detourBroken) 1L else 0L); os.bindLong(11, if (r.pinned) 1L else 0L)
                    os.bindLong(12, r.sortOrder.toLong()); os.bindLong(13, r.updatedAt)
                    os.executeInsert()

                    ps.clearBindings()
                    ps.bindString(1, r.id); ps.bindString(2, payloads[r.id].orEmpty())
                    ps.executeInsert()
                }
            }
        }
    }

    override fun setOutboundPinned(outboundId: String, pinned: Boolean) {
        writableDb().compileStatement("UPDATE outbounds SET pinned = ? WHERE id = ?").use { s ->
            s.bindLong(1, if (pinned) 1L else 0L); s.bindString(2, outboundId); s.executeUpdateDelete()
        }
    }

    override fun listGroups(): List<GroupRow> =
        readableDb().rawQuery(
            "SELECT id, tag, name, source_name, mode, subscription_id, selected_target, sort_order, payload_json, updated_at FROM groups ORDER BY sort_order ASC, id ASC",
            null,
        ).use { c ->
            buildList {
                while (c.moveToNext()) {
                    add(
                        GroupRow(
                            c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getString(4),
                            c.getString(5), c.getString(6), c.getInt(7), c.getString(8), c.getLong(9),
                        ),
                    )
                }
            }
        }

    override fun replaceGroups(rows: List<GroupRow>) {
        val db = writableDb()
        db.execSQL("DELETE FROM groups")
        db.compileStatement(
            "INSERT OR REPLACE INTO groups(id, tag, name, source_name, mode, subscription_id, selected_target, sort_order, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ).use { s ->
            for (r in rows) {
                s.clearBindings()
                s.bindString(1, r.id); s.bindString(2, r.tag); s.bindString(3, r.name)
                s.bindString(4, r.sourceName); s.bindString(5, r.mode); s.bindString(6, r.subscriptionId)
                s.bindString(7, r.selectedTarget); s.bindLong(8, r.sortOrder.toLong())
                s.bindString(9, r.payloadJson); s.bindLong(10, r.updatedAt)
                s.executeInsert()
            }
        }
    }

    override fun updateGroupSelectedTarget(groupId: String, selectedTarget: String, payloadJson: String, updatedAt: Long) {
        writableDb().compileStatement(
            "UPDATE groups SET selected_target = ?, payload_json = ?, updated_at = ? WHERE id = ?",
        ).use { s ->
            s.bindString(1, selectedTarget); s.bindString(2, payloadJson)
            s.bindLong(3, updatedAt); s.bindString(4, groupId)
            s.executeUpdateDelete()
        }
    }

    override fun listSubscriptions(): List<SubscriptionRow> =
        readableDb().rawQuery(
            "SELECT id, name, kind, full_config_mode, default_detour_target, url, enabled, sort_order, payload_json, updated_at FROM subscriptions ORDER BY sort_order ASC, id ASC",
            null,
        ).use { c ->
            buildList {
                while (c.moveToNext()) {
                    add(
                        SubscriptionRow(
                            c.getString(0), c.getString(1), c.getString(2), c.getString(3), c.getString(4),
                            c.getString(5), c.getInt(6) != 0, c.getInt(7), c.getString(8), c.getLong(9),
                        ),
                    )
                }
            }
        }

    override fun replaceSubscriptions(rows: List<SubscriptionRow>) {
        val db = writableDb()
        db.execSQL("DELETE FROM subscriptions")
        db.compileStatement(
            "INSERT OR REPLACE INTO subscriptions(id, name, kind, full_config_mode, default_detour_target, url, enabled, sort_order, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ).use { s ->
            for (r in rows) {
                s.clearBindings()
                s.bindString(1, r.id); s.bindString(2, r.name); s.bindString(3, r.kind)
                s.bindString(4, r.fullConfigMode); s.bindString(5, r.defaultDetourTarget)
                s.bindString(6, r.url); s.bindLong(7, if (r.enabled) 1L else 0L)
                s.bindLong(8, r.sortOrder.toLong()); s.bindString(9, r.payloadJson); s.bindLong(10, r.updatedAt)
                s.executeInsert()
            }
        }
    }

    override fun listRoutingSchemes(): List<RoutingSchemeRow> =
        readableDb().rawQuery(
            "SELECT id, name, source_subscription_id, sort_order, payload_json, updated_at FROM routing_schemes ORDER BY sort_order ASC, id ASC",
            null,
        ).use { c ->
            buildList {
                while (c.moveToNext()) {
                    add(RoutingSchemeRow(c.getString(0), c.getString(1), c.getString(2), c.getInt(3), c.getString(4), c.getLong(5)))
                }
            }
        }

    override fun replaceRoutingSchemes(rows: List<RoutingSchemeRow>) {
        val db = writableDb()
        db.execSQL("DELETE FROM routing_schemes")
        db.compileStatement(
            "INSERT OR REPLACE INTO routing_schemes(id, name, source_subscription_id, sort_order, payload_json, updated_at) VALUES(?, ?, ?, ?, ?, ?)",
        ).use { s ->
            for (r in rows) {
                s.clearBindings()
                s.bindString(1, r.id); s.bindString(2, r.name); s.bindString(3, r.sourceSubscriptionId)
                s.bindLong(4, r.sortOrder.toLong()); s.bindString(5, r.payloadJson); s.bindLong(6, r.updatedAt)
                s.executeInsert()
            }
        }
    }

    override fun listRawConfigs(): List<RawConfigRow> =
        readableDb().rawQuery(
            "SELECT id, name, subscription_id, untrusted, override_dns, kdl, updated_at FROM raw_configs ORDER BY id ASC",
            null,
        ).use { c ->
            buildList {
                while (c.moveToNext()) {
                    add(RawConfigRow(c.getString(0), c.getString(1), c.getString(2), c.getInt(3) != 0, c.getInt(4) != 0, c.getString(5), c.getLong(6)))
                }
            }
        }

    override fun replaceRawConfigs(rows: List<RawConfigRow>) {
        val db = writableDb()
        db.execSQL("DELETE FROM raw_configs")
        db.compileStatement(
            "INSERT OR REPLACE INTO raw_configs(id, name, subscription_id, untrusted, override_dns, kdl, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?)",
        ).use { s ->
            for (r in rows) {
                s.clearBindings()
                s.bindString(1, r.id); s.bindString(2, r.name); s.bindString(3, r.subscriptionId)
                s.bindLong(4, if (r.untrusted) 1L else 0L); s.bindLong(5, if (r.overrideDns) 1L else 0L)
                s.bindString(6, r.kdl); s.bindLong(7, r.updatedAt)
                s.executeInsert()
            }
        }
    }

    override fun getWorkspaceMeta(): Map<String, String> =
        readableDb().rawQuery("SELECT key, value_json FROM workspace_meta", null).use { c ->
            buildMap { while (c.moveToNext()) put(c.getString(0), c.getString(1)) }
        }

    override fun replaceWorkspaceMeta(entries: Map<String, String>) {
        val db = writableDb()
        db.execSQL("DELETE FROM workspace_meta")
        db.compileStatement("INSERT OR REPLACE INTO workspace_meta(key, value_json) VALUES(?, ?)").use { s ->
            entries.forEach { (k, v) -> s.clearBindings(); s.bindString(1, k); s.bindString(2, v); s.executeInsert() }
        }
    }

    override fun listNodeTelemetry(): List<NodeTelemetryRecord> =
        readableDb().rawQuery(
            "SELECT outbound_id, latency_ms, ewma_ms, status_code, state, tested_at FROM node_telemetry",
            null,
        ).use { c ->
            buildList {
                while (c.moveToNext()) {
                    add(NodeTelemetryRecord(c.getString(0), c.getLong(1), c.getLong(2), c.getInt(3), c.getString(4), c.getLong(5)))
                }
            }
        }

    override fun replaceNodeTelemetry(rows: List<NodeTelemetryRecord>) {
        writableDb().execSQL("DELETE FROM node_telemetry")
        rows.forEach { upsertNodeTelemetry(it) }
    }

    override fun upsertNodeTelemetry(row: NodeTelemetryRecord) {
        writableDb().compileStatement(
            "INSERT OR REPLACE INTO node_telemetry(outbound_id, latency_ms, ewma_ms, status_code, state, tested_at) VALUES(?, ?, ?, ?, ?, ?)",
        ).use { s ->
            s.bindString(1, row.outboundId); s.bindLong(2, row.latencyMs); s.bindLong(3, row.ewmaMs)
            s.bindLong(4, row.statusCode.toLong()); s.bindString(5, row.state); s.bindLong(6, row.testedAtMs)
            s.executeInsert()
        }
    }

    override fun updateNodeLatency(outboundId: String, latencyMs: Long, testedAtMs: Long) {
        val db = writableDb()
        val updated = db.compileStatement("UPDATE node_telemetry SET latency_ms = ?, tested_at = ? WHERE outbound_id = ?").use { s ->
            s.bindLong(1, latencyMs); s.bindLong(2, testedAtMs); s.bindString(3, outboundId)
            s.executeUpdateDelete()
        }
        if (updated == 0) {
            upsertNodeTelemetry(
                NodeTelemetryRecord(
                    outboundId = outboundId,
                    latencyMs = latencyMs,
                    ewmaMs = latencyMs,
                    statusCode = if (latencyMs >= 0L) 204 else 0,
                    state = if (latencyMs >= 0L) "healthy" else "timeout",
                    testedAtMs = testedAtMs,
                ),
            )
        }
    }

    override fun recordTrafficDelta(bucketHour: Long, outboundId: String, uploadBytes: Long, downloadBytes: Long) {
        inTransaction {
            val db = writableDb()
            var prevUp = 0L
            var prevDown = 0L
            db.rawQuery(
                "SELECT upload_bytes, download_bytes FROM traffic_ledger WHERE bucket_hour = ? AND outbound_id = ?",
                arrayOf(bucketHour.toString(), outboundId),
            ).use { c ->
                if (c.moveToFirst()) { prevUp = c.getLong(0); prevDown = c.getLong(1) }
            }
            db.compileStatement(
                "INSERT OR REPLACE INTO traffic_ledger(bucket_hour, outbound_id, upload_bytes, download_bytes) VALUES(?, ?, ?, ?)",
            ).use { s ->
                s.bindLong(1, bucketHour); s.bindString(2, outboundId)
                s.bindLong(3, (prevUp + uploadBytes).coerceAtLeast(0L))
                s.bindLong(4, (prevDown + downloadBytes).coerceAtLeast(0L))
                s.executeInsert()
            }
        }
    }

    override fun queryTrafficLedger(sinceHour: Long): List<TrafficLedgerEntry> =
        readableDb().rawQuery(
            "SELECT bucket_hour, outbound_id, upload_bytes, download_bytes FROM traffic_ledger WHERE bucket_hour >= ? ORDER BY bucket_hour ASC, outbound_id ASC",
            arrayOf(sinceHour.toString()),
        ).use { c ->
            buildList {
                while (c.moveToNext()) add(TrafficLedgerEntry(c.getLong(0), c.getString(1), c.getLong(2), c.getLong(3)))
            }
        }

    override fun getHostKv(key: String): String? =
        readableDb().rawQuery("SELECT value_json FROM host_kv WHERE key = ?", arrayOf(key)).use { c ->
            if (c.moveToFirst()) c.getString(0) else null
        }

    override fun setHostKv(key: String, valueJson: String) {
        writableDb().compileStatement("INSERT OR REPLACE INTO host_kv(key, value_json) VALUES(?, ?)").use { s ->
            s.bindString(1, key); s.bindString(2, valueJson); s.executeInsert()
        }
    }

    override fun deleteHostKv(key: String) {
        writableDb().compileStatement("DELETE FROM host_kv WHERE key = ?").use { s ->
            s.bindString(1, key); s.executeUpdateDelete()
        }
    }

    override fun shrinkMemory() {
        val db = writableDb()
        NexusClientSchema.SHRINK_STATEMENTS.forEach { pragma ->
            ignoreFailure { db.rawQuery(pragma, null).use { it.moveToFirst() } }
        }
        enforceDbPermissions0600()
    }

    override fun close() {
        if (dirPrepared.get()) ignoreFailure { helper.close() }
    }
}
