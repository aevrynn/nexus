package org.nexus.android.bridge.workspace

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

class NexusClientDatabaseTest {
    @Test
    fun schemaV2DefinesCanonicalPragmasTablesAndCascadeIndexes() {
        assertEquals(2, NexusClientSchema.SCHEMA_VERSION)
        val pragmas = NexusClientSchema.PRAGMA_STATEMENTS.joinToString("\n")
        assertTrue(pragmas.contains("PRAGMA journal_mode=WAL"))
        assertTrue(pragmas.contains("PRAGMA synchronous=NORMAL"))
        assertTrue(pragmas.contains("PRAGMA foreign_keys=ON"))
        assertTrue(pragmas.contains("PRAGMA busy_timeout=5000"))
        assertTrue(pragmas.contains("PRAGMA temp_store=MEMORY"))
        assertTrue(pragmas.contains("PRAGMA mmap_size=0"))
        assertTrue(pragmas.contains("PRAGMA cache_size=-2000"))

        val ddl = NexusClientSchema.DDL_STATEMENTS.joinToString("\n")
        listOf(
            "CREATE TABLE IF NOT EXISTS subscriptions",
            "CREATE TABLE IF NOT EXISTS outbounds",
            "CREATE TABLE IF NOT EXISTS outbound_payloads",
            "REFERENCES outbounds(id) ON DELETE CASCADE",
            "CREATE TABLE IF NOT EXISTS groups",
            "CREATE TABLE IF NOT EXISTS routing_schemes",
            "CREATE TABLE IF NOT EXISTS raw_configs",
            "CREATE TABLE IF NOT EXISTS workspace_meta",
            "CREATE TABLE IF NOT EXISTS node_telemetry",
            "CREATE TABLE IF NOT EXISTS traffic_ledger",
            "CREATE TABLE IF NOT EXISTS host_kv",
            "ON outbounds(subscription_id, sort_order)",
            "ON outbounds(protocol)",
            "ON outbounds(pinned)",
        ).forEach { expected ->
            assertTrue("Missing v2 schema fragment: $expected", ddl.contains(expected))
        }
        assertEquals(listOf("PRAGMA shrink_memory", "PRAGMA wal_checkpoint(PASSIVE)"), NexusClientSchema.SHRINK_STATEMENTS)
    }

    @Test
    fun losslessWorkspaceV2RoundTripVerticalSplitCascadeAndHotSelectPersistence() {
        val dir = Files.createTempDirectory("nexus-db-ws2").toFile()
        try {
            val dbFile = File(dir, NexusClientSchema.DEFAULT_DB_NAME)
            val exec = InMemorySqlExecutor(dbFile)
            val db = NexusClientDatabase(exec)
            assertNull(db.loadWorkspace())
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(dbFile.toPath()))

            val doc = WorkspaceDocument(
                schemaVersion = 2,
                revision = 9L,
                updatedAtMs = 1_750_000_000_000L,
                activeConfigMode = WorkspaceDocument.CONFIG_MODE_WORKSPACE,
                activeRoutingSchemeId = "rs_default",
                outbounds = listOf(
                    WorkspaceOutbound(
                        id = "n-hk",
                        name = "HK-01",
                        subscriptionId = "sub-main",
                        kind = OutboundKind.PROTOCOL,
                        node = NodeConfig(protocol = "vless", server = "hk.example.com", port = 443, password = "secret-uuid"),
                        pinned = true,
                        sortOrder = 0,
                    ),
                    WorkspaceOutbound(
                        id = "n-jp",
                        name = "JP-Relay",
                        kind = OutboundKind.PROTOCOL,
                        node = NodeConfig(protocol = "wireguard", server = "jp.example.com", port = 51820),
                        detourTarget = "n-hk",
                        sortOrder = 1,
                    ),
                ),
                groups = listOf(
                    WorkspaceDefaults.canonicalProxyGroup(selectedTarget = "n-hk"),
                    WorkspaceGroup(id = "grp_auto", name = "Auto", mode = "url-test", staticMembers = listOf("n-hk", "n-jp")),
                ),
                subscriptions = listOf(
                    SubscriptionItem(id = "sub-main", name = "Main", url = "https://sub.example.com/feed", enabled = true, updatedAtMs = 1234L),
                ),
                routingSchemes = WorkspaceDefaults.defaultRoutingSchemes(),
                dns = DnsConfig(mode = "simple", simple = SimpleDnsConfig(fakeIpEnabled = true, hosts = mapOf("lan.home" to "192.168.1.2"))),
                ruleSets = listOf(RuleSetAsset(tag = "cn", path = "cn.nxmm")),
                rawConfigs = listOf(RawConfigItem(id = "raw_1", name = "Custom", kdl = "workers 1\n")),
            )
            db.saveWorkspace(doc)

            // Fast index-only listing MUST NOT touch outbound_payloads
            val store = WorkspaceStore(dir, db)
            val beforeReads = exec.payloadReads.get()
            val summaries = store.listOutboundSummaries()
            assertEquals(beforeReads, exec.payloadReads.get())
            assertEquals(2, summaries.size)
            assertEquals("n-hk", summaries[0].id)
            assertEquals("vless", summaries[0].protocol)
            assertEquals("hk.example.com", summaries[0].server)
            assertEquals(443, summaries[0].port)
            assertTrue(summaries[0].pinned)
            assertEquals("n-hk", summaries[1].detourTarget)

            // Full load runs inside a read transaction and hydrates outbound_payloads losslessly
            val readTxBefore = exec.readTransactions.get()
            val loaded = db.loadWorkspace()
            assertEquals(doc, loaded)
            assertEquals(beforeReads + 1, exec.payloadReads.get())
            assertEquals(readTxBefore + 1, exec.readTransactions.get())

            // Direct hot-select target persistence updates selected_target in place
            db.updateGroupSelectedTarget(WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID, "n-jp")
            assertEquals("n-jp", db.loadWorkspace()?.canonicalProxyGroup()?.selectedTarget)

            // Conditional saveWorkspaceIfEmpty is atomic no-op once DB is populated
            assertFalse(db.saveWorkspaceIfEmpty(WorkspaceDocument(revision = 99L)))
            assertEquals(9L, db.loadWorkspace()?.revision)

            // Removing "n-jp" cascades to outbound_payloads and preserves pinned state on "n-hk"
            db.saveWorkspace(doc.copy(revision = 10L, outbounds = doc.outbounds.take(1)))
            assertFalse("ON DELETE CASCADE must remove orphan payload row", exec.hasPayloadRow("n-jp"))
            assertTrue(exec.hasPayloadRow("n-hk"))
            assertTrue(db.listOutboundSummaries().first { it.id == "n-hk" }.pinned)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun transactionRollbackPreservesPreviousCommittedState() {
        val db = NexusClientDatabase.inMemory()
        val initial = WorkspaceDocument(revision = 2L, outbounds = listOf(WorkspaceOutbound(id = "ob1", name = "Keep")))
        db.saveWorkspace(initial)

        val failed = runCatching {
            db.executor.inTransaction {
                db.executor.setHostKv("temp_key", "\"v\"")
                db.executor.replaceOutbounds(emptyList(), emptyMap())
                error("simulated failure mid-transaction")
            }
        }
        assertTrue(failed.isFailure)
        assertNull(db.getHostKv("temp_key"))
        assertEquals(1, db.listOutboundSummaries().size)
        assertEquals("ob1", db.listOutboundSummaries().first().id)
    }

    @Test
    fun nodeTelemetryTrafficLedgerHostKvSecretGuardAndFailClosedFutureVersion() {
        val dir = Files.createTempDirectory("nexus-db-tel2").toFile()
        try {
            val dbFile = File(dir, NexusClientSchema.DEFAULT_DB_NAME)
            val exec = InMemorySqlExecutor(dbFile)
            val db = NexusClientDatabase(exec)

            db.upsertNodeTelemetry(NodeTelemetryRecord(outboundId = "n1", latencyMs = 42L, ewmaMs = 45L, statusCode = 204, state = "healthy", testedAtMs = 9000L))
            db.recordTrafficDelta(bucketHour = 100L, outboundId = "n1", uploadBytes = 1000L, downloadBytes = 2000L)
            db.recordTrafficDelta(bucketHour = 100L, outboundId = "n1", uploadBytes = 500L, downloadBytes = 800L)
            db.recordTrafficDelta(bucketHour = 101L, outboundId = "n1", uploadBytes = 200L, downloadBytes = 300L)

            val allLedger = db.queryTrafficLedger(0L)
            assertEquals(2, allLedger.size)
            assertEquals(1500L, allLedger[0].uploadBytes)
            assertEquals(2800L, allLedger[0].downloadBytes)
            assertEquals(1, db.queryTrafficLedger(101L).size)

            val tel = db.loadTelemetry()
            assertEquals(42L, tel.outbounds["n1"]?.latencyMs)
            assertEquals(1700L, tel.outbounds["n1"]?.uploadBytes)
            assertEquals(3100L, tel.outbounds["n1"]?.downloadBytes)

            db.updateNodeLatency("n1", 31L)
            val updatedRich = db.listNodeTelemetry().first { it.outboundId == "n1" }
            assertEquals(31L, updatedRich.latencyMs)
            assertEquals(45L, updatedRich.ewmaMs)
            assertEquals(204, updatedRich.statusCode)
            assertEquals("healthy", updatedRich.state)

            assertThrows(IllegalArgumentException::class.java) {
                db.setHostKv(
                    NexusClientDatabase.KV_ANDROID_HOST_CONFIG,
                    """{"android":{"webdav_password":"leaked","sync_passphrase":"secret"}}""",
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                db.setHostKv("any_other_key", """{"sync_passphrase":"top-level-secret"}""")
            }
            assertThrows(IllegalArgumentException::class.java) {
                db.setHostKv("any_other_key", """{"android":{"lan_password":"lan-secret"}}""")
            }

            // Unsupported schema versions (both legacy v1 and future > 2) fail closed with typed exception
            val v1Err = assertThrows(UnsupportedDatabaseVersionException::class.java) {
                NexusClientDatabase.inMemory(userVersion = 1)
            }
            assertEquals(1, v1Err.actualVersion)
            assertEquals(2, v1Err.expectedVersion)
            val v3Err = assertThrows(UnsupportedDatabaseVersionException::class.java) {
                NexusClientDatabase.inMemory(userVersion = 3)
            }
            assertEquals(3, v3Err.actualVersion)

            // P3A-M2 + R2-M6: user_version == 0 with existing non-internal objects (including sqliteX* wildcard lookalike) fails closed
            assertThrows(CorruptDatabaseSchemaException::class.java) {
                NexusClientDatabase.inMemory(userVersion = 0, preexistingObjectsOnV0 = listOf("legacy_profiles"))
            }
            assertThrows(CorruptDatabaseSchemaException::class.java) {
                NexusClientDatabase.inMemory(userVersion = 0, preexistingObjectsOnV0 = listOf("sqliteXlegacy"))
            }
            // Fresh user_version == 0 with only android_metadata/sqlite_sequence initializes cleanly
            NexusClientDatabase.inMemory(userVersion = 0, preexistingObjectsOnV0 = listOf("android_metadata", "sqlite_sequence")).close()

            // P3A-M2 + R2-M1: user_version == 2 with missing required v2 tables OR missing required columns fails closed
            assertThrows(CorruptDatabaseSchemaException::class.java) {
                NexusClientDatabase.inMemory(
                    userVersion = 2,
                    existingTablesOnV2 = NexusClientSchema.REQUIRED_V2_TABLES - "outbound_payloads",
                )
            }
            val missingColSchema = NexusClientSchema.REQUIRED_V2_COLUMNS.toMutableMap().apply {
                put("outbounds", NexusClientSchema.REQUIRED_V2_COLUMNS.getValue("outbounds") - "pinned")
            }
            assertThrows(CorruptDatabaseSchemaException::class.java) {
                NexusClientDatabase.inMemory(
                    userVersion = 2,
                    existingColumnsOnV2 = missingColSchema,
                )
            }

            db.shrinkMemory()
            assertEquals(1, exec.shrinkCalls.get())
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(dbFile.toPath()))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun hostStoreIsolatesSyncSecretsAndRoundTripsV2HostFlagsInSqlite() {
        val dir = Files.createTempDirectory("nexus-db-host2").toFile()
        try {
            val db = NexusClientDatabase.inMemory(File(dir, NexusClientSchema.DEFAULT_DB_NAME))
            val hostStore = AndroidHostConfigStore(File(dir, "host.json"), db, secretKey = testHostKey())
            val cfg = AndroidHostConfig(
                common = HostCommonConfig(
                    workers = 24,
                    workersSpec = "auto",
                    workersMax = 16,
                    autoDetectInterface = false,
                    findProcess = true,
                    maxEmittedOutbounds = 4096,
                    dnsListen = "127.0.0.1:1053",
                ),
                android = AndroidHostSection(
                    runMode = AndroidRunMode.PROXY_ONLY,
                    webdavUrl = "https://dav.example.com/nexus/",
                    webdavPassword = "secret-dav-password",
                    syncPassphrase = "secret-sync-passphrase",
                    autoStartOnBoot = true,
                ),
            )
            hostStore.save(cfg)

            val loadedHost = hostStore.load()
            assertEquals(2, HostCommonConfig.SCHEMA_VERSION)
            assertTrue(loadedHost.toJson().contains("\"schema_version\": 2"))
            assertEquals(24, loadedHost.common.workers)
            assertEquals("auto", loadedHost.common.workersSpec)
            assertEquals(16, loadedHost.common.workersMax)
            assertFalse(loadedHost.common.autoDetectInterface)
            assertTrue(loadedHost.common.findProcess)
            assertEquals(4096, loadedHost.common.maxEmittedOutbounds)
            assertEquals("127.0.0.1:1053", loadedHost.common.dnsListen)
            assertEquals("secret-dav-password", loadedHost.android.webdavPassword)
            assertEquals("secret-sync-passphrase", loadedHost.android.syncPassphrase)

            val storedKv = db.getHostKv(NexusClientDatabase.KV_ANDROID_HOST_CONFIG).orEmpty()
            assertFalse(storedKv.contains("secret-dav-password"))
            assertFalse(storedKv.contains("secret-sync-passphrase"))
            assertTrue(hostStore.secretFile.isFile)
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(hostStore.secretFile.toPath()))

            val telStore = TelemetryStore(db)
            telStore.setOutboundMode("global")
            telStore.recordUnexpectedCrash("exit=139")
            db.updateNodeLatency("hk-01", 55L)
            val loadedTel = telStore.load()
            assertEquals("global", loadedTel.outboundMode)
            assertTrue(loadedTel.unreadUnexpectedCrash)
            assertEquals(55L, loadedTel.outbounds["hk-01"]?.latencyMs)
            assertNotNull(db.getHostKv(NexusClientDatabase.KV_TELEMETRY_STATE))
        } finally {
            dir.deleteRecursively()
        }
    }
}
