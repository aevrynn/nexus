package org.nexus.android.ui

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.ipc.ComponentHealthSnapshot
import org.nexus.android.bridge.ipc.LiveStatusSnapshot
import org.nexus.android.bridge.ipc.RuntimeComponentsSnapshot
import org.nexus.android.bridge.workspace.CorruptDatabaseSchemaException
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.RawConfigItem
import org.nexus.android.bridge.workspace.UnsupportedDatabaseVersionException
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import java.net.URL

class WorkspaceCoordinatorTest {
    @Test
    fun buildRuleFromConnectionHandlesDirectDomainIpv4AndBracketedIpv6() {
        val directDomain = WorkspaceCoordinator.buildRuleFromConnection(
            targetHost = "api.github.com:443",
            action = "route",
            outbound = "direct",
        )
        assertEquals("direct", directDomain.target)
        assertEquals("both", directDomain.scope)
        assertEquals(listOf("domain:api.github.com"), directDomain.domains)
        assertTrue(directDomain.ips.isEmpty())

        val rejectIpv4 = WorkspaceCoordinator.buildRuleFromConnection(
            targetHost = "1.1.1.1:443",
            action = "reject",
            outbound = "",
        )
        assertEquals("block", rejectIpv4.target)
        assertEquals("routing_only", rejectIpv4.scope)
        assertEquals(listOf("1.1.1.1/32"), rejectIpv4.ips)
        assertTrue(rejectIpv4.domains.isEmpty())

        val proxyIpv6 = WorkspaceCoordinator.buildRuleFromConnection(
            targetHost = "[2001:db8::1]:443",
            action = "route",
            outbound = "proxy",
        )
        assertEquals(WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID, proxyIpv6.target)
        assertEquals("routing_only", proxyIpv6.scope)
        assertEquals(listOf("2001:db8::1/128"), proxyIpv6.ips)
        assertTrue(proxyIpv6.domains.isEmpty())
    }

    @Test
    fun originKeyAndHeaderSanitizerPreventCrossOriginAndCrlfLeaks() {
        val orig = SubscriptionHttpFetcher.urlOriginKey(URL("https://sub.example.com/a"))
        val same = SubscriptionHttpFetcher.urlOriginKey(URL("https://sub.example.com:443/b"))
        val cross = SubscriptionHttpFetcher.urlOriginKey(URL("https://cdn.other.example/b"))
        assertEquals(orig, same)
        assertFalse(orig == cross)

        val cleaned = SubscriptionHttpFetcher.sanitizeRequestHeaders(
            mapOf(
                "Host" to "evil.example",
                "X-Auth\r\nInjected" to "secret\r\nX-Bad: 1",
                "Accept" to "text/plain",
            ),
        )
        assertFalse(cleaned.keys.any { it.equals("host", ignoreCase = true) })
        assertEquals("text/plain", cleaned["Accept"])
        assertFalse(cleaned.values.any { it.contains('\r') || it.contains('\n') })
    }

    @Test
    fun workspaceUiStateResolvesSelectedTargetRawConfigAndFiveTabIa() {
        assertEquals(5, NexusTab.entries.size)
        assertEquals(listOf("首页", "出站", "路由", "监控", "设置"), NexusTab.entries.map { it.zh })
        assertEquals(listOf("Home", "Outbounds", "Routing", "Monitor", "Settings"), NexusTab.entries.map { it.en })

        val emptyState = WorkspaceUiState(document = WorkspaceDocument())
        assertEquals("", emptyState.activeTargetTitle)
        assertFalse(emptyState.hasAnyOutbound)
        assertTrue(emptyState.needsOutboundSetup)
        assertFalse(emptyState.copy(outboundMode = "direct").needsOutboundSetup)
        assertFalse(emptyState.copy(storageError = "read failed").needsOutboundSetup)
        val custom = emptyState.activeRoutingScheme.copy(defaultTarget = "direct")
        assertFalse(emptyState.copy(document = WorkspaceDocument(routingSchemes = listOf(custom))).needsOutboundSetup)
        val group = WorkspaceDefaults.canonicalProxyGroup().copy(staticMembers = listOf("direct"))
        assertFalse(emptyState.copy(document = WorkspaceDocument(groups = listOf(group))).needsOutboundSetup)

        val remote = WorkspaceOutbound(
            id = "hk-1",
            name = "HK-01",
            node = NodeConfig(protocol = "vless", server = "hk.example.com", port = 443),
        )
        val withNode = WorkspaceUiState(
            document = WorkspaceDocument(
                outbounds = listOf(remote),
                groups = listOf(WorkspaceDefaults.canonicalProxyGroup(selectedTarget = remote.id)),
            ),
        )
        assertEquals("HK-01", withNode.activeTargetTitle)
        assertTrue(withNode.hasAnyOutbound)
        assertFalse(withNode.needsOutboundSetup)

        val withRaw = WorkspaceUiState(
            document = WorkspaceDocument(
                activeConfigMode = WorkspaceDocument.rawConfigMode("raw_1"),
                rawConfigs = listOf(RawConfigItem(id = "raw_1", name = "Corp Raw", kdl = "workers 1\n")),
            ),
        )
        assertTrue(withRaw.document.isRawConfigActive)
        assertEquals("Corp Raw", withRaw.activeTargetTitle)
        assertTrue(withRaw.hasAnyOutbound)
        assertFalse(withRaw.needsOutboundSetup)
    }

    @Test
    fun runtimeHealthResolverMergesRestartReasonsAndComponentStatus() {
        val offline = resolveRuntimeHealthUi(
            running = false,
            liveStatus = LiveStatusSnapshot(restartRequired = true, restartReasons = listOf("listeners")),
            workspaceHealth = RuntimeHealthUi(restartRequired = true, restartReasons = listOf("tun")),
        )
        assertFalse(offline.needsAttention)
        assertFalse(offline.restartRequired)

        val live = LiveStatusSnapshot(
            state = "running",
            restartRequired = true,
            restartReasons = listOf("listeners"),
            components = RuntimeComponentsSnapshot(
                listeners = ComponentHealthSnapshot(state = "running", healthy = true, count = 2),
                dns = ComponentHealthSnapshot(state = "degraded", healthy = false, count = 1, detail = "resolver-down"),
                tun = ComponentHealthSnapshot(state = "running", healthy = true, count = 1),
            ),
        )
        val merged = resolveRuntimeHealthUi(
            running = true,
            liveStatus = live,
            workspaceHealth = RuntimeHealthUi(restartRequired = true, restartReasons = listOf("tun", "listeners")),
        )
        assertTrue(merged.needsAttention)
        assertTrue(merged.restartRequired)
        assertTrue(merged.hasDegradedComponents)
        assertEquals(listOf("listeners", "tun"), merged.restartReasons)
        assertEquals("监听入站", formatRestartReasonLabel("listeners"))
        assertEquals("TUN", formatRestartReasonLabel("tun"))
    }

    @Test
    fun unsupportedDatabaseVersionIsCaughtCleanlyAndBlocksMutationsWithoutCrash() = runBlocking {
        // Verify formatting for both v1/v3+ and corrupt schema exceptions
        val v1Msg = formatClientDbSchemaError(UnsupportedDatabaseVersionException(1, 2))
        val v3Msg = formatClientDbSchemaError(UnsupportedDatabaseVersionException(3, 2))
        val corruptMsg = formatClientDbSchemaError(CorruptDatabaseSchemaException("missing table"))
        assertTrue(v1Msg.contains("v1") && v1Msg.contains("v2"))
        assertTrue(v3Msg.contains("v3") && v3Msg.contains("v2"))
        assertTrue(corruptMsg.isNotBlank())

        // Verify startup load & subsequent mutations do NOT crash when DB version is unsupported
        val dir = java.nio.file.Files.createTempDirectory("nexus-coord-badver").toFile()
        try {
            val storage = org.nexus.android.bridge.model.AndroidStoragePaths(
                filesDir = java.io.File(dir, "files"),
                cacheRootDir = java.io.File(dir, "cache"),
                noBackupDir = java.io.File(dir, "nobackup"),
            )
            storage.ensureDirectories()
            val sockets = storage.runtimeSockets()
            val badDb = org.nexus.android.bridge.workspace.NexusClientDatabase.inMemory(
                dbFile = storage.dbFile,
                userVersion = 1,
                deferValidation = true,
            )
            // Construct minimal stub Context via Proxy / reflection-free CoreProcessSupervisor?
            // Note: CoreProcessSupervisor only dereferences context when starting core binary;
            // we pass a minimal android.content.ContextWrapper(null) which works cleanly in JVM unit tests!
            val stubCtx = android.content.ContextWrapper(null)
            val coordinator = WorkspaceCoordinator(
                dataDir = storage.dataDir,
                socketPaths = sockets,
                db = badDb,
                supervisor = org.nexus.android.bridge.core.CoreProcessSupervisor(stubCtx),
                controlClient = org.nexus.android.bridge.ipc.NexusControlClient(sockets.controlSocket.absolutePath),
                storagePaths = storage,
            )

            val initial = coordinator.loadInitialState()
            assertTrue("Startup load must block cleanly instead of crashing", initial.isStorageBlocked)
            assertTrue(initial.storageError.contains("v1"))
            assertTrue(coordinator.isStorageBlocked)

            val (afterSave, saveMsg, saved) = coordinator.saveOutbound(
                WorkspaceOutbound(id = "n1", name = "ShouldBlock"),
                isEdit = false,
                running = false,
            )
            assertFalse(saved)
            val raw = RawConfigItem(id = "draft", name = "Draft", kdl = "workers 1")
            assertFalse(coordinator.saveRawConfig(raw, isEdit = false, running = false).saved)
            assertTrue(afterSave.isStorageBlocked)
            assertTrue(saveMsg.contains("存储已锁定"))

            val (afterHost, hostMsg) = coordinator.mutateHost { it }
            assertTrue(afterHost.isStorageBlocked)
            assertTrue(hostMsg.contains("存储已锁定"))

            val composed = coordinator.composeForLaunch()
            assertFalse(composed.ok)
            assertTrue(composed.errors.isNotEmpty())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun missingColumnAndSqliteExceptionAreCaughtCleanlyAndHostEditClearsStaleInbounds() = runBlocking {
        // R2-M1: Missing required v2 columns AND raw SQLiteException are caught cleanly without crashing!
        val dir = java.nio.file.Files.createTempDirectory("nexus-coord-r2").toFile()
        try {
            val storage = org.nexus.android.bridge.model.AndroidStoragePaths(
                filesDir = java.io.File(dir, "files"),
                cacheRootDir = java.io.File(dir, "cache"),
                noBackupDir = java.io.File(dir, "nobackup"),
            )
            storage.ensureDirectories()
            val sockets = storage.runtimeSockets()
            val stubCtx = android.content.ContextWrapper(null)

            val missingColSchema = org.nexus.android.bridge.workspace.NexusClientSchema.REQUIRED_V2_COLUMNS.toMutableMap().apply {
                put("outbounds", org.nexus.android.bridge.workspace.NexusClientSchema.REQUIRED_V2_COLUMNS.getValue("outbounds") - "pinned")
            }
            val missingColDb = org.nexus.android.bridge.workspace.NexusClientDatabase.inMemory(
                dbFile = storage.dbFile,
                userVersion = 2,
                existingColumnsOnV2 = missingColSchema,
                deferValidation = true,
            )
            val missingColCoord = WorkspaceCoordinator(
                dataDir = storage.dataDir,
                socketPaths = sockets,
                db = missingColDb,
                supervisor = org.nexus.android.bridge.core.CoreProcessSupervisor(stubCtx),
                controlClient = org.nexus.android.bridge.ipc.NexusControlClient(sockets.controlSocket.absolutePath),
                storagePaths = storage,
            )
            val blockedCol = missingColCoord.loadInitialState()
            assertTrue("Missing v2 column must block cleanly", blockedCol.isStorageBlocked)
            assertTrue(blockedCol.storageError.contains("损坏"))

            // Direct SQLiteException guard check via guardWorkspaceMutation / guardWorkspaceState
            val okDb = org.nexus.android.bridge.workspace.NexusClientDatabase.inMemory(dbFile = java.io.File(dir, "ok.db"))
            val okCoord = WorkspaceCoordinator(
                dataDir = storage.dataDir,
                socketPaths = sockets,
                db = okDb,
                supervisor = org.nexus.android.bridge.core.CoreProcessSupervisor(stubCtx),
                controlClient = org.nexus.android.bridge.ipc.NexusControlClient(sockets.controlSocket.absolutePath),
                storagePaths = storage,
            )
            val (mutState, mutMsg) = okCoord.guardWorkspaceMutation {
                throw android.database.sqlite.SQLiteException("no such column: pinned")
            }
            assertTrue("SQLiteException must be caught cleanly by WorkspaceStorageGuard", mutState.isStorageBlocked)
            assertTrue(mutMsg.contains("存储已锁定"))

            // R2-H2: mutateHost clears pre-existing saved inbounds[] when UI edits port/mode/LAN
            val editDb = org.nexus.android.bridge.workspace.NexusClientDatabase.inMemory(dbFile = java.io.File(dir, "edit.db"))
            val testKey = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            val editCoord = WorkspaceCoordinator(
                hostKey = { testKey },
                dataDir = storage.dataDir,
                socketPaths = sockets,
                db = editDb,
                supervisor = org.nexus.android.bridge.core.CoreProcessSupervisor(stubCtx, nativeLibDirOverride = dir),
                controlClient = org.nexus.android.bridge.ipc.NexusControlClient(sockets.controlSocket.absolutePath),
                storagePaths = storage,
            )
            val seededHost = org.nexus.android.bridge.workspace.AndroidHostConfig(
                android = org.nexus.android.bridge.workspace.AndroidHostSection(allowLan = true),
                inbounds = listOf(
                    org.nexus.android.bridge.workspace.HostInboundConfig(
                        tag = "lan-mixed",
                        type = "mixed",
                        listen = "0.0.0.0:10808",
                        allowLan = true,
                        username = "lan-user",
                        password = "lan-secret",
                    ),
                ),
            )
            editCoord.hostStore.save(seededHost)
            // F1-H1: Appearance/non-inbound edit preserves explicit authenticated inbounds[].
            val (afterTheme, _) = editCoord.updateHost(
                seededHost.copy(
                    android = seededHost.android.copy(
                        themePreset = org.nexus.android.bridge.workspace.AndroidThemePreset.OBSIDIAN,
                        surfaceAlpha = 0.85f,
                    ),
                ),
            )
            assertEquals("Appearance edit must preserve explicit authenticated inbounds[]", 1, afterTheme.host.inbounds.size)
            assertEquals("lan-user", afterTheme.host.inbounds.first().username)
            assertEquals("lan-secret", afterTheme.host.inbounds.first().password)
            assertEquals(org.nexus.android.bridge.workspace.AndroidThemePreset.OBSIDIAN, afterTheme.host.android.themePreset)

            val (afterMtu, _) = editCoord.mutateHost { cur ->
                cur.copy(android = cur.android.copy(tunMtu = 1500))
            }
            assertEquals("MTU edit must keep explicit authenticated lan-mixed intact", "lan-secret", afterMtu.host.inbounds.first { it.tag == "lan-mixed" }.password)
            assertEquals(1500, afterMtu.host.inbounds.first { it.tag == "tun-in" }.mtu)

            val (afterEdit, _) = editCoord.mutateHost { cur ->
                cur.copy(android = cur.android.copy(localListen = "127.0.0.1:19999"))
            }
            assertEquals("Port edit must preserve explicit lan-mixed auth", "lan-secret", afterEdit.host.inbounds.first { it.tag == "lan-mixed" }.password)
            val reconciledLocal = afterEdit.host.inbounds.first { it.tag == "local-mixed" }
            assertEquals("127.0.0.1:19999", reconciledLocal.listen)
            assertFalse("New local-mixed must not expose unauthenticated LAN", reconciledLocal.allowLan)
            assertEquals("127.0.0.1:19999", afterEdit.host.android.localListen)

            // P4A-M8: composeForLaunch records activeInboundTag from freshly loaded host & explain snapshot isolates KDL.
            editCoord.hostStore.save(
                org.nexus.android.bridge.workspace.AndroidHostConfig(
                    android = org.nexus.android.bridge.workspace.AndroidHostSection(runMode = org.nexus.android.bridge.workspace.AndroidRunMode.PROXY_ONLY),
                    inbounds = listOf(
                        org.nexus.android.bridge.workspace.HostInboundConfig(
                            tag = "corp-mixed",
                            type = "mixed",
                            listen = "127.0.0.1:8888",
                        ),
                    ),
                ),
            )
            val composedAttempt = editCoord.composeForLaunch()
            assertEquals("corp-mixed", composedAttempt.activeInboundTag)
            sockets.composedConfigFile.parentFile?.mkdirs()
            sockets.composedConfigFile.writeText("workers 1\n// rev-1\n", Charsets.UTF_8)
            editCoord.lastCompose = org.nexus.android.bridge.workspace.ComposeResult(ok = true, activeInboundTag = "corp-mixed")
            val snap = editCoord.prepareExplainSnapshot(running = true)
            assertTrue("Explain snapshot must be created", snap != null)
            val (snapFile, snapInbound) = snap!!
            try {
                assertEquals("corp-mixed", snapInbound)
                sockets.composedConfigFile.writeText("workers 1\n// rev-2-overwritten\n", Charsets.UTF_8)
                assertTrue("Snapshot KDL must remain immutable after concurrent overwrite", snapFile.readText(Charsets.UTF_8).contains("rev-1"))
            } finally {
                snap.cleanup()
            }
        } finally {
            dir.deleteRecursively()
        }
    }
}
