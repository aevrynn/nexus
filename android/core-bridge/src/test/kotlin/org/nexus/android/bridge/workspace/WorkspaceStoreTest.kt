package org.nexus.android.bridge.workspace

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.model.ShareLinkParser
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.nio.file.Files

class WorkspaceStoreTest {
    @Test
    fun delayedImportCannotReplacePinOrSelectionAtSameRevision() {
        val db = NexusClientDatabase.inMemory()
        val store = WorkspaceStore(db)
        store.save(WorkspaceDocument(outbounds = listOf(WorkspaceOutbound("edge", name = "Initial"))))
        val initial = store.loadOrInit()
        val replacement = initial.copy(outbounds = emptyList())
        db.setOutboundPinned("edge", true)
        assertFalse(store.saveIfUnchanged(initial, replacement))
        val pinned = store.loadOrInit()
        assertTrue(pinned.outbounds.single().pinned)
        assertEquals(initial.revision, pinned.revision)
        store.updateGroupSelectedTarget(pinned.groups.single().id, "edge")
        assertFalse(store.saveIfUnchanged(pinned, replacement))
        val selected = store.loadOrInit()
        assertEquals("edge", selected.groups.single().selectedTarget)
        assertTrue(store.saveIfUnchanged(selected, selected.copy(revision = 99)))
        assertEquals(selected.revision + 1, store.loadOrInit().revision)
    }

    @Test
    fun syncCommitChecksWorkspaceAndAccountAndDoesNotRewriteKeys() {
        val dir = Files.createTempDirectory("nexus-sync-commit").toFile()
        try {
            val paths = RuntimeSocketPaths(dir)
            val db = NexusClientDatabase.inMemory()
            val store = WorkspaceStore(db)
            val hosts = AndroidHostConfigStore(File(dir, "host.json"), db, secretKey = testHostKey())
            val base = store.loadOrInit()
            val next = base.copy(revision = 9)
            hosts.save(AndroidHostConfig(android = AndroidHostSection(
                webdavUrl = "https://one.example", webdavPassword = "private", syncPassphrase = "sync-key",
            )))
            val before = hosts.load(paths)
            hosts.save(before.copy(android = before.android.copy(webdavUrl = "https://two.example")))
            assertFalse(hosts.commitSyncIfUnchanged(paths, before, base, next, "stale", 9))
            assertEquals(base, store.loadOrInit())
            val current = hosts.load(paths)
            val keys = hosts.secretFile.readBytes()
            store.updateGroupSelectedTarget(base.groups.single().id, "direct")
            assertFalse(hosts.commitSyncIfUnchanged(paths, current, base, next, "stale", 9))
            assertTrue(hosts.load(paths).android.lastSyncedEtag.isEmpty())
            val selected = store.loadOrInit()
            assertThrows(java.io.IOException::class.java) {
                hosts.commitSyncIfUnchanged(paths, current, selected, next, "unused", 9) {
                    throw java.io.IOException("backup failed")
                }
            }
            assertEquals(selected, store.loadOrInit())
            assertTrue(hosts.load(paths).android.lastSyncedEtag.isEmpty())
            assertTrue(hosts.commitSyncIfUnchanged(paths, current, selected, next, "fresh", 9))
            assertEquals(9L, store.loadOrInit().revision)
            assertEquals("fresh", hosts.load(paths).android.lastSyncedEtag)
            assertTrue(keys.contentEquals(hosts.secretFile.readBytes()))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun cancellationBeforeRenamePreservesPublishedFileAndCleansTemporaryFile() {
        val dir = Files.createTempDirectory("nexus-publish-cancel").toFile()
        try {
            val file = File(dir, "composed.kdl")
            SecretFileIO.atomicWriteSecret0600(file, "prior")
            assertThrows(kotlinx.coroutines.CancellationException::class.java) {
                SecretFileIO.atomicWriteSecret0600(file, "new") { throw kotlinx.coroutines.CancellationException("cancelled") }
            }
            assertEquals("prior", file.readText())
            assertEquals(listOf(file), dir.listFiles().orEmpty().toList())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun fullWorkspaceV2JsonRoundTripAndPortableBoundary() {
        val doc = WorkspaceDocument(
            schemaVersion = 2,
            revision = 7L,
            updatedAtMs = 1_700_000_000_000L,
            activeConfigMode = WorkspaceDocument.CONFIG_MODE_WORKSPACE,
            activeRoutingSchemeId = "rs1",
            outbounds = listOf(
                WorkspaceOutbound(
                    id = "n1",
                    tag = WorkspaceTags.makeCollisionFreeTag("ob_", "n1"),
                    name = "HK-Edge",
                    subscriptionId = "sub1",
                    kind = OutboundKind.PROTOCOL,
                    node = NodeConfig(
                        protocol = "vless",
                        server = "hk.example.com",
                        port = 443,
                        password = "uuid-secret-value",
                        flow = "xtls-rprx-vision",
                        tls = NodeTlsConfig(
                            enabled = true,
                            sni = "cdn.example.com",
                            fingerprint = "chrome",
                            certSha256 = listOf("ab:cd:ef"),
                            realityPublicKey = "pubKey123",
                            realityShortId = "0102",
                            echMode = "auto",
                            echQueryServerName = "cloudflare-ech.com",
                            fragment = true,
                            recordFragment = true,
                        ),
                        transport = NodeTransportConfig(
                            type = "xhttp",
                            host = "cdn.example.com",
                            path = "/stream",
                            xhttpMode = "auto",
                            xhttpProtocol = "h2",
                            headers = mapOf("X-Test" to "1"),
                            maxEarlyData = 2048,
                            earlyDataHeaderName = "Sec-WebSocket-Protocol",
                            grpcIdleTimeoutMs = 30_000,
                            grpcPingTimeoutMs = 15_000,
                            grpcPermitWithoutStream = true,
                        ),
                        multiplex = NodeMultiplexConfig(enabled = true, protocol = "h2mux", maxConnections = 4, padding = true),
                        extra = NodeExtraConfig(hy2Ports = "20000-20100", hy2UpMbps = 100, tuicUdpOverStream = true),
                    ),
                    pinned = true,
                    sortOrder = 0,
                ),
                WorkspaceOutbound(
                    id = "c1",
                    tag = WorkspaceTags.makeCollisionFreeTag("ob_", "c1"),
                    name = "Relay-Exit",
                    kind = OutboundKind.CUSTOM_KDL,
                    customKdl = """outbound "{{tag}}" type="direct"""",
                    detourTarget = "n1",
                    sortOrder = 1,
                ),
            ),
            groups = listOf(
                WorkspaceDefaults.canonicalProxyGroup(selectedTarget = "n1"),
                WorkspaceGroup(
                    id = "g1",
                    tag = WorkspaceTags.makeCollisionFreeTag("grp_", "g1"),
                    name = "Auto-Group",
                    mode = "url-test",
                    staticMembers = listOf("n1", "c1"),
                    filters = listOf(GroupFilter(subscriptionId = "sub1", includeRegex = "^HK", excludeRegex = "Exp")),
                    probe = GroupProbeConfig(toleranceMs = 45),
                    interruptExistConnections = true,
                ),
            ),
            subscriptions = listOf(
                SubscriptionItem(
                    id = "sub1",
                    name = "MainSub",
                    kind = SubscriptionKind.NODE_LIST,
                    fullConfigMode = FullConfigMode.IMPORTED_GRAPH,
                    defaultDetourTarget = "n1",
                    url = "https://sub.example.com/feed",
                    moreUrls = listOf("https://backup.example.com/feed"),
                    usage = SubscriptionUsage(
                        uploadBytes = 1024L,
                        downloadBytes = 4096L,
                        totalBytes = 100_000L,
                        expireUnixSec = 1_900_000_000L,
                        profileTitle = "Main Edge",
                    ),
                ),
            ),
            routingSchemes = listOf(
                RoutingSchemeItem(
                    id = "rs1",
                    name = "Split",
                    domainStrategy = "ip-if-non-match",
                    defaultTarget = WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID,
                    rules = listOf(
                        RoutingRuleItem(
                            id = "r1",
                            scope = "both",
                            target = "g1",
                            domains = listOf("domain:openai.com"),
                            desktopProcess = listOf("curl"),
                            androidPackages = listOf("com.android.chrome"),
                            tlsFragment = true,
                        ),
                    ),
                ),
            ),
            dns = DnsConfig(
                mode = "simple",
                simple = SimpleDnsConfig(
                    remoteDetourTarget = "g1",
                    fakeIpEnabled = true,
                    fakeIpV4Pool = "198.18.0.0/16",
                    fakeIpV6Pool = "fc00::/18",
                    strategy = "prefer_ipv4",
                    hosts = mapOf("router.lan" to "192.168.1.1"),
                ),
            ),
            ruleSets = listOf(RuleSetAsset(tag = "cn", sourceType = "local", format = "nxmm", path = "cn.nxmm")),
            rawConfigs = listOf(RawConfigItem(id = "raw_1", name = "Corp", untrusted = true, overrideDns = true, kdl = "workers 1\n")),
        )

        val encoded = WorkspaceJsonCodec.encode(doc)
        assertFalse(WorkspaceJsonCodec.encodeGroup(doc.groups.last()).has("sort_order"))
        assertTrue(WorkspaceJsonCodec.encodeOutbound(doc.outbounds.last()).has("sort_order"))
        assertFalse(encoded.contains("auto_update_minutes"))
        assertFalse(encoded.contains("web_page_url"))
        assertFalse(encoded.contains("support_url"))
        assertFalse(encoded.contains("per_app_mode"))
        assertFalse(encoded.contains("mixed_listen"))
        assertFalse(encoded.contains("allowInsecure"))
        assertFalse(encoded.contains("unread_unexpected_crash"))
        assertTrue(encoded.contains("\"schema_version\": 2"))
        assertTrue(encoded.contains("\"interrupt_exist_connections\": true"))
        assertTrue(encoded.contains("\"ech_query_server_name\": \"cloudflare-ech.com\""))
        assertTrue(encoded.contains("\"max_early_data\": 2048"))
        assertTrue(encoded.contains("\"router.lan\": \"192.168.1.1\""))

        val decoded = WorkspaceJsonCodec.decode(encoded)
        assertEquals(doc, decoded)
    }

    @Test
    fun strictlyRejectsUnsupportedSchemaVersionsAndParsesVlessReality() {
        val uri = "vless://11111111-1111-1111-1111-111111111111@edge.example.com:443?type=tcp&security=reality&sni=www.microsoft.com&fp=chrome&pbk=abc123&sid=0102&flow=xtls-rprx-vision#VLESS-Reality"
        val item = WorkspaceDefaults.fromParsedOutbound("n-reality", ShareLinkParser.parse(uri).getOrThrow())
        assertEquals("", item.node.transport.type)
        assertEquals("xtls-rprx-vision", item.node.flow)
        assertEquals("abc123", item.node.tls.realityPublicKey)

        // Fail-closed on unsupported, absent, null, string, float, or non-integer schema_version (P3A-M5)
        listOf(
            """{"schema_version": 1, "profiles": []}""",
            """{"schema_version": 3}""",
            """{"schema_version": 0}""",
            """{"outbounds": []}""",
            """{"schema_version": null, "outbounds": []}""",
            """{"schema_version": "2", "outbounds": []}""",
            """{"schema_version": 2.0, "outbounds": []}""",
            """{"schema_version": 2.5, "outbounds": []}""",
            """{"schema_version": true, "outbounds": []}""",
        ).forEach { badJson ->
            assertThrows("Expected rejection for $badJson", IllegalArgumentException::class.java) {
                WorkspaceJsonCodec.decode(badJson)
            }
        }
        assertEquals(2, WorkspaceJsonCodec.decode("""{"schema_version": 2}""").schemaVersion)
    }

    @Test
    fun storeInitializesV2InSqliteAndWrites0600CoreInput() {
        val dir = Files.createTempDirectory("nexus-ws-test").toFile()
        try {
            val db = NexusClientDatabase.inMemory(File(dir, NexusClientSchema.DEFAULT_DB_NAME))
            val store = WorkspaceStore(db)
            val initial = store.loadOrInit()
            assertEquals(2, initial.schemaVersion)
            assertEquals(1L, initial.revision)
            assertTrue(initial.outbounds.isEmpty())
            assertTrue(initial.groups.any { it.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID })
            assertTrue(initial.routingSchemes.isNotEmpty())

            val withNodes = store.save(
                initial.copy(
                    outbounds = listOf(
                        WorkspaceOutbound(id = "n-tokyo", name = "Tokyo-Core", node = NodeConfig(protocol = "vless", server = "jp.example.com", port = 443)),
                        WorkspaceOutbound(id = "n-hk", name = "HK-Gaming", node = NodeConfig(protocol = "trojan", server = "hk.example.com", port = 443)),
                    ),
                ),
            )
            assertEquals(2L, withNodes.revision)
            assertEquals(2, store.loadOrInit().outbounds.size)

            val trimmed = store.save(withNodes.copy(outbounds = withNodes.outbounds.take(1)))
            assertEquals(3L, trimmed.revision)
            assertEquals(1, store.loadOrInit().outbounds.size)

            assertEquals(trimmed, WorkspaceJsonCodec.decode(store.workspaceJson()))
            assertFalse(File(dir, "compose-ws.json").exists())
        } finally {
            dir.deleteRecursively()
        }
    }
}
