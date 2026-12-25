package org.nexus.android.ui

import android.content.ContextWrapper
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.core.CoreValidationResult
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.ComposeResult
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.NodeExtraConfig
import org.nexus.android.bridge.workspace.OutboundKind
import org.nexus.android.bridge.workspace.OvpnConvertResult
import org.nexus.android.bridge.workspace.OvpnConvertedNode
import org.nexus.android.bridge.workspace.RuleSetAsset
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceHttpClient
import org.nexus.android.bridge.workspace.WorkspaceJsonCodec
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.bridge.workspace.WorkspaceOvpnPullFilter
import org.nexus.android.bridge.workspace.WorkspaceWireGuardPeer
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.atomic.AtomicReference

class AuditFixesRound2C2Test {

    private fun newTestCoordinator(root: File): Triple<WorkspaceCoordinator, AndroidStoragePaths, NexusClientDatabase> {
        val storage = AndroidStoragePaths(
            filesDir = File(root, "files"),
            cacheRootDir = File(root, "cache"),
            noBackupDir = File(root, "nobackup"),
        )
        storage.ensureDirectories()
        val sockets = storage.runtimeSockets()
        val db = NexusClientDatabase.inMemory(storage.dbFile)
        val coordinator = WorkspaceCoordinator(
            dataDir = storage.dataDir,
            socketPaths = sockets,
            db = db,
            supervisor = CoreProcessSupervisor(ContextWrapper(null), nativeLibDirOverride = root),
            controlClient = NexusControlClient(sockets.controlSocket.absolutePath),
            storagePaths = storage,
        )
        return Triple(coordinator, storage, db)
    }

    @Test
    fun `H-6 and M-11 node edit and save preserve WireGuard peers Ovpn pull filters and top-level http_clients`() = runBlocking {
        val root = Files.createTempDirectory("nexus-r2-edit-preserve").toFile()
        try {
            val (coordinator, _, db) = newTestCoordinator(root)
            val wgOutbound = WorkspaceOutbound(
                id = "ob_wg_1",
                name = "Office Mesh WG",
                subscriptionId = "sub_corp",
                kind = OutboundKind.PROTOCOL,
                node = NodeConfig(
                    protocol = "wireguard",
                    server = "",
                    port = 0,
                    password = "wg-private-key",
                    extra = NodeExtraConfig(
                        wgListenPort = 51822,
                        wgKeepaliveS = 20,
                        wgMtu = 1400,
                        wgPeers = listOf(
                            WorkspaceWireGuardPeer(
                                server = "wg-a.example.net",
                                port = 51820,
                                publicKey = "pub-a",
                                presharedKey = "psk-a",
                                allowedIps = listOf("10.10.0.0/16"),
                                reserved = "1,2,3",
                                keepaliveS = 25,
                            ),
                            WorkspaceWireGuardPeer(
                                server = "wg-b.example.net",
                                port = 51821,
                                publicKey = "pub-b",
                                allowedIps = listOf("10.20.0.0/16"),
                                keepaliveS = 30,
                            ),
                        ),
                    ),
                ),
            )
            val ovpnOutbound = WorkspaceOutbound(
                id = "ob_ovpn_1",
                name = "Corp OpenVPN",
                subscriptionId = "sub_corp",
                kind = OutboundKind.PROTOCOL,
                node = NodeConfig(
                    protocol = "openvpn-client",
                    server = "vpn.example.net",
                    port = 1194,
                    extra = NodeExtraConfig(
                        ovpnRemoteRandom = true,
                        ovpnRenegBytes = 2_147_483_648uL,
                        ovpnRenegPkts = 9_999_999uL,
                        ovpnPullFilters = listOf(
                            WorkspaceOvpnPullFilter("reject", "redirect-gateway"),
                            WorkspaceOvpnPullFilter("ignore", "dhcp-option DNS"),
                        ),
                    ),
                ),
            )
            val seeded = WorkspaceDocument(
                subscriptions = listOf(SubscriptionItem(id = "sub_corp", name = "Corp")),
                outbounds = listOf(wgOutbound, ovpnOutbound),
                ruleSets = listOf(
                    RuleSetAsset(
                        tag = "corp-rs",
                        sourceType = "remote",
                        url = "https://rules.example.net/corp.nxmm",
                        httpClient = "corp-http",
                        sourceSubscriptionId = "sub_corp",
                    ),
                ),
                httpClients = listOf(
                    WorkspaceHttpClient(
                        tag = "corp-http",
                        detourTarget = "grp_proxy",
                        domainResolver = "dns-direct",
                        caFile = "/etc/ssl/corp.pem",
                        sourceSubscriptionId = "sub_corp",
                    ),
                ),
                defaultHttpClient = "corp-http",
            )
            coordinator.workspaceStore.save(seeded, bumpRevision = false)

            // Edit multi-peer WG node via buildEditedOutbound (name + MTU change)
            val editedWg = buildEditedOutbound(
                editingOutbound = wgOutbound,
                name = "Office Mesh WG Renamed",
                subId = "sub_corp",
                detourTarget = "",
                nodeDraft = wgOutbound.node.copy(extra = wgOutbound.node.extra.copy(wgMtu = 1360)),
                document = seeded,
            ).getOrThrow()
            coordinator.saveOutbound(editedWg, isEdit = true, running = false)

            // Edit OpenVPN node via buildEditedOutbound (name + MTU change)
            val editedOvpn = buildEditedOutbound(
                editingOutbound = ovpnOutbound,
                name = "Corp OpenVPN Renamed",
                subId = "sub_corp",
                detourTarget = "",
                nodeDraft = ovpnOutbound.node.copy(extra = ovpnOutbound.node.extra.copy(ovpnMtu = 1440)),
                document = db.loadWorkspace()!!,
            ).getOrThrow()
            coordinator.saveOutbound(editedOvpn, isEdit = true, running = false)

            val reloaded = db.loadWorkspace()!!
            val savedWg = reloaded.outbounds.first { it.id == "ob_wg_1" }
            assertEquals("Office Mesh WG Renamed", savedWg.name)
            assertEquals(1360, savedWg.node.extra.wgMtu)
            assertEquals(51822, savedWg.node.extra.wgListenPort)
            assertEquals(2, savedWg.node.extra.wgPeers.size)
            assertEquals("pub-a", savedWg.node.extra.wgPeers[0].publicKey)
            assertEquals("pub-b", savedWg.node.extra.wgPeers[1].publicKey)

            val savedOvpn = reloaded.outbounds.first { it.id == "ob_ovpn_1" }
            assertEquals("Corp OpenVPN Renamed", savedOvpn.name)
            assertEquals(1440, savedOvpn.node.extra.ovpnMtu)
            assertTrue(savedOvpn.node.extra.ovpnRemoteRandom)
            assertEquals(2_147_483_648uL, savedOvpn.node.extra.ovpnRenegBytes)
            assertEquals(9_999_999uL, savedOvpn.node.extra.ovpnRenegPkts)
            assertEquals(2, savedOvpn.node.extra.ovpnPullFilters.size)

            assertEquals("corp-http", reloaded.defaultHttpClient)
            assertEquals(1, reloaded.httpClients.size)
            val exported = WorkspaceJsonCodec.decode(WorkspaceJsonCodec.encode(reloaded))
            assertEquals(reloaded, exported)

            // Deleting subscription removes its owned http_clients & clears dangling default_http_client
            coordinator.deleteSubscription("sub_corp", running = false)
            val afterDelete = db.loadWorkspace()!!
            assertTrue(afterDelete.httpClients.isEmpty())
            assertEquals("", afterDelete.defaultHttpClient)
            assertTrue(afterDelete.ruleSets.isEmpty())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `M-9 staging acquisition IOException is reported through import result and never escapes`() = runBlocking {
        val root = Files.createTempDirectory("nexus-r2-m9-io").toFile()
        try {
            val (coordinator, storage, _) = newTestCoordinator(root)
            // Replace secretsDir with a regular file so SecretFileIO.createUniquePrivateSubdir throws IOException
            storage.secretsDir.deleteRecursively()
            storage.secretsDir.writeText("blocker")

            val empty = coordinator.importOvpnConfig("", running = false, english = true)
            assertFalse(empty.saved)
            assertTrue(empty.message.contains("Empty configuration"))
            val (state, msg, saved) = coordinator.importOvpnConfig(
                content = "client\ndev tun\nremote vpn.example.net 1194\n",
                nameHint = "corp",
                running = false,
            )
            assertFalse(saved)
            assertFalse("Filesystem error on staging must not lock SQLite", state.isStorageBlocked)
            assertTrue("Error message must report import failure: $msg", msg.contains(".ovpn 导入失败"))
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `ovpn import uses encoded UTF-8 byte count for both pasted and shared content`() = runBlocking {
        assertTrue(fitsOvpnLimit("a".repeat(MAX_OVPN_IMPORT_BYTES)))
        assertFalse(fitsOvpnLimit("a".repeat(MAX_OVPN_IMPORT_BYTES + 1)))
        val full = "中".repeat(MAX_OVPN_IMPORT_BYTES / 3)
        assertTrue(fitsOvpnLimit(full + "a"))
        assertFalse(fitsOvpnLimit(full + "aa"))
    }

    @Test
    fun `M-9 cancellation right after IO staging creation cleans up staging dir without orphaning`() = runBlocking {
        val root = Files.createTempDirectory("nexus-r2-m9-cancel").toFile()
        try {
            val (coordinator, _, _) = newTestCoordinator(root)
            val createdDirRef = AtomicReference<File?>(null)
            val dirCreatedSignal = CompletableDeferred<File>()
            val allowReturn = CompletableDeferred<Unit>()

            val job = async {
                coordinator.importOvpnConfigInternal(
                    content = "client\ndev tun\nremote vpn.example.net 1194\n",
                    nameHint = "corp",
                    running = false,
                    createStagingDir = { parent, prefix, onCreated ->
                        val dir = SecretFileIO.createUniquePrivateSubdir(parent, prefix, onCreated)
                        createdDirRef.set(dir)
                        SecretFileIO.atomicWriteSecret0600(File(dir, "leaked-key.secret"), "PRIVATE-KEY")
                        dirCreatedSignal.complete(dir)
                        // Block IO thread briefly until caller cancels the coroutine before withContext returns!
                        runBlocking { allowReturn.await() }
                        dir
                    },
                    convertOvpn = { _, _ ->
                        error("convertOvpn must not run after cancellation during staging return")
                    },
                )
            }

            val createdDir = dirCreatedSignal.await()
            assertTrue(createdDir.isDirectory)
            // Cancel coroutine BEFORE withContext(Dispatchers.IO) returns to caller dispatcher
            job.cancel()
            allowReturn.complete(Unit)

            val outcome = runCatching { job.await() }
            assertTrue("Cancelled import must throw CancellationException", outcome.exceptionOrNull() is CancellationException)
            assertFalse("Staging dir must be wiped & deleted even when cancelled on dispatcher return", createdDir.exists())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `L-2 structured-only commit deletes staging dir while custom_kdl retains only referenced files`() = runBlocking {
        val root = Files.createTempDirectory("nexus-r2-l2-staging").toFile()
        try {
            val (coordinator, _, db) = newTestCoordinator(root)

            // 1. Structured-only (`kind == "protocol"`): Core wrote staged secrets, but node uses inline fields
            val structuredDirRef = AtomicReference<File?>(null)
            val (_, structuredMsg, saved) = coordinator.importOvpnConfigInternal(
                content = "client\ndev tun\nremote vpn.example.net 1194\n",
                nameHint = "structured-vpn",
                running = false,
                convertOvpn = { _, stagingDir ->
                    structuredDirRef.set(stagingDir)
                    val unusedSecret = File(stagingDir, "corp-ca.secret")
                    SecretFileIO.atomicWriteSecret0600(unusedSecret, "UNUSED-PEM")
                    OvpnConvertResult(
                        ok = true,
                        nodes = listOf(
                            OvpnConvertedNode(
                                tag = "失败-over",
                                protocol = "openvpn-client",
                                host = "vpn.example.net",
                                port = 1194,
                                secretFiles = listOf(unusedSecret.absolutePath),
                                kdl = """endpoint "structured-vpn" type="openvpn-client" { ca-file "${unusedSecret.absolutePath}" }""",
                                node = NodeConfig(protocol = "openvpn-client", server = "vpn.example.net", port = 1194),
                            ),
                        ),
                    )
                },
            )
            assertTrue(saved)
            assertTrue(structuredMsg.contains("失败"))
            assertTrue(structuredMsg.contains("已导入"))
            assertEquals(1, db.loadWorkspace()!!.outbounds.size)
            assertEquals(OutboundKind.PROTOCOL, db.loadWorkspace()!!.outbounds.single().kind)
            assertFalse("Structured-only commit must delete unused staging dir", structuredDirRef.get()!!.exists())

            // 2. Fallback `custom_kdl` referencing 1 of 2 staged files: retain ONLY the referenced file
            val customDirRef = AtomicReference<File?>(null)
            val keptFileRef = AtomicReference<File?>(null)
            val unreferencedFileRef = AtomicReference<File?>(null)
            val (_, customMsg) = coordinator.importOvpnConfigInternal(
                content = "client\ndev tun\nremote vpn2.example.net 1194\n",
                nameHint = "fallback-vpn",
                running = false,
                convertOvpn = { _, stagingDir ->
                    customDirRef.set(stagingDir)
                    val kept = File(stagingDir, "fallback-ca.secret")
                    val extra = File(stagingDir, "unused-peer.secret")
                    SecretFileIO.atomicWriteSecret0600(kept, "REFERENCED-PEM")
                    SecretFileIO.atomicWriteSecret0600(extra, "UNREFERENCED-PEM")
                    keptFileRef.set(kept)
                    unreferencedFileRef.set(extra)
                    OvpnConvertResult(
                        ok = true,
                        nodes = listOf(
                            OvpnConvertedNode(
                                tag = "fallback-vpn",
                                protocol = "openvpn-client",
                                host = "vpn2.example.net",
                                port = 1194,
                                secretFiles = listOf(kept.absolutePath),
                                kdl = """endpoint "fallback-vpn" type="openvpn-client" { ca-file "${kept.absolutePath}" }""",
                                node = null,
                            ),
                        ),
                    )
                },
            )
            assertTrue(customMsg.contains("已导入"))
            assertTrue("Staging dir must be retained for referenced custom_kdl file", customDirRef.get()!!.isDirectory)
            assertTrue("Referenced secret file must remain", keptFileRef.get()!!.isFile)
            assertFalse("Unreferenced secret file must be wiped & deleted", unreferencedFileRef.get()!!.exists())

            // 3. Fallback `custom_kdl` that references NO files in staging dir: delete staging dir too
            val emptyRefDirRef = AtomicReference<File?>(null)
            coordinator.importOvpnConfigInternal(
                content = "client\ndev tun\nremote vpn3.example.net 1194\n",
                nameHint = "inline-kdl-vpn",
                running = false,
                convertOvpn = { _, stagingDir ->
                    emptyRefDirRef.set(stagingDir)
                    SecretFileIO.atomicWriteSecret0600(File(stagingDir, "orphan.secret"), "ORPHAN")
                    OvpnConvertResult(
                        ok = true,
                        nodes = listOf(
                            OvpnConvertedNode(
                                tag = "inline-kdl-vpn",
                                protocol = "openvpn-client",
                                host = "vpn3.example.net",
                                port = 1194,
                                kdl = """endpoint "inline-kdl-vpn" type="openvpn-client" { server "vpn3.example.net" port=1194 }""",
                                node = null,
                            ),
                        ),
                    )
                },
            )
            assertFalse("Staging dir with zero KDL references must be deleted", emptyRefDirRef.get()!!.exists())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `M-10 offline Explain uses private per-run secretsDir inside one temp dir and cleans up completely`() = runBlocking {
        val root = Files.createTempDirectory("nexus-r2-m10-explain").toFile()
        try {
            val (coordinator, _, _) = newTestCoordinator(root)
            val liveSecretsDir = coordinator.socketPaths.secretsDir
            liveSecretsDir.mkdirs()
            val liveSentinel = File(liveSecretsDir, "boot-live.secret")
            SecretFileIO.atomicWriteSecret0600(liveSentinel, "BOOT-LIVE-SECRET")

            val capturedRunDir = AtomicReference<File?>(null)
            val capturedSecretsDir = AtomicReference<File?>(null)
            val capturedExplainSecret = AtomicReference<File?>(null)

            val result = coordinator.explainRuleInternal(
                target = "example.com:443",
                routeMode = "rule",
                running = false,
                composeOverride = { emitKdlFile, secretsDir, workDir ->
                    capturedRunDir.set(workDir)
                    capturedSecretsDir.set(secretsDir)
                    assertNotEquals("Offline Explain MUST NEVER pass live secretsDir", liveSecretsDir.canonicalFile, secretsDir.canonicalFile)
                    assertEquals("Private secretsDir must live inside parent explain runDir", workDir.canonicalFile, secretsDir.parentFile?.canonicalFile)
                    assertEquals("Snapshot KDL must live inside parent explain runDir", workDir.canonicalFile, emitKdlFile.parentFile?.canonicalFile)
                    val perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(secretsDir.toPath()))
                    assertEquals("Private explain secretsDir must be 0700", "rwx------", perms)

                    val explainSecret = File(secretsDir, "explain-ca.pem")
                    SecretFileIO.atomicWriteSecret0600(explainSecret, "EXPLAIN-TEMP-CA")
                    capturedExplainSecret.set(explainSecret)
                    SecretFileIO.atomicWriteSecret0600(
                        emitKdlFile,
                        """
                            schema-version 1
                            inbounds {
                              inbound "tun-explain" type="tun" { mtu 1400 }
                            }
                            endpoints {
                              endpoint "ob_1" type="openvpn-client" { ca-file "${explainSecret.absolutePath}" }
                            }
                        """.trimIndent(),
                    )
                    ComposeResult(ok = true, activeInboundTag = "tun-explain")
                },
                explainOverride = { configFile, inbound, target, routeMode ->
                    assertEquals("tun-explain", inbound)
                    assertEquals("example.com:443", target)
                    assertEquals("rule", routeMode)
                    assertTrue("Snapshot KDL must exist during explain", configFile.isFile)
                    assertTrue("Private explain secret must remain alive through explain call", capturedExplainSecret.get()!!.isFile)
                    CoreValidationResult(true, "MATCH direct")
                },
            )

            assertNotNull(result)
            assertTrue(result!!.ok)
            assertEquals("MATCH direct", result.output)
            assertFalse("Entire explain temp parent dir must be deleted after explain", capturedRunDir.get()!!.exists())
            assertFalse("Private explain secretsDir must be deleted after explain", capturedSecretsDir.get()!!.exists())
            assertEquals("Live shared secretsDir must remain untouched", "BOOT-LIVE-SECRET", liveSentinel.readText())
            assertEquals(1, liveSecretsDir.listFiles()?.size ?: 0)

            // Verify cleanup also runs on explain exception / failure
            val failRunDir = AtomicReference<File?>(null)
            val errResult = runCatching {
                coordinator.explainRuleInternal(
                    target = "example.com:443",
                    routeMode = "rule",
                    running = false,
                    composeOverride = { emitKdlFile, secretsDir, workDir ->
                        failRunDir.set(workDir)
                        SecretFileIO.atomicWriteSecret0600(File(secretsDir, "temp.secret"), "TEMP")
                        SecretFileIO.atomicWriteSecret0600(emitKdlFile, """inbound "tun-in" type="tun" {}""")
                        ComposeResult(ok = true, activeInboundTag = "tun-in")
                    },
                    explainOverride = { _, _, _, _ ->
                        throw IllegalStateException("simulated explain failure")
                    },
                )
            }
            assertTrue(errResult.isFailure)
            assertFalse("Explain temp dir must be cleaned up even on failure", failRunDir.get()!!.exists())

            // Verify real composeForLaunchLocked offline explain path never touches live secretsDir or leaks runtime temp dirs
            coordinator.explainRule(target = "example.com", routeMode = "rule", running = false)
            assertEquals("Live shared secretsDir must still have only boot sentinel", listOf("boot-live.secret"), liveSecretsDir.listFiles()?.map { it.name })
            val leakedExplainDirs = coordinator.socketPaths.runtimeDir.listFiles { f -> f.name.startsWith("explain-") }.orEmpty()
            assertTrue("No explain-* temp directories may leak in runtimeDir", leakedExplainDirs.isEmpty())
        } finally {
            root.deleteRecursively()
        }
    }
}
