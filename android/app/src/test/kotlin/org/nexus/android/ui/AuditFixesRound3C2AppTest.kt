package org.nexus.android.ui

import android.content.ContextWrapper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertFalse
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.ipc.ControlOperationResult
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.workspace.ComposeResult
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.NodeExtraConfig
import org.nexus.android.bridge.workspace.OutboundKind
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import java.io.BufferedInputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import org.nexus.android.bridge.ignoreFailure

class AuditFixesRound3C2AppTest {

    @Test
    fun pendingReloadKeepsBothGenerationsAndDefiniteFailureRestoresTheOldFile() {
        val root = Files.createTempDirectory("nexus-reload").toFile()
        try {
            val sockets = org.nexus.android.bridge.model.RuntimeSocketPaths(root)
            val coordinator = WorkspaceCoordinator(
                root, sockets, NexusClientDatabase.inMemory(),
                CoreProcessSupervisor(ContextWrapper(null), nativeLibDirOverride = root),
                NexusControlClient(sockets.controlSocket.absolutePath),
            )
            val prior = ComposeResult(true, kdl = "previous", selectorTag = "old")
            val next = ComposeResult(true, kdl = "next", selectorTag = "next")
            val file = sockets.composedConfigFile
            file.writeText(next.kdl)
            coordinator.lastCompose = next
            coordinator.reloadRollback = ReloadRollback(prior, prior.kdl, previousGcSafe = true, nextGcSafe = true)
            coordinator.completeReload(ControlOperationResult(false, "pending", operationId = 9))
            assertEquals(next.kdl, file.readText())
            assertFalse(coordinator.collectPreviousSecrets)
            coordinator.completeReload(ControlOperationResult(false, "invalid"))
            assertEquals(prior.kdl, file.readText())
            assertEquals(prior, coordinator.lastCompose)
            assertTrue(coordinator.collectPreviousSecrets)
            coordinator.lastCompose = next
            coordinator.reloadRollback = ReloadRollback(prior, prior.kdl, true, true)
            file.writeText("another publisher")
            coordinator.completeReload(ControlOperationResult(false, "invalid"))
            assertEquals("another publisher", file.readText())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `M-4 and M-5 WorkspaceSyncCoordinator passes managed secretsDir on push and pull and preserves uint64 counters`() = runBlocking {
        val root = Files.createTempDirectory("nexus-r3-app-sync").toFile()
        val server = LocalWebDavServer()
        try {
            server.start()
            val storage = AndroidStoragePaths(
                filesDir = File(root, "files"),
                cacheRootDir = File(root, "cache"),
                noBackupDir = File(root, "nobackup"),
            )
            storage.ensureDirectories()
            val sockets = storage.runtimeSockets()
            val db = NexusClientDatabase.inMemory(storage.dbFile)
            val supervisor = CoreProcessSupervisor(ContextWrapper(null), nativeLibDirOverride = root)
            val testKey = javax.crypto.KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            val coordinator = WorkspaceCoordinator(
                hostKey = { testKey },
                dataDir = storage.dataDir,
                socketPaths = sockets,
                db = db,
                supervisor = supervisor,
                controlClient = NexusControlClient(sockets.controlSocket.absolutePath),
                storagePaths = storage,
            )

            // Default constructor must point at the same managed secretsDir used by compose/import
            val defaultSyncCoord = WorkspaceSyncCoordinator(coordinator, sockets)
            assertEquals(storage.secretsDir.canonicalFile, defaultSyncCoord.managedSecretsDir.canonicalFile)

            // Seed workspace with UINT64_MAX & UINT64_MAX - 1 OpenVPN counters + WebDAV host config
            val seededDoc = WorkspaceDocument(
                revision = 3L,
                outbounds = listOf(
                    WorkspaceOutbound(
                        id = "ob_ovpn_u64",
                        name = "Max Counter OVPN",
                        kind = OutboundKind.PROTOCOL,
                        node = NodeConfig(
                            protocol = "openvpn-client",
                            server = "vpn.example.net",
                            port = 1194,
                            extra = NodeExtraConfig(
                                ovpnRenegBytes = 18_446_744_073_709_551_615uL,
                                ovpnRenegPkts = 18_446_744_073_709_551_614uL,
                            ),
                        ),
                    ),
                ),
            )
            coordinator.workspaceStore.save(seededDoc, bumpRevision = false)
            coordinator.hostStore.save(
                AndroidHostConfig(
                    android = AndroidHostSection(
                        webdavUrl = "http://127.0.0.1:${server.port}/nexus/",
                        webdavUsername = "alice",
                        webdavPassword = "dav-password",
                        syncPassphrase = "sync-passphrase",
                        syncDeviceLabel = "Android-Test",
                    ),
                ),
            )

            val syncCoord = defaultSyncCoord
            val (_, pushConflict, pushMsg) = syncCoord.pushWebDav(forceOverwrite = false)
            assertEquals("Unexpected push conflict: $pushConflict", null, pushConflict)
            assertTrue("Expected push success, got: $pushMsg", pushMsg.contains("已上传"))
            // Replace local DB with empty workspace, then pull back from WebDAV
            coordinator.workspaceStore.save(WorkspaceDocument(revision = 1L), bumpRevision = false)
            val (pulledState, pullConflict, pullMsg) = syncCoord.pullWebDav(forceOverwrite = true, running = false)
            assertEquals("Unexpected pull conflict: $pullConflict", null, pullConflict)
            assertTrue("Expected pull success, got: $pullMsg", pullMsg.contains("已下载"))
            val restoredExtra = pulledState.document.outbounds.single().node.extra
            assertEquals(18_446_744_073_709_551_615uL, restoredExtra.ovpnRenegBytes)
            assertEquals(18_446_744_073_709_551_614uL, restoredExtra.ovpnRenegPkts)

            val beforePull = coordinator.workspaceStore.loadOrInit()
            server.beforeNextGet = { db.setOutboundPinned("ob_ovpn_u64", true) }
            val (conflicted, _, conflictMessage) = syncCoord.pullWebDav(forceOverwrite = true, running = false)
            assertTrue(conflictMessage, conflictMessage.contains("已变更"))
            assertEquals(beforePull.revision, conflicted.document.revision)
            assertTrue(conflicted.document.outbounds.single().pinned)
            assertTrue(storage.secretsDir.listFiles().orEmpty().none { it.name.startsWith("sync-") })
            assertTrue(sockets.runtimeDir.listFiles().orEmpty().none { it.name.startsWith(".") })
        } finally {
            server.close()
            root.deleteRecursively()
        }
    }

    private class LocalWebDavServer {
        private val socket = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = socket.localPort
        private val etagSeq = AtomicInteger(0)
        private val files = ConcurrentHashMap<String, Pair<String, String>>()
        @Volatile private var running = true
        @Volatile var beforeNextGet: (() -> Unit)? = null

        fun start() {
            Thread({
                while (running) {
                    val client = runCatching { socket.accept() }.getOrNull() ?: break
                    ignoreFailure { handle(client) }
                }
            }, "mock-webdav-r3").apply { isDaemon = true; start() }
        }

        private fun handle(client: java.net.Socket) {
            client.use { s ->
                val input = BufferedInputStream(s.getInputStream())
                val reqLine = readAsciiLine(input) ?: return
                val parts = reqLine.split(' ')
                if (parts.size < 2) return
                val method = parts[0].uppercase()
                val path = parts[1].substringBefore('?')
                val headers = linkedMapOf<String, String>()
                while (true) {
                    val line = readAsciiLine(input) ?: break
                    if (line.isEmpty()) break
                    val colon = line.indexOf(':')
                    if (colon > 0) headers[line.substring(0, colon).trim().lowercase()] = line.substring(colon + 1).trim()
                }
                val contentLen = headers["content-length"]?.toIntOrNull() ?: 0
                val bodyBytes = if (contentLen > 0) input.readNBytes(contentLen) else ByteArray(0)
                val out = s.getOutputStream()
                when (method) {
                    "MKCOL" -> writeResp(out, "201 Created", emptyMap(), "")
                    "HEAD" -> {
                        val entry = files[path]
                        if (entry == null) writeResp(out, "404 Not Found", emptyMap(), "")
                        else writeResp(out, "200 OK", mapOf("ETag" to entry.second), "")
                    }
                    "GET" -> {
                        beforeNextGet?.invoke()
                        beforeNextGet = null
                        val entry = files[path]
                        if (entry == null) writeResp(out, "404 Not Found", emptyMap(), "")
                        else writeResp(out, "200 OK", mapOf("ETag" to entry.second, "Content-Type" to "application/json"), entry.first)
                    }
                    "PUT" -> {
                        val newEtag = "\"etag-${etagSeq.incrementAndGet()}\""
                        files[path] = String(bodyBytes, Charsets.UTF_8) to newEtag
                        writeResp(out, "201 Created", mapOf("ETag" to newEtag), "")
                    }
                    else -> writeResp(out, "405 Method Not Allowed", emptyMap(), "")
                }
            }
        }

        private fun readAsciiLine(input: BufferedInputStream): String? {
            val sb = StringBuilder()
            while (true) {
                val b = input.read()
                if (b < 0) return if (sb.isEmpty()) null else sb.toString()
                if (b == '\n'.code) break
                if (b != '\r'.code) sb.append(b.toChar())
            }
            return sb.toString()
        }

        private fun writeResp(out: java.io.OutputStream, status: String, headers: Map<String, String>, body: String) {
            val bytes = body.toByteArray(Charsets.UTF_8)
            val sb = StringBuilder("HTTP/1.1 $status\r\n")
            headers.forEach { (k, v) -> sb.append("$k: $v\r\n") }
            sb.append("Content-Length: ${bytes.size}\r\nConnection: close\r\n\r\n")
            out.write(sb.toString().toByteArray(Charsets.US_ASCII))
            if (bytes.isNotEmpty()) out.write(bytes)
            out.flush()
        }

        fun close() {
            running = false
            ignoreFailure { socket.close() }
        }
    }
}
