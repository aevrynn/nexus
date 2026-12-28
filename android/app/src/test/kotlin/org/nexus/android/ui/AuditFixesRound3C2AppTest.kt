package org.nexus.android.ui

import android.content.ContextWrapper
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.core.CoreValidationResult
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.NodeExtraConfig
import org.nexus.android.bridge.workspace.OutboundKind
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import org.nexus.android.bridge.workspace.WorkspaceSyncBridge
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
            val defaultSyncCoord = WorkspaceSyncCoordinator(coordinator, sockets, supervisor)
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

            val capturedInvocations = mutableListOf<List<String>>()
            var lastSealedWorkspaceJson = ""
            val fakeBridge = WorkspaceSyncBridge(
                tempDir = sockets.runtimeDir,
                secretsDir = storage.secretsDir,
            ) { args, _ ->
                capturedInvocations += args
                when (args[1]) {
                    "seal-sync" -> {
                        val wsIn = File(args[args.indexOf("--workspace") + 1])
                        lastSealedWorkspaceJson = wsIn.readText(Charsets.UTF_8)
                        val outEnv = File(args[args.indexOf("--out") + 1])
                        val envJson = """
                            {
                              "format": "nexus-sync-v1",
                              "kdf": "scrypt",
                              "kdf_n": 32768,
                              "kdf_r": 8,
                              "kdf_p": 1,
                              "aead": "xchacha20-poly1305",
                              "salt_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
                              "nonce_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                              "revision": 3,
                              "updated_at_ms": 1700000000000,
                              "device_label": "Android-Test",
                              "plaintext_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                              "ciphertext_b64": "AAAA"
                            }
                        """.trimIndent()
                        outEnv.writeText(envJson, Charsets.UTF_8)
                        CoreValidationResult(
                            ok = true,
                            output = """{"ok":true,"revision":3,"updated_at_ms":1700000000000,"blob_name":"nexus-workspace-v2.enc","envelope_sha256":"abcd","warnings":[],"errors":[],"envelope_json":""}""",
                        )
                    }
                    "open-sync" -> {
                        val outWs = File(args[args.indexOf("--out-workspace") + 1])
                        outWs.writeText(lastSealedWorkspaceJson, Charsets.UTF_8)
                        CoreValidationResult(
                            ok = true,
                            output = """{"ok":true,"revision":3,"updated_at_ms":1700000000000,"device_label":"Android-Test","warnings":[],"errors":[],"restored_secret_files":[],"workspace_json":""}""",
                        )
                    }
                    else -> CoreValidationResult(false, "unexpected command: $args")
                }
            }
            val syncCoord = WorkspaceSyncCoordinator(coordinator, sockets, supervisor, syncBridgeOverride = fakeBridge)

            val (_, pushConflict, pushMsg) = syncCoord.pushWebDav(forceOverwrite = false)
            assertEquals("Unexpected push conflict: $pushConflict", null, pushConflict)
            assertTrue("Expected push success, got: $pushMsg", pushMsg.contains("已上传"))
            assertTrue(
                "Core input workspace JSON must contain exact unquoted UINT64_MAX",
                lastSealedWorkspaceJson.contains("\"ovpn_reneg_bytes\": 18446744073709551615"),
            )
            assertTrue(
                "Core input workspace JSON must contain exact unquoted UINT64_MAX - 1",
                lastSealedWorkspaceJson.contains("\"ovpn_reneg_pkts\": 18446744073709551614"),
            )

            // Replace local DB with empty workspace, then pull back from WebDAV
            coordinator.workspaceStore.save(WorkspaceDocument(revision = 1L), bumpRevision = false)
            val (pulledState, pullConflict, pullMsg) = syncCoord.pullWebDav(forceOverwrite = true, running = false)
            assertEquals("Unexpected pull conflict: $pullConflict", null, pullConflict)
            assertTrue("Expected pull success, got: $pullMsg", pullMsg.contains("已下载"))
            val restoredExtra = pulledState.document.outbounds.single().node.extra
            assertEquals(18_446_744_073_709_551_615uL, restoredExtra.ovpnRenegBytes)
            assertEquals(18_446_744_073_709_551_614uL, restoredExtra.ovpnRenegPkts)

            assertEquals(2, capturedInvocations.size)
            val sealArgs = capturedInvocations[0]
            assertEquals("seal-sync", sealArgs[1])
            assertTrue("seal-sync must pass --secrets-dir", sealArgs.contains("--secrets-dir"))
            assertEquals(storage.secretsDir.absolutePath, sealArgs[sealArgs.indexOf("--secrets-dir") + 1])

            val openArgs = capturedInvocations[1]
            assertEquals("open-sync", openArgs[1])
            assertTrue("open-sync must pass --secrets-dir", openArgs.contains("--secrets-dir"))
            assertEquals(storage.secretsDir.absolutePath, openArgs[openArgs.indexOf("--secrets-dir") + 1])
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
