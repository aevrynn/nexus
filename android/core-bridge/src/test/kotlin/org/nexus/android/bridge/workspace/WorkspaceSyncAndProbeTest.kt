package org.nexus.android.bridge.workspace

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import org.nexus.android.bridge.ignoreFailure

class WorkspaceSyncAndProbeTest {
    private fun sampleEnvelope(revision: Long, device: String): String = """
        {
          "format": "nexus-sync-v1",
          "kdf": "scrypt",
          "kdf_n": 32768,
          "kdf_r": 8,
          "kdf_p": 1,
          "aead": "xchacha20-poly1305",
          "salt_b64": "AAAAAAAAAAAAAAAAAAAAAA==",
          "nonce_b64": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          "revision": $revision,
          "updated_at_ms": 1700000000000,
          "device_label": "$device",
          "plaintext_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
          "ciphertext_b64": "AAAA"
        }
    """.trimIndent()

    @Test
    fun webDavV2ReadsAndWritesStrictlyV2BlobWithConflictAndBackup() = runBlocking {
        val dir = Files.createTempDirectory("nexus-dav-v2-test").toFile()
        val server = MockWebDavServer()
        try {
            server.start()
            val cfg = WebDavConfig(
                baseUrl = "http://127.0.0.1:${server.port}/nexus/",
                username = "alice",
                password = "secret-dav-password",
                timeoutMs = 5_000,
            )
            val client = WebDavSyncClient()

            // When nexus-workspace-v2.enc does not exist (even if an unrelated v1 file exists), pull returns NotFound
            server.setFile("/nexus/nexus-workspace-v1.enc", sampleEnvelope(5L, "Ignored-V1"), "\"v1-etag\"")
            val missingPull = client.pullEnvelope(cfg, localRevision = 1L, forceOverwrite = false)
            assertTrue("Expected NotFound when v2 blob is absent, got $missingPull", missingPull is SyncOutcome.NotFound)

            // Push writes strictly to nexus-workspace-v2.enc
            val firstPush = client.pushEnvelope(cfg, sampleEnvelope(6L, "Android-v2"), localRevision = 6L)
            assertTrue("Expected Success, got $firstPush", firstPush is SyncOutcome.Success)
            val okFirst = firstPush as SyncOutcome.Success
            assertEquals("\"etag-1\"", okFirst.etag)
            assertEquals("*", server.lastPutIfNoneMatch)
            assertTrue(server.mkcolSeen.get())
            assertTrue(server.authSeen.get())
            assertTrue(server.getFile("/nexus/${WebDavSyncClient.ENVELOPE_FILENAME_V2}")?.contains("Android-v2") == true)

            // Subsequent pull reads v2.enc directly
            val v2Pull = client.pullEnvelope(cfg, localRevision = 5L, lastSyncedRevision = 5L, forceOverwrite = false)
            assertTrue(v2Pull is SyncOutcome.Success)
            assertEquals(6L, (v2Pull as SyncOutcome.Success).revision)
            assertEquals("Android-v2", v2Pull.deviceLabel)

            // Stale push triggers Conflict
            server.setFile("/nexus/${WebDavSyncClient.ENVELOPE_FILENAME_V2}", sampleEnvelope(8L, "Desktop-v2"), "\"etag-2\"")
            val conflict = client.pushEnvelope(cfg, sampleEnvelope(7L, "Android-v2"), localRevision = 7L, expectedEtag = "\"etag-1\"", forceOverwrite = false)
            assertTrue("Expected Conflict, got $conflict", conflict is SyncOutcome.Conflict)
            assertEquals(8L, (conflict as SyncOutcome.Conflict).remoteRevision)
            assertEquals("Desktop-v2", conflict.remoteDevice)

            // Server 412 Precondition Failed -> Conflict
            server.force412Once.set(true)
            val precond = client.pushEnvelope(cfg, sampleEnvelope(9L, "Android-v2"), localRevision = 9L, expectedEtag = "\"etag-2\"", forceOverwrite = false)
            assertTrue(precond is SyncOutcome.Conflict)

            // Force pull creates 0600 timestamped local backup before returning envelope
            val localWs = File(dir, "workspace.json").apply { writeText("{\"schema_version\":2}\n") }
            val backups = File(dir, "backups")
            val pulled = client.pullEnvelope(cfg, localRevision = 12L, localWorkspaceFile = localWs, backupDir = backups, forceOverwrite = true)
            assertTrue(pulled is SyncOutcome.Success)
            val backupFile = (pulled as SyncOutcome.Success).backupFile
            assertNotNull(backupFile)
            assertTrue(backupFile!!.isFile)
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(backupFile.toPath()))
        } finally {
            server.close()
            dir.deleteRecursively()
        }
    }

    @Test
    fun webDavRejectsNonHttpsCrlfAndResolvesV2PathsSafely() = runBlocking {
        val client = WebDavSyncClient()
        assertNull(WebDavSyncClient.validateWebDavUrl("http://dav.example.com/nexus/"))
        assertNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus/\r\nX-Injected: 1"))
        assertNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus/ has space"))
        assertNotNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus/"))
        assertNotNull(WebDavSyncClient.validateWebDavUrl("http://127.0.0.1:8080/nexus/"))

        val colFromV2 = WebDavSyncClient.resolveCollectionUrl("https://dav.example.com/nexus/nexus-workspace-v2.enc?next=/a/b")
        assertEquals("https://dav.example.com/nexus/", colFromV2?.toExternalForm())

        val v2Url = WebDavSyncClient.resolveEnvelopeUrl("https://dav.example.com/nexus/?token=a/b")
        assertEquals("https://dav.example.com/nexus/nexus-workspace-v2.enc?token=a/b", v2Url?.toExternalForm())

        val res = client.pushEnvelope(WebDavConfig("http://dav.example.com/nexus/"), sampleEnvelope(1L, "A"), 1L)
        assertTrue(res is SyncOutcome.Error)

        // P3A-M6 + R2-LOW: Reject explicit, percent-encoded, and trailing-slash legacy nexus-workspace-v1.enc paths fail-closed
        assertNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus/nexus-workspace-v1.enc"))
        assertNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus/NEXUS-WORKSPACE-V1.ENC?token=abc"))
        assertNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus/nexus-workspace-%761.enc"))
        assertNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus/nexus-workspace-v1%2eenc?tok=1"))
        assertNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus%2Fnexus-workspace-v1.enc"))
        assertNull(WebDavSyncClient.validateWebDavUrl("https://dav.example.com/nexus/nexus-workspace-v1.enc/"))
        assertNull(WebDavSyncClient.resolveEnvelopeUrl("https://dav.example.com/nexus/nexus-workspace-v1.enc"))
        assertNotNull(WebDavSyncClient.validateWebDavUrl("http://[0::1]:8080/nexus/"))
        assertNull(WebDavSyncClient.validateWebDavUrl("http://[::]:8080/nexus/"))
        val v1Push = client.pushEnvelope(WebDavConfig("https://dav.example.com/nexus/nexus-workspace-v1.enc"), sampleEnvelope(2L, "A"), 2L)
        val v1Pull = client.pullEnvelope(WebDavConfig("https://dav.example.com/nexus/nexus-workspace-v1.enc"), localRevision = 1L)
        assertTrue(v1Push is SyncOutcome.Error)
        assertTrue(v1Pull is SyncOutcome.Error)
    }

    @Test
    fun pullImportPreservesRevisionAndBackupPrunesOldest() {
        val dir = Files.createTempDirectory("nexus-pull-rev-test").toFile()
        try {
            val store = WorkspaceStore(dir)
            val remoteJson = WorkspaceJsonCodec.encode(WorkspaceDocument(revision = 7L))
            val importedNoBump = store.importPortableJson(remoteJson, bumpRevision = false)
            assertEquals(7L, importedNoBump.revision)
            assertEquals(7L, store.loadOrInit().revision)

            val importedBumped = store.importPortableJson(remoteJson, bumpRevision = true)
            assertEquals(8L, importedBumped.revision)

            val backups = File(dir, "backups")
            val created = (1..8).mapNotNull {
                WebDavSyncClient.createPrePullBackupJson(store.exportPortableJson(), backups, maxBackups = 5)
            }
            assertEquals(8, created.size)
            val remaining = backups.listFiles { f -> f.isFile && f.name.startsWith("workspace.backup-") }.orEmpty().sortedBy { it.name }
            assertEquals(5, remaining.size)
            assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(remaining.last().toPath()))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun shareSyncAndUdpProbeJsonParsersMatchFrozenV2Contract() {
        val exp = WorkspaceSyncBridge.parseExportShareJson(
            """{"ok":true,"uri":"nexus://share/v1/eyJzY2hlbWFfdmVyc2lvbiI6Mn0","exported_count":2,"warnings":[],"errors":[]}""",
        )
        assertTrue(exp.ok)
        assertEquals(2, exp.exportedCount)
        assertTrue(exp.uri.startsWith(WorkspaceSyncBridge.SHARE_URI_PREFIX))

        val imp = WorkspaceSyncBridge.parseImportShareJson(
            """{"ok":true,"imported_ids":["ob_1","ob_2"],"warnings":["remapped"],"errors":[],"workspace_json":"{}"}""",
        )
        assertTrue(imp.ok)
        assertEquals(listOf("ob_1", "ob_2"), imp.importedIds)

        val sealed = WorkspaceSyncBridge.parseSealSyncJson(
            """{"ok":true,"blob_name":"nexus-workspace-v2.enc","revision":12,"updated_at_ms":1700000000123,"envelope_sha256":"abcd","warnings":[],"errors":[],"envelope_json":"{}"}""",
        )
        assertTrue(sealed.ok)
        assertEquals("nexus-workspace-v2.enc", sealed.blobName)
        assertEquals(12L, sealed.revision)

        val opened = WorkspaceSyncBridge.parseOpenSyncJson(
            """{"ok":true,"revision":12,"updated_at_ms":1700000000123,"device_label":"Desktop","warnings":[],"errors":[],"workspace_json":"{\"schema_version\":2}"}""",
        )
        assertTrue(opened.ok)
        assertEquals("Desktop", opened.deviceLabel)

        val stun = UdpProbeClient.parseProbeResultJson(
            """{"ok":true,"kind":"stun","via_socks5":true,"rtt_ms":38,"attempts":1,"detail":"mapped 203.0.113.5:54321","error":""}""",
        )
        assertTrue(stun.ok)
        assertEquals(38L, stun.rttMs)

        assertFalse(WorkspaceSyncBridge.parseExportShareJson("""{"ok":true,"uri":"nexus://share/v1/x"}""", fallbackOk = false).ok)
        assertFalse(WorkspaceSyncBridge.parseSealSyncJson("""{"ok":true,"revision":2}""", fallbackOk = false).ok)
    }

    private class MockWebDavServer {
        private val socket = ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))
        val port: Int get() = socket.localPort
        val mkcolSeen = AtomicBoolean(false)
        val authSeen = AtomicBoolean(false)
        val force412Once = AtomicBoolean(false)
        private val etagSeq = AtomicInteger(0)
        private val files = ConcurrentHashMap<String, Pair<String, String>>()

        @Volatile var lastPutIfNoneMatch: String? = null
        @Volatile private var running = true
        private var thread: Thread? = null

        fun setFile(path: String, body: String, etag: String) {
            files[path] = body to etag
        }

        fun getFile(path: String): String? = files[path]?.first

        fun start() {
            thread = Thread({
                while (running) {
                    val client = runCatching { socket.accept() }.getOrNull() ?: break
                    ignoreFailure { handle(client) }
                }
            }, "mock-webdav-v2").apply { isDaemon = true; start() }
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
                if (headers["authorization"]?.startsWith("Basic ") == true) authSeen.set(true)
                val contentLen = headers["content-length"]?.toIntOrNull() ?: 0
                val bodyBytes = if (contentLen > 0) input.readNBytes(contentLen) else ByteArray(0)

                val out = s.getOutputStream()
                when (method) {
                    "MKCOL" -> {
                        mkcolSeen.set(true)
                        writeResp(out, "201 Created", emptyMap(), "")
                    }
                    "HEAD" -> {
                        val entry = files[path]
                        if (entry == null) writeResp(out, "404 Not Found", emptyMap(), "")
                        else writeResp(out, "200 OK", mapOf("ETag" to entry.second, "Content-Length" to entry.first.toByteArray().size.toString()), "")
                    }
                    "GET" -> {
                        val entry = files[path]
                        if (entry == null) writeResp(out, "404 Not Found", emptyMap(), "")
                        else writeResp(out, "200 OK", mapOf("ETag" to entry.second, "Content-Type" to "application/json"), entry.first)
                    }
                    "PUT" -> {
                        val existing = files[path]
                        val ifMatch = headers["if-match"]
                        val ifNoneMatch = headers["if-none-match"]
                        lastPutIfNoneMatch = ifNoneMatch
                        val ifNoneMatchFailed = ifNoneMatch == "*" && existing != null
                        val ifMatchFailed = ifMatch != null && existing != null && ifMatch != existing.second
                        if (force412Once.getAndSet(false) || ifNoneMatchFailed || ifMatchFailed) {
                            writeResp(out, "412 Precondition Failed", emptyMap(), "")
                        } else {
                            val newEtag = "\"etag-${etagSeq.incrementAndGet()}\""
                            files[path] = String(bodyBytes, Charsets.UTF_8) to newEtag
                            writeResp(out, "201 Created", mapOf("ETag" to newEtag), "")
                        }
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
            if ("Content-Length" !in headers) sb.append("Content-Length: ${bytes.size}\r\n")
            sb.append("Connection: close\r\n\r\n")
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
