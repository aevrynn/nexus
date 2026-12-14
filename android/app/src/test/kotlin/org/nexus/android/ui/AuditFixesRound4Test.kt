package org.nexus.android.ui

import android.content.ContextWrapper
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.ipc.NexusControlClient
import org.nexus.android.bridge.model.AndroidStoragePaths
import org.nexus.android.bridge.workspace.AndroidHostConfig
import org.nexus.android.bridge.workspace.AndroidHostSection
import org.nexus.android.bridge.workspace.DnsConfig
import org.nexus.android.bridge.workspace.NexusClientDatabase
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.SimpleDnsConfig
import org.nexus.android.bridge.workspace.SubscriptionItem
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger

class AuditFixesRound4Test {
    @Test
    fun shadowsocksBuildEditedOutboundNormalizesBlankMethodToDefaultSs2022() {
        val doc = WorkspaceDocument()
        val built = buildEditedOutbound(
            editingOutbound = null,
            name = "SS-Node",
            subId = "",
            detourTarget = "",
            nodeDraft = NodeConfig(protocol = "shadowsocks", server = "1.2.3.4", port = 8388, method = "", password = "psk"),
            document = doc,
        ).getOrThrow()
        assertEquals(SS_METHODS.first(), built.node.method)
    }

    @Test
    fun subscriptionRedirectBlocksHttpsToLoopbackHttpDowngrade() {
        assertFalse(
            "External https:// must NOT redirect to loopback http://",
            SubscriptionHttpFetcher.isAllowedHopUrl(protocol = "http", currentLoopback = true, initialLoopback = false),
        )
        assertTrue(
            "Initial loopback http:// may redirect to loopback http://",
            SubscriptionHttpFetcher.isAllowedHopUrl(protocol = "http", currentLoopback = true, initialLoopback = true),
        )
        assertFalse(
            "Loopback http:// must NOT redirect to external http://",
            SubscriptionHttpFetcher.isAllowedHopUrl(protocol = "http", currentLoopback = false, initialLoopback = true),
        )
        assertTrue(
            "HTTPS target is allowed",
            SubscriptionHttpFetcher.isAllowedHopUrl(protocol = "https", currentLoopback = false, initialLoopback = false),
        )
    }

    @Test
    fun updateDnsTriggersVpnRestartWhenFakeIpv6RouteOrPoolChanges() = runBlocking {
        val dir = Files.createTempDirectory("nexus-dns-restart-").toFile()
        try {
            val storage = AndroidStoragePaths(
                filesDir = File(dir, "files"),
                cacheRootDir = File(dir, "cache"),
                noBackupDir = File(dir, "nobackup"),
            )
            storage.ensureDirectories()
            val sockets = storage.runtimeSockets()
            val db = NexusClientDatabase.inMemory(storage.dbFile)
            val coord = WorkspaceCoordinator(
                dataDir = storage.dataDir,
                socketPaths = sockets,
                db = db,
                supervisor = CoreProcessSupervisor(ContextWrapper(null), nativeLibDirOverride = dir),
                controlClient = NexusControlClient(sockets.controlSocket.absolutePath),
                storagePaths = storage,
            )
            coord.hostStore.save(AndroidHostConfig(android = AndroidHostSection(enableIpv6 = true)))

            val restartCount = AtomicInteger(0)
            // Enabling FakeIP while IPv6 is enabled must trigger VPN restart to install IPv6 FakeIP route
            coord.updateDns(
                dns = DnsConfig(mode = "simple", simple = SimpleDnsConfig(fakeIpEnabled = true, fakeIpV6Pool = "fc00::/18")),
                running = true,
                onRestartNeeded = { restartCount.incrementAndGet() },
            )
            assertEquals(1, restartCount.get())

            // Changing fakeIpV6Pool while FakeIP is active must also trigger VPN restart
            coord.updateDns(
                dns = DnsConfig(mode = "simple", simple = SimpleDnsConfig(fakeIpEnabled = true, fakeIpV6Pool = "fd00::/18")),
                running = true,
                onRestartNeeded = { restartCount.incrementAndGet() },
            )
            assertEquals(2, restartCount.get())

            // Non-FakeIP DNS change without reload.restartRequired does not trigger VPN restart
            coord.updateDns(
                dns = DnsConfig(mode = "simple", simple = SimpleDnsConfig(fakeIpEnabled = true, fakeIpV6Pool = "fd00::/18", bootstrapDns = "1.1.1.1")),
                running = true,
                onRestartNeeded = { restartCount.incrementAndGet() },
            )
            assertEquals(2, restartCount.get())
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun refreshSubscriptionReloadsWorkspaceAfterHttpFetchPreservingConcurrentEdits() = runBlocking {
        val dir = Files.createTempDirectory("nexus-sub-race-").toFile()
        val server = ServerSocket(0, 2, InetAddress.getByName("127.0.0.1"))
        val requestArrived = CountDownLatch(1)
        val allowResponse = CountDownLatch(1)
        val serverThread = Thread {
            server.accept().use { sock ->
                val reader = sock.getInputStream().bufferedReader(Charsets.US_ASCII)
                while (true) {
                    val line = reader.readLine() ?: break
                    if (line.isEmpty()) break
                }
                requestArrived.countDown()
                allowResponse.await(5, TimeUnit.SECONDS)
                val body = "vless://11111111-2222-3333-4444-555555555555@sub.example.com:443?sni=sub.example.com#SubNode1\n"
                val resp = "HTTP/1.1 200 OK\r\nContent-Length: ${body.toByteArray(Charsets.UTF_8).size}\r\n\r\n$body"
                sock.getOutputStream().write(resp.toByteArray(Charsets.UTF_8))
                sock.getOutputStream().flush()
            }
        }
        serverThread.start()
        try {
            val storage = AndroidStoragePaths(
                filesDir = File(dir, "files"),
                cacheRootDir = File(dir, "cache"),
                noBackupDir = File(dir, "nobackup"),
            )
            storage.ensureDirectories()
            val sockets = storage.runtimeSockets()
            val db = NexusClientDatabase.inMemory(storage.dbFile)
            val coord = WorkspaceCoordinator(
                dataDir = storage.dataDir,
                socketPaths = sockets,
                db = db,
                supervisor = CoreProcessSupervisor(ContextWrapper(null), nativeLibDirOverride = dir),
                controlClient = NexusControlClient(sockets.controlSocket.absolutePath),
                storagePaths = storage,
            )
            val sub = SubscriptionItem(id = "sub_1", name = "TestSub", url = "http://127.0.0.1:${server.localPort}/sub")
            coord.workspaceStore.save(coord.workspaceStore.loadOrInit().copy(subscriptions = listOf(sub)))

            val refreshDeferred = async(Dispatchers.Default) { coord.refreshSubscription("sub_1", running = false) }
            assertTrue(requestArrived.await(3, TimeUnit.SECONDS))

            // Concurrent user edit while HTTP fetch is in flight
            coord.saveOutbound(
                outbound = WorkspaceOutbound(
                    id = "ob_concurrent",
                    name = "ManualConcurrent",
                    node = NodeConfig(protocol = "vless", server = "manual.example.com", port = 443, password = "uuid"),
                ),
                isEdit = false,
                running = false,
            )
            allowResponse.countDown()
            val (afterState, _) = refreshDeferred.await()

            assertTrue(
                "Concurrent manual outbound must survive subscription refresh",
                afterState.document.outbounds.any { it.id == "ob_concurrent" },
            )
            assertTrue(
                "Refreshed subscription outbound must also be present",
                afterState.document.outbounds.any { it.subscriptionId == "sub_1" },
            )
        } finally {
            allowResponse.countDown()
            server.close()
            serverThread.join(2_000)
            dir.deleteRecursively()
        }
    }
}
