package org.nexus.android.bridge.ipc

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicInteger

class ControlToolsTest {
    @Test
    fun controlToolsParsersHandleRulesDnsQueryFakeIp409AndOutboundProbe() {
        val rules = ControlToolsJsonParser.parseRules(
            """{"rules":[{"index":0,"type":"domain-suffix","action":"route","target":"Auto","summary":"openai.com"}]}""",
        )
        assertEquals(1, rules.size)
        assertEquals("domain-suffix", rules[0].type)
        assertEquals("Auto", rules[0].target)
        assertEquals("openai.com", rules[0].summary)

        val dnsOk = ControlToolsJsonParser.parseDnsQuery(
            ControlReply(
                ok = true,
                statusCode = 200,
                body = """{"name":"example.com","type":"A","rcode":0,"rcode_name":"NOERROR","ttl":120,"elapsed_ms":14,"answers":[{"name":"example.com","type":"A","ttl":120,"data":"93.184.216.34"}]}""",
            ),
        )
        assertTrue(dnsOk.ok)
        assertEquals("NOERROR", dnsOk.rcodeName)
        assertEquals(14L, dnsOk.elapsedMs)
        assertEquals(1, dnsOk.answers.size)
        assertEquals("93.184.216.34", dnsOk.answers[0].data)

        val dnsTimeout = ControlToolsJsonParser.parseDnsQuery(
            ControlReply(ok = false, statusCode = 504, body = """{"error":{"code":"dns-timeout","message":"DNS query timed out"}}"""),
        )
        assertFalse(dnsTimeout.ok)
        assertEquals("dns-timeout", dnsTimeout.errorCode)

        val fakeIpOk = ControlToolsJsonParser.parseFakeIpFlush(
            ControlReply(ok = true, statusCode = 200, body = """{"flushed":23,"fakeip":true}"""),
        )
        assertTrue(fakeIpOk.ok)
        assertEquals(23L, fakeIpOk.flushed)

        val fakeIp409 = ControlToolsJsonParser.parseFakeIpFlush(
            ControlReply(ok = false, statusCode = 409, body = """{"error":{"code":"fakeip-unavailable","message":"fakeip-unavailable"}}"""),
        )
        assertFalse(fakeIp409.ok)
        assertTrue(fakeIp409.unavailable)

        val probeOk = ControlToolsJsonParser.parseOutboundProbe(
            ControlReply(
                ok = true,
                statusCode = 200,
                body = """{"outbound":"HK-01","resolved_outbound":"HK-01","state":"healthy","latency_ms":42,"status_code":204,"url":"https://www.gstatic.com/generate_204"}""",
            ),
        )
        assertTrue(probeOk.ok)
        assertEquals("healthy", probeOk.state)
        assertEquals(42L, probeOk.latencyMs)
        assertEquals(204, probeOk.statusCode)

        val probeNullLatency = ControlToolsJsonParser.parseOutboundProbe(
            ControlReply(
                ok = true,
                statusCode = 200,
                body = """{"outbound":"US-04","resolved_outbound":"US-04","state":"timeout","latency_ms":null,"url":"https://www.gstatic.com/generate_204"}""",
            ),
        )
        assertTrue(probeNullLatency.ok)
        assertEquals("timeout", probeNullLatency.state)
        assertEquals(-1L, probeNullLatency.latencyMs)

        val status = ControlToolsJsonParser.parseStatus(
            """{"instance":"android","state":"running","workers":1,"listeners":2,"control_generation":"5","active_sessions":11,"upload_bytes_total":"1024","download_bytes_total":"8192","restart_required":true,"restart_reasons":["listeners","tun"],"components":{"listeners":{"state":"running","healthy":true,"count":2},"dns":{"state":"degraded","healthy":false,"count":1,"detail":"upstream-timeout"},"tun":{"state":"running","healthy":true}}}""",
        )
        assertNotNull(status)
        assertEquals(11L, status!!.activeSessions)
        assertEquals(8192L, status.toMetricsSummary().downloadBytes)
        assertTrue(status.restartRequired)
        assertEquals(listOf("listeners", "tun"), status.restartReasons)
        assertTrue(status.hasDegradedComponents)
        assertEquals(2, status.components.listeners.count)
        assertFalse(status.components.dns.healthy)
        assertEquals("upstream-timeout", status.components.dns.detail)
        assertTrue(status.components.tun.healthy)
        assertEquals(listOf("DNS 异常 (upstream-timeout)"), status.components.degradedSummaries())

        val health = ControlToolsJsonParser.parseHealth(
            """{"status":"degraded","instance":"android","restart_required":true,"restart_reasons":["dns"],"components":{"listeners":{"state":"running","healthy":true,"count":1},"dns":{"state":"error","healthy":false,"count":0,"detail":"bind-failed"},"tun":{"state":"disabled","healthy":true,"count":0}}}""",
        )
        assertNotNull(health)
        assertFalse(health!!.isHealthy)
        assertTrue(health.restartRequired)
        assertEquals(listOf("dns"), health.restartReasons)
        assertEquals("bind-failed", health.components.dns.detail)

        val reloadOk = ControlToolsJsonParser.parseOperationReply(
            ControlReply(ok = true, statusCode = 200, body = """{"state":"succeeded","operation_id":9,"restart_required":false,"restart_reasons":[],"detail":"ok"}"""),
        )
        assertTrue(reloadOk.ok)
        assertFalse(reloadOk.restartRequired)
        assertEquals(9L, reloadOk.operationId)

        val reloadRestartHttp = ControlToolsJsonParser.parseOperationReply(
            ControlReply(ok = false, statusCode = 409, body = """{"state":"restart_required","operation_id":10,"restart_required":true,"restart_reasons":["listeners","tun"],"detail":"restart"}"""),
        )
        assertFalse(reloadRestartHttp.ok)
        assertTrue(reloadRestartHttp.restartRequired)
        assertEquals(listOf("listeners", "tun"), reloadRestartHttp.restartReasons)

        val reloadUnavailable = ControlToolsJsonParser.parseOperationReply(
            ControlReply(ok = false, statusCode = 409, body = """{"error":{"code":"reload-unavailable","message":"reload-unavailable"},"restart_required":true,"restart_reasons":["listeners"]}"""),
        )
        assertFalse(reloadUnavailable.ok)
        assertTrue(reloadUnavailable.restartRequired)
        assertEquals(listOf("listeners"), reloadUnavailable.restartReasons)
        assertEquals("reload-unavailable", reloadUnavailable.errorCode)

        val reloadWire = ControlToolsJsonParser.parseOperationReply(
            ControlReply(ok = true, statusCode = 200, body = "id=11 state=restart-required restart-required=1 restart-reasons=dns,tun\n"),
        )
        assertFalse(reloadWire.ok)
        assertTrue(reloadWire.restartRequired)
        assertEquals(11L, reloadWire.operationId)
        assertEquals(listOf("dns", "tun"), reloadWire.restartReasons)

        val logEntry = ControlToolsJsonParser.parseSingleLogEvent(
            """{"seq":77,"timestamp_ns":1000,"level":"warn","domain":"quic","event":3,"session":9,"message":"retransmit"}""",
        )
        assertNotNull(logEntry)
        assertEquals(77L, logEntry!!.seq)
        assertEquals("warn", logEntry.level)
        assertEquals("retransmit", logEntry.message)
    }

    @Test
    fun cachedTokenReaderPicksUpSameTickAtomicRotationAndInvalidateAndHttpUrlHelperNormalizesListen() {
        val dir = Files.createTempDirectory("nexus-token-cache").toFile()
        try {
            val f = File(dir, "control.token")
            val reader = CachedTokenReader(f)
            assertNull(reader.read())

            val fixedMtime = 1_700_000_000_000L
            SecretFileIO.atomicWriteSecret0600(f, "0123456789abcdef0123456789abcdef0123456789abcdef\n")
            f.setLastModified(fixedMtime)
            assertEquals("0123456789abcdef0123456789abcdef0123456789abcdef", reader.read())
            assertEquals("0123456789abcdef0123456789abcdef0123456789abcdef", reader.read())

            // Same length (49 bytes) + identical mtime tick, rotated via atomic rename -> new inode
            SecretFileIO.atomicWriteSecret0600(f, "fedcba9876543210fedcba9876543210fedcba9876543210\n")
            f.setLastModified(fixedMtime)
            assertEquals("fedcba9876543210fedcba9876543210fedcba9876543210", reader.read())

            // In-place overwrite with identical length + mtime -> picked up immediately after invalidate()
            f.writeText("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n", Charsets.UTF_8)
            f.setLastModified(fixedMtime)
            reader.invalidate()
            assertEquals("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", reader.read())
        } finally {
            dir.deleteRecursively()
        }

        assertEquals("http://127.0.0.1:9095", NexusControlClient.httpUrlFromListen("127.0.0.1:9095"))
        assertEquals("http://127.0.0.1:9090", NexusControlClient.httpUrlFromListen("  "))
        assertEquals("http://[::1]:9091", NexusControlClient.httpUrlFromListen("http://[::1]:9091"))
        // Loopback normalization & external-host rejection (Bearer token exfiltration guard)
        assertEquals("http://127.0.0.1:9090", NexusControlClient.httpUrlFromListen("0.0.0.0:9090"))
        assertEquals("http://127.0.0.1:9095", NexusControlClient.httpUrlFromListen("http://0.0.0.0:9095"))
        assertEquals("http://[::1]:9090", NexusControlClient.httpUrlFromListen("[::]:9090"))
        assertEquals("http://[::1]:9091", NexusControlClient.httpUrlFromListen("http://[::]:9091"))
        assertEquals("http://localhost:9092", NexusControlClient.httpUrlFromListen("localhost:9092"))
        assertEquals("http://127.0.0.1:9090", NexusControlClient.httpUrlFromListen("https://evil.example"))
        assertEquals("http://127.0.0.1:9090", NexusControlClient.httpUrlFromListen("https://127.0.0.1:9090"))
        assertEquals("http://127.0.0.1:9090", NexusControlClient.httpUrlFromListen("http://192.168.1.10:9090"))
        assertEquals("http://127.0.0.1:9090", NexusControlClient.httpUrlFromListen("http://127.0.0.1@evil.example:9090"))
    }

    @Test
    fun http401InvalidatesCachedTokenAndRetriesOnce() = runBlocking {
        val dir = Files.createTempDirectory("nexus-token-401").toFile()
        val server = ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))
        val attempts = AtomicInteger(0)
        val serverThread = Thread {
            repeat(2) {
                server.accept().use { sock ->
                    val input = BufferedInputStream(sock.getInputStream())
                    val buf = ByteArrayOutputStream()
                    var prev = -1
                    var crlfCount = 0
                    while (true) {
                        val b = input.read()
                        if (b < 0) break
                        buf.write(b)
                        if (prev == '\r'.code && b == '\n'.code) crlfCount++ else if (b != '\r'.code) crlfCount = 0
                        if (crlfCount >= 2) break
                        prev = b
                    }
                    val req = String(buf.toByteArray(), Charsets.US_ASCII)
                    attempts.incrementAndGet()
                    val resp = if (req.contains("Authorization: Bearer fresh-token-2222")) {
                        "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}"
                    } else {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
                    }
                    sock.getOutputStream().write(resp.toByteArray(Charsets.US_ASCII))
                    sock.getOutputStream().flush()
                }
            }
        }
        serverThread.start()
        try {
            val tokenFile = File(dir, "control.token")
            val fixedMtime = 1_700_000_000_000L
            tokenFile.writeText("stale-token-1111\n", Charsets.UTF_8)
            tokenFile.setLastModified(fixedMtime)
            val reader = CachedTokenReader(tokenFile)
            assertEquals("stale-token-1111", reader.read())

            // Overwrite in-place with identical length & mtime so cache is stale until 401 triggers invalidate()
            tokenFile.writeText("fresh-token-2222\n", Charsets.UTF_8)
            tokenFile.setLastModified(fixedMtime)

            val client = NexusControlClient(
                unixSocketPath = File(dir, "c.sock").absolutePath,
                httpBaseUrl = "http://127.0.0.1:${server.localPort}",
                bearerTokenProvider = { reader.read() },
                onTokenInvalidated = { reader.invalidate() },
            )
            val reply = client.sendHttp("GET", "/v1/status")
            assertTrue(reply.ok)
            assertEquals(200, reply.statusCode)
            assertEquals(2, attempts.get())
        } finally {
            server.close()
            serverThread.join(2_000)
            dir.deleteRecursively()
        }
    }

    @Test
    fun displayNameFieldsParseWithTagFallbackAcrossGroupsConnectionsModeAndRules() {
        val groupsJson = """
            {
              "groups": [
                {
                  "tag": "proxy",
                  "display_name": "默认代理",
                  "mode": "selector",
                  "selected": "ob_hk_a1b2c3d4",
                  "selected_display_name": "香港 IEPL 01",
                  "selected_udp": "ob_sg_e5f60708",
                  "selected_udp_display_name": "新加坡 UDP",
                  "override": true,
                  "members": [
                    {"name": "ob_hk_a1b2c3d4", "display_name": "香港 IEPL 01", "state": "healthy", "latency_ms": 38, "selected": true},
                    {"name": "ob_sg_e5f60708", "state": "healthy", "latency_ms": 92, "selected": false}
                  ]
                }
              ]
            }
        """.trimIndent()
        val groups = requireNotNull(OutboundJsonParser.parseGroups(groupsJson))
        assertEquals(1, groups.size)
        assertEquals("proxy", groups[0].tag)
        assertEquals("默认代理", groups[0].label)
        assertEquals("香港 IEPL 01", groups[0].activeLabel)
        assertEquals("ob_sg_e5f60708", groups[0].activeUdp)
        assertEquals("新加坡 UDP", groups[0].activeUdpLabel)
        assertTrue(groups[0].manualOverride)
        assertEquals("ob_hk_a1b2c3d4", groups[0].members[0].name)
        assertEquals("香港 IEPL 01", groups[0].members[0].label)
        assertEquals("ob_sg_e5f60708", groups[0].members[1].label)

        val connsJson = """
            {
              "connections": [
                {"id": 1, "protocol": "tcp", "target": "example.com:443", "outbound": "ob_hk_a1b2c3d4", "outbound_display_name": "香港 IEPL 01"},
                {"id": 2, "protocol": "tcp", "target": "10.0.0.1:80", "outbound": "direct"}
              ]
            }
        """.trimIndent()
        val conns = OutboundJsonParser.parseConnections(connsJson)
        assertEquals(2, conns.size)
        assertEquals("香港 IEPL 01", conns[0].outboundLabel)
        assertEquals("direct", conns[1].outboundLabel)

        val modeWithLabel = OutboundJsonParser.parseMode("""{"mode":"global","outbound":"ob_hk_a1b2c3d4","outbound_display_name":"香港 IEPL 01"}""")
        assertNotNull(modeWithLabel)
        assertEquals("香港 IEPL 01", modeWithLabel!!.outboundLabel)
        val modeFallback = OutboundJsonParser.parseMode("""{"mode":"global","outbound":"proxy"}""")
        assertEquals("proxy", modeFallback!!.outboundLabel)

        val rules = ControlToolsJsonParser.parseRules(
            """{"rules":[
                {"index":0,"type":"domain-suffix","action":"route","target":"grp_ai_12345678","target_display_name":"AI 分流","summary":"openai.com"},
                {"index":1,"type":"ip-cidr","action":"route","target":"direct","summary":"10.0.0.0/8"}
            ]}""",
        )
        assertEquals(2, rules.size)
        assertEquals("AI 分流", rules[0].targetLabel)
        assertEquals("direct", rules[1].targetLabel)
    }
}
