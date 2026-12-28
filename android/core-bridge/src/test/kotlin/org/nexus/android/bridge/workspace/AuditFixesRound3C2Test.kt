package org.nexus.android.bridge.workspace

import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.nio.file.Files

class AuditFixesRound3C2Test {

    @Test
    fun firstComposeWithoutManifestAndFailedPublishRetainLiveCredentials() = runBlocking {
        val root = Files.createTempDirectory("nexus-publish").toFile()
        try {
            val secrets = File(root, "secrets")
            val output = File(root, "composed.kdl")
            val host = """{"schema_version":2,"platform":"android","inbounds":[{"tag":"local","type":"mixed","listen":"127.0.0.1:1080"}]}"""
            suspend fun compose(password: String, target: File, previous: List<String>? = null): ComposeResult {
                val workspace = """{"schema_version":2,"outbounds":[{"id":"edge","name":"edge","kind":"protocol","node":{"protocol":"trojan","server":"edge.example","port":443,"password":"$password"}}]}"""
                return WorkspaceComposer().composeWorkspace(workspace, host, secrets, emitKdlFile = target, previousSecretFiles = previous)
            }
            val first = compose("first", output)
            assertTrue(first.errors.toString(), first.ok)
            assertTrue(first.secretFiles.isNotEmpty())
            val liveFiles = first.secretFiles.map { File(it) }
            val old = output.readBytes()
            val blocked = File(root, "invalid").apply { mkdir() }
            val failed = compose("second", blocked)
            assertFalse(failed.ok)
            assertTrue(old.contentEquals(output.readBytes()))
            assertTrue(liveFiles.all { it.isFile })
            val second = compose("second", output, first.secretFiles)
            assertTrue(second.errors.toString(), second.ok)
            assertTrue(liveFiles.all { it.isFile })
            val third = compose("third", output, second.secretFiles)
            assertTrue(third.errors.toString(), third.ok)
            assertTrue(liveFiles.filterNot { it.absolutePath in second.secretFiles }.none { it.exists() })
            assertTrue(second.secretFiles.all { File(it).isFile })
            assertTrue(root.listFiles().orEmpty().none { it.name.endsWith(".tmp") })
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun nativeShareSyncAndComposeDoNotNeedExecutableOrTemporaryFiles() = runBlocking {
        val root = Files.createTempDirectory("nexus-native-workspace").toFile()
        try {
            val secrets = File(root, "secrets")
            val bridge = WorkspaceSyncBridge(secrets)
            val composer = WorkspaceComposer()
            val workspace = """{"schema_version":2,"outbounds":[{"id":"edge","name":"测试🚀","kind":"protocol","node":{"protocol":"trojan","server":"edge.example","port":443,"password":"demo-🚀"}}]}"""
            val shared = bridge.exportShare(workspace, listOf("edge"))
            assertTrue(shared.errors.toString(), shared.ok)
            val restored = bridge.importShare("""{"schema_version":2}""", shared.uri)
            assertTrue(restored.errors.toString(), restored.ok)
            assertEquals("测试🚀", WorkspaceJsonCodec.decode(restored.workspaceJson).outbounds.single().name)
            val key = "密钥🚀\u0000字节"
            val sealed = bridge.sealSync(workspace, key, "设备🚀")
            assertTrue(sealed.errors.toString(), sealed.ok)
            assertFalse(sealed.envelopeJson.contains("demo-"))
            assertFalse(bridge.openSync(sealed.envelopeJson, "密钥🚀").ok)
            val opened = bridge.openSync(sealed.envelopeJson, key)
            assertTrue(opened.errors.toString(), opened.ok)
            assertEquals("设备🚀", opened.deviceLabel)
            assertEquals("demo-🚀", WorkspaceJsonCodec.decode(opened.workspaceJson).outbounds.single().node.password)
            assertFalse(bridge.exportShare(workspace, listOf("missing")).ok)
            assertFalse(bridge.importShare(workspace, "nexus://share/v1/%").ok)
            assertTrue(root.listFiles().orEmpty().isEmpty())
            val output = File(root, "effective.kdl")
            val host = """{"schema_version":2,"platform":"android","inbounds":[{"tag":"local","type":"mixed","listen":"127.0.0.1:1080"}]}"""
            val raw = composer.composeRawKdlOverride(
                "inbounds { inbound \"in\" type=\"mixed\" { listen \"127.0.0.1:1081\"; authentication \"none\"; }; }\n" +
                    "outbounds { direct; block; }\nrouting { final \"direct\"; }\n",
                host, secrets, emitKdlFile = output,
            )
            assertTrue(raw.errors.toString(), raw.ok)
            val route = explainRoute(output, "local", "192.0.2.4:443", "rule")
            assertEquals("direct", route.getOrThrow().outbound)
            assertEquals("unknown inbound", explainRoute(output, "missing", "192.0.2.4:443", "rule").exceptionOrNull()?.message)
            val named = File(output.parentFile, "named-outbound.kdl").apply {
                writeText(
                    "inbounds { inbound \"local\" type=\"mixed\" { listen \"127.0.0.1:1081\"; authentication \"none\"; }; }\n" +
                        "outbounds { direct \"香港 A = 1\"; block; }\nrouting { final \"香港 A = 1\"; }\n",
                )
            }
            assertEquals("香港 A = 1", explainRoute(named, "local", "example.com:443", "rule").getOrThrow().outbound)
            assertTrue(named.delete())
            val old = output.readBytes()
            assertFalse(composer.composeWorkspace("invalid", host, secrets, emitKdlFile = output).ok)
            assertTrue(old.contentEquals(output.readBytes()))
            val refreshed = composer.refreshSubscription(
                """{"schema_version":2,"subscriptions":[{"id":"feed","name":"Feed","kind":"node_list"}]}""", "feed",
                "trojan://secret@edge.example:443#Edge",
            )
            assertTrue(refreshed.errors.toString(), refreshed.ok)
            assertEquals(1, refreshed.addedNodes)
            val composed = composer.composeWorkspace(refreshed.workspaceJson, host, secrets, emitKdlFile = output)
            assertTrue(composed.errors.toString(), composed.ok)
            assertEquals(composed.kdl, output.readText())
            val ovpn = composer.convertOvpn(
                "client\ndev tun\nproto udp\nremote vpn.example 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n</ca>\n",
                secrets,
            )
            assertTrue(ovpn.errors.toString(), ovpn.ok)
            assertEquals("vpn.example", ovpn.nodes.single().host)
            val probe = UdpProbeClient().probe(UdpProbeKind.DNS, target = "bad:port")
            assertFalse(probe.ok)
            assertTrue(probe.error.isNotBlank())
            assertTrue(root.listFiles().orEmpty().all { it == secrets || it == output })
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `M-5 ovpn_reneg_bytes and ovpn_reneg_pkts preserve full uint64_t range through JSON and SQLite`() {
        val dir = Files.createTempDirectory("nexus-r3-m5-uint64").toFile()
        try {
            val cases = listOf(
                0uL to 0uL,
                4096uL to 4096uL,
                Long.MAX_VALUE.toULong() to 9_223_372_036_854_775_808uL,
                9_223_372_036_854_775_808uL to Long.MAX_VALUE.toULong(),
                18_446_744_073_709_551_614uL to 18_446_744_073_709_551_615uL,
                18_446_744_073_709_551_615uL to 18_446_744_073_709_551_614uL,
            )
            // Verify distinct low bits at UINT64_MAX - 1 vs UINT64_MAX
            assertNotEquals(18_446_744_073_709_551_614uL, 18_446_744_073_709_551_615uL)

            val db = NexusClientDatabase.inMemory(File(dir, NexusClientSchema.DEFAULT_DB_NAME))
            val store = WorkspaceStore(db)

            for ((idx, pair) in cases.withIndex()) {
                val (bytesVal, pktsVal) = pair
                val rawJson = """
                    {
                      "schema_version": 2,
                      "revision": ${idx + 1},
                      "outbounds": [
                        {
                          "id": "ob_ovpn_$idx",
                          "name": "OVPN-$idx",
                          "kind": "protocol",
                          "node": {
                            "protocol": "openvpn-client",
                            "server": "vpn.example.net",
                            "port": 1194,
                            "extra": {
                              "ovpn_reneg_bytes": $bytesVal,
                              "ovpn_reneg_pkts": $pktsVal
                            }
                          }
                        }
                      ]
                    }
                """.trimIndent()

                val decoded = WorkspaceJsonCodec.decode(rawJson)
                val extra = decoded.outbounds.single().node.extra
                assertEquals("Decoded ovpn_reneg_bytes mismatch for $bytesVal", bytesVal, extra.ovpnRenegBytes)
                assertEquals("Decoded ovpn_reneg_pkts mismatch for $pktsVal", pktsVal, extra.ovpnRenegPkts)

                // SQLite save -> verify raw stored payload -> SQLite load
                store.save(decoded, bumpRevision = false)
                val rawStoredPayload = db.executor.listOutboundsWithPayloads().single().second
                assertTrue(
                    "SQLite payload must contain exact unquoted ovpn_reneg_bytes=$bytesVal: $rawStoredPayload",
                    rawStoredPayload.contains("\"ovpn_reneg_bytes\":$bytesVal"),
                )
                assertTrue(
                    "SQLite payload must contain exact unquoted ovpn_reneg_pkts=$pktsVal: $rawStoredPayload",
                    rawStoredPayload.contains("\"ovpn_reneg_pkts\":$pktsVal"),
                )
                assertFalse("SQLite payload must not quote ovpn_reneg_bytes", rawStoredPayload.contains("\"$bytesVal\""))

                val loaded = db.loadWorkspace()!!
                val loadedExtra = loaded.outbounds.single().node.extra
                assertEquals("SQLite loaded ovpn_reneg_bytes mismatch", bytesVal, loadedExtra.ovpnRenegBytes)
                assertEquals("SQLite loaded ovpn_reneg_pkts mismatch", pktsVal, loadedExtra.ovpnRenegPkts)

                // Pretty JSON encode verbatim check (unquoted exact integer, never negative, never scientific notation)
                val prettyJson = WorkspaceJsonCodec.encode(loaded, indentSpaces = 2)
                assertTrue(
                    "Pretty JSON must emit exact unquoted ovpn_reneg_bytes=$bytesVal",
                    prettyJson.contains("\"ovpn_reneg_bytes\": $bytesVal"),
                )
                assertTrue(
                    "Pretty JSON must emit exact unquoted ovpn_reneg_pkts=$pktsVal",
                    prettyJson.contains("\"ovpn_reneg_pkts\": $pktsVal"),
                )
                assertFalse("Pretty JSON must not quote uint64 value", prettyJson.contains("\"ovpn_reneg_bytes\": \"$bytesVal\""))
                assertFalse("Pretty JSON must not quote uint64 value", prettyJson.contains("\"ovpn_reneg_pkts\": \"$pktsVal\""))
                assertFalse("Pretty JSON must not emit negative counter", prettyJson.contains("\"ovpn_reneg_bytes\": -"))
                assertFalse("Pretty JSON must not emit negative counter", prettyJson.contains("\"ovpn_reneg_pkts\": -"))

                // Compact JSON encode verbatim check
                val compactJson = WorkspaceJsonCodec.encode(loaded, indentSpaces = 0)
                assertTrue(compactJson.contains("\"ovpn_reneg_bytes\":$bytesVal"))
                assertTrue(compactJson.contains("\"ovpn_reneg_pkts\":$pktsVal"))

                // Full re-decode equality check
                assertEquals(loaded, WorkspaceJsonCodec.decode(prettyJson))
                assertEquals(loaded, WorkspaceJsonCodec.decode(compactJson))
            }

            // OvpnImportBridge preserves exact uint64 counters from Core convert-config JSON
            val convertJson = """
                {
                  "ok": true,
                  "nodes": [
                    {
                      "tag": "ovpn-max",
                      "protocol": "openvpn-client",
                      "host": "vpn.example.net",
                      "port": 1194,
                      "node": {
                        "protocol": "openvpn-client",
                        "server": "vpn.example.net",
                        "port": 1194,
                        "extra": {
                          "ovpn_reneg_bytes": 18446744073709551615,
                          "ovpn_reneg_pkts": 18446744073709551614
                        }
                      }
                    }
                  ]
                }
            """.trimIndent()
            val parsedOvpn = OvpnImportBridge.parseConvertOvpnNodesJson(convertJson)
            assertTrue(parsedOvpn.ok)
            assertEquals(18_446_744_073_709_551_615uL, parsedOvpn.nodes.single().node!!.extra.ovpnRenegBytes)
            assertEquals(18_446_744_073_709_551_614uL, parsedOvpn.nodes.single().node!!.extra.ovpnRenegPkts)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun `M-5 rejects negative, overflowing, quoted, fractional, and lossy Double uint64 counters`() {
        fun wrapExtra(field: String, rawToken: String): String = """
            {
              "schema_version": 2,
              "outbounds": [
                {
                  "id": "ob_bad",
                  "node": {
                    "protocol": "openvpn-client",
                    "extra": { "$field": $rawToken }
                  }
                }
              ]
            }
        """.trimIndent()

        val invalidTokens = listOf(
            "-1",
            "-0",
            "-9223372036854775808",
            "18446744073709551616",
            "99999999999999999999999999",
            "1.5",
            "1e20",
            "\"18446744073709551615\"",
            "\"4096\"",
            "true",
        )
        for (field in listOf("ovpn_reneg_bytes", "ovpn_reneg_pkts")) {
            for (badToken in invalidTokens) {
                assertThrows(
                    "Expected rejection for $field=$badToken",
                    IllegalArgumentException::class.java,
                ) {
                    WorkspaceJsonCodec.decode(wrapExtra(field, badToken))
                }
            }
        }

        // Simulate Android AOSP org.json turning >Long.MAX_VALUE into a lossy Double: must fail closed
        val lossyObj = JSONObject().apply {
            put("id", "ob_lossy")
            put(
                "node",
                JSONObject().apply {
                    put("protocol", "openvpn-client")
                    put("extra", JSONObject().apply { put("ovpn_reneg_bytes", 1.8446744073709552E19) })
                },
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            WorkspaceJsonCodec.decodeOutbound(lossyObj)
        }
    }

    @Test
    fun `M-6 generated inbounds never attach legacy credentials while explicit inbounds keep their own`() {
        val baseAndroid = AndroidHostSection(
            runMode = AndroidRunMode.VPN,
            enableLocalProxy = true,
            localListen = "0.0.0.0:10808",
            enableHttp = true,
            httpListen = "127.0.0.1:10809",
            enableSocks = true,
            socksListen = "[::]:10806",
            allowLan = true,
        )

        // Generated default inbounds (explicitInbounds empty) across VPN & PROXY_ONLY, allowLan true & false
        for (runMode in AndroidRunMode.entries) {
            for (allowLan in listOf(false, true)) {
                val cfg = AndroidHostConfig(
                    android = baseAndroid.copy(runMode = runMode, allowLan = allowLan),
                    inbounds = emptyList(),
                )
                val coreJson = cfg.toCoreJson()
                val arr = JSONObject(coreJson).getJSONArray("inbounds")
                val proxyInbounds = (0 until arr.length())
                    .map { arr.getJSONObject(it) }
                    .filter { it.getString("type") != "tun" }
                assertEquals(3, proxyInbounds.size)
                for (inb in proxyInbounds) {
                    assertFalse("Generated ${inb.getString("tag")} must not attach username", inb.has("username"))
                    assertFalse("Generated ${inb.getString("tag")} must not attach password", inb.has("password"))
                }
            }
        }

        // Explicit inbounds use strictly their own per-inbound credentials
        val explicitCfg = AndroidHostConfig(
            android = baseAndroid,
            inbounds = listOf(
                HostInboundConfig(
                    tag = "corp-lan",
                    type = "mixed",
                    enabled = true,
                    listen = "0.0.0.0:10888",
                    allowLan = true,
                    username = "explicit-user",
                    password = "explicit-password",
                ),
                HostInboundConfig(
                    tag = "unauth-lan",
                    type = "http",
                    enabled = true,
                    listen = "0.0.0.0:10889",
                    allowLan = true,
                ),
            ),
        )
        val explicitArr = JSONObject(explicitCfg.toCoreJson()).getJSONArray("inbounds")
        assertEquals(2, explicitArr.length())
        assertEquals("explicit-user", explicitArr.getJSONObject(0).getString("username"))
        assertEquals("explicit-password", explicitArr.getJSONObject(0).getString("password"))
        assertFalse("Explicit inbound without creds must not inherit legacy username", explicitArr.getJSONObject(1).has("username"))
        assertFalse("Explicit inbound without creds must not inherit legacy password", explicitArr.getJSONObject(1).has("password"))
    }
}
