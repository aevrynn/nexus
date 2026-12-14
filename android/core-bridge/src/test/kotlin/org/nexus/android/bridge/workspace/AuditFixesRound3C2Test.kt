package org.nexus.android.bridge.workspace

import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.core.CoreValidationResult
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.atomic.AtomicReference

class AuditFixesRound3C2Test {

    @Test
    fun `M-4 WorkspaceSyncBridge passes --secrets-dir on both seal-sync and open-sync`() = runBlocking {
        val root = Files.createTempDirectory("nexus-r3-m4-sync").toFile()
        try {
            val tempDir = File(root, "runtime").apply { mkdirs() }
            val secretsDir = File(root, "secrets")
            val wsFile = File(root, "workspace.json").apply { writeText("""{"schema_version":2}""") }
            val envFile = File(root, "envelope.enc").apply { writeText("""{"format":"nexus-sync-v1"}""") }
            val outEnv = File(root, "out/envelope.enc")
            val outWs = File(root, "out/workspace.json")
            val passFile = File(tempDir, "pass.secret")

            // Pure argv builder checks (with and without secretsDir)
            val sealWithSecrets = WorkspaceSyncBridge.buildSealSyncArgs(
                workspaceFile = wsFile,
                passphraseFile = passFile,
                deviceLabel = "Pixel",
                outEnvelopeFile = outEnv,
                secretsDir = secretsDir,
            )
            assertEquals(
                listOf(
                    "workspace", "seal-sync",
                    "--workspace", wsFile.absolutePath,
                    "--passphrase-file", passFile.absolutePath,
                    "--secrets-dir", secretsDir.absolutePath,
                    "--device-label", "Pixel",
                    "--out", outEnv.absolutePath,
                    "--json-result",
                ),
                sealWithSecrets,
            )
            assertFalse(
                WorkspaceSyncBridge.buildSealSyncArgs(wsFile, passFile, secretsDir = null).contains("--secrets-dir"),
            )

            val openWithSecrets = WorkspaceSyncBridge.buildOpenSyncArgs(
                envelopeFile = envFile,
                passphraseFile = passFile,
                outWorkspaceFile = outWs,
                secretsDir = secretsDir,
            )
            assertEquals(
                listOf(
                    "workspace", "open-sync",
                    "--envelope", envFile.absolutePath,
                    "--passphrase-file", passFile.absolutePath,
                    "--secrets-dir", secretsDir.absolutePath,
                    "--out-workspace", outWs.absolutePath,
                    "--json-result",
                ),
                openWithSecrets,
            )
            assertFalse(
                WorkspaceSyncBridge.buildOpenSyncArgs(envFile, passFile, secretsDir = null).contains("--secrets-dir"),
            )

            // End-to-end WorkspaceSyncBridge invocation via fake command runner
            val capturedCalls = mutableListOf<List<String>>()
            val seenPassFileRef = AtomicReference<File?>(null)
            val bridge = WorkspaceSyncBridge(
                tempDir = tempDir,
                secretsDir = secretsDir,
            ) { args, _ ->
                capturedCalls += args
                val passIdx = args.indexOf("--passphrase-file")
                assertTrue("--passphrase-file must be present", passIdx >= 0)
                val pf = File(args[passIdx + 1])
                assertTrue("Transient passphrase file must exist during command", pf.isFile)
                assertEquals("s3cr3t-pass", pf.readText(Charsets.UTF_8))
                assertEquals(PosixFilePermissions.fromString("rw-------"), Files.getPosixFilePermissions(pf.toPath()))
                seenPassFileRef.set(pf)

                if (args[1] == "seal-sync") {
                    CoreValidationResult(
                        ok = true,
                        output = """{"ok":true,"revision":9,"updated_at_ms":1700000000000,"blob_name":"nexus-workspace-v2.enc","envelope_sha256":"abcd","warnings":[],"errors":[],"envelope_json":"{}"}""",
                    )
                } else {
                    assertTrue("openSync must prepare 0700 secretsDir before Core invocation", secretsDir.isDirectory)
                    assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(secretsDir.toPath()))
                    CoreValidationResult(
                        ok = true,
                        output = """{"ok":true,"source_schema_version":2,"revision":9,"updated_at_ms":1700000000000,"device_label":"Pixel","warnings":[],"errors":[],"restored_secret_files":["${File(secretsDir, "sec-1234.pem").absolutePath}"],"workspace_json":"{\"schema_version\":2}"}""",
                    )
                }
            }

            val sealRes = bridge.sealSync(
                workspaceFile = wsFile,
                passphrase = "s3cr3t-pass",
                deviceLabel = "Pixel",
                outEnvelopeFile = outEnv,
            )
            assertTrue("sealSync must succeed: ${sealRes.errors}", sealRes.ok)
            assertFalse("Passphrase file must be deleted after sealSync", seenPassFileRef.get()!!.exists())

            val openRes = bridge.openSync(
                envelopeFile = envFile,
                passphrase = "s3cr3t-pass",
                outWorkspaceFile = outWs,
            )
            assertTrue("openSync must succeed: ${openRes.errors}", openRes.ok)
            assertFalse("Passphrase file must be deleted after openSync", seenPassFileRef.get()!!.exists())
            assertEquals(listOf(File(secretsDir, "sec-1234.pem").absolutePath), openRes.restoredSecretFiles)

            assertEquals(2, capturedCalls.size)
            val sealArgs = capturedCalls[0]
            assertEquals("seal-sync", sealArgs[1])
            assertEquals(secretsDir.absolutePath, sealArgs[sealArgs.indexOf("--secrets-dir") + 1])

            val openArgs = capturedCalls[1]
            assertEquals("open-sync", openArgs[1])
            assertEquals(secretsDir.absolutePath, openArgs[openArgs.indexOf("--secrets-dir") + 1])

            // Explicit per-call secretsDir override takes precedence over constructor default
            val overrideDir = File(root, "override-secrets")
            bridge.sealSync(wsFile, "s3cr3t-pass", secretsDir = overrideDir)
            bridge.openSync(envFile, "s3cr3t-pass", secretsDir = overrideDir)
            assertEquals(overrideDir.absolutePath, capturedCalls[2][capturedCalls[2].indexOf("--secrets-dir") + 1])
            assertEquals(overrideDir.absolutePath, capturedCalls[3][capturedCalls[3].indexOf("--secrets-dir") + 1])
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
            val store = WorkspaceStore(dir, db)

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
            val parsedOvpn = OvpnImportBridge.parseConvertOvpnNodesJson(convertJson, fallbackOk = true)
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
            android = legacyAndroid,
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
