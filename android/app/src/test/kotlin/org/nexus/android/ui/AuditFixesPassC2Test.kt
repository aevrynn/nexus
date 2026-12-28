package org.nexus.android.ui

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.NodeConfig
import org.nexus.android.bridge.workspace.OutboundKind
import org.nexus.android.bridge.workspace.WorkspaceDocument
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions

class AuditFixesPassC2Test {

    @Test
    fun `C-H10 unique per-import secrets subdir never collides and cleans up on rollback`() {
        val root = Files.createTempDirectory("nexus-ch10-test").toFile()
        try {
            val secretsRoot = File(root, "secrets")
            val existingCred = File(secretsRoot, "corp-vpn-ca.pem")
            SecretFileIO.atomicWriteSecret0600(existingCred, "EXISTING-CRED")

            val sub1 = SecretFileIO.createUniquePrivateSubdir(secretsRoot, "ovpn")
            val sub2 = SecretFileIO.createUniquePrivateSubdir(secretsRoot, "ovpn")
            assertTrue("Subdirs must be distinct", sub1 != sub2 && sub1.isDirectory && sub2.isDirectory)
            val perms = PosixFilePermissions.toString(Files.getPosixFilePermissions(sub1.toPath()))
            assertEquals("Per-import subdir must be 0700", "rwx------", perms)

            val stagedKey = File(sub1, "corp-vpn-key.pem")
            SecretFileIO.atomicWriteSecret0600(stagedKey, "PRIVATE-KEY-DATA")
            SecretFileIO.wipeAndDeleteDir(sub1)

            assertFalse("Rolled-back import subdir must be removed", sub1.exists())
            assertTrue("Sibling import subdir must remain intact", sub2.exists())
            assertEquals("Existing shared credentials must remain untouched", "EXISTING-CRED", existingCred.readText())
        } finally {
            root.deleteRecursively()
        }
    }

    @Test
    fun `C-M18 metadata-only edit preserves custom_kdl and rejects structural overwrite`() {
        val rawKdl = """endpoint "corp-vpn" type="openvpn-client" { tls { ca-file "/sec/ca.pem" } }"""
        val existing = WorkspaceOutbound(
            id = "ob_ovpn_1",
            tag = "ob_ovpn_1",
            name = "Corp VPN",
            subscriptionId = "",
            kind = OutboundKind.CUSTOM_KDL,
            node = NodeConfig(protocol = "openvpn-client", server = "vpn.example.net", port = 1194),
            customKdl = rawKdl,
            pinned = true,
            sortOrder = 3,
        )
        val doc = WorkspaceDocument(outbounds = listOf(existing))

        val okMeta = buildEditedOutbound(
            editingOutbound = existing,
            name = "Corp VPN Renamed",
            subId = "sub_work",
            detourTarget = "",
            nodeDraft = existing.node,
            document = doc,
        )
        assertTrue("Metadata-only edit must succeed", okMeta.isSuccess)
        val updated = okMeta.getOrThrow()
        assertEquals(OutboundKind.CUSTOM_KDL, updated.kind)
        assertEquals(rawKdl, updated.customKdl)
        assertEquals("Corp VPN Renamed", updated.name)
        assertEquals("sub_work", updated.subscriptionId)
        assertTrue(updated.pinned)
        assertEquals(3, updated.sortOrder)

        val badStruct = buildEditedOutbound(
            editingOutbound = existing,
            name = "Corp VPN Renamed",
            subId = "sub_work",
            detourTarget = "",
            nodeDraft = existing.node.copy(server = "other.example.net"),
            document = doc,
        )
        assertTrue("Structural edit on custom_kdl must fail closed", badStruct.isFailure)
    }

    @Test
    fun `C-M19 readBoundedOvpnText caps streaming input before buffering full payload`() {
        val validText = "client\ndev tun\nremote vpn.example.net 1194\n"
        assertEquals(validText, readBoundedOvpnText(ByteArrayInputStream(validText.toByteArray()), maxBytes = 1024))

        var bytesRead = 0
        val hugeStream = object : InputStream() {
            override fun read(): Int {
                bytesRead++
                return 'a'.code
            }
            override fun read(b: ByteArray, off: Int, len: Int): Int {
                bytesRead += len
                b.fill('a'.code.toByte(), off, off + len)
                return len
            }
        }
        val res = runCatching { readBoundedOvpnText(hugeStream, maxBytes = 64 * 1024) }
        assertTrue("Oversized stream must be rejected", res.isFailure)
        assertTrue("Stream must abort near cap without reading unbounded bytes (read=$bytesRead)", bytesRead <= 80 * 1024)
    }

    @Test
    fun `C-M20 extractInboundTagFromKdl derives tag from snapshot even if lastCompose differs`() {
        val snapshotKdl = """
            inbounds {
              inbound "tun-boot-in" type="tun" {
                mtu 1400
              }
              inbound "mixed-in" type="mixed" {
                listen host="127.0.0.1" port=7890
              }
            }
        """.trimIndent()
        assertEquals("tun-boot-in", extractInboundTagFromKdl(snapshotKdl, preferred = "stale-inbound"))
        assertEquals("mixed-in", extractInboundTagFromKdl(snapshotKdl, preferred = "mixed-in"))
        assertEquals("fallback-tag", extractInboundTagFromKdl("workers 1\n", preferred = "fallback-tag"))
    }
}
