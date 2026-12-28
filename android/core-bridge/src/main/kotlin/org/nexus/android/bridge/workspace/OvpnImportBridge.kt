package org.nexus.android.bridge.workspace


data class OvpnConvertedNode(
    val tag: String = "",
    val protocol: String = "openvpn-client",
    val host: String = "",
    val port: Int = 1194,
    val secretFiles: List<String> = emptyList(),
    val kdl: String = "",
    val node: NodeConfig? = null,
)

data class OvpnConvertResult(
    val ok: Boolean,
    val nodes: List<OvpnConvertedNode> = emptyList(),
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
)

/**
 * Core-powered `.ovpn` detection, CLI argv builder, JSON response parser, and Workspace v2 converter
 * for `nexus convert-config --from ovpn --emit-nodes-json`.
 */
object OvpnImportBridge {
    fun looksLikeOvpnConfig(raw: String): Boolean {
        val text = raw.trim()
        if (text.isEmpty()) return false
        var signals = 0
        var hasRemote = false
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#") || line.startsWith(";")) continue
            val low = line.take(32).lowercase()
            when {
                low.startsWith("remote ") -> {
                    hasRemote = true
                    signals++
                }
                low == "client" ||
                    low.startsWith("dev tun") ||
                    low.startsWith("dev tap") ||
                    low.startsWith("proto udp") ||
                    low.startsWith("proto tcp") ||
                    low.startsWith("<ca>") ||
                    low.startsWith("<cert>") ||
                    low.startsWith("<key>") ||
                    low.startsWith("<tls-auth>") ||
                    low.startsWith("<tls-crypt>") ||
                    low.startsWith("<tls-crypt-v2>") ||
                    low.startsWith("nobind") ||
                    low.startsWith("resolv-retry") ||
                    low.startsWith("auth-user-pass") ||
                    low.startsWith("cipher ") ||
                    low.startsWith("data-ciphers ") -> signals++
            }
            if (hasRemote && signals >= 2) return true
            if (signals >= 3) return true
        }
        return false
    }

    fun parseConvertOvpnNodesJson(rawOutput: String): OvpnConvertResult {
        val obj = WorkspaceSyncBridge.extractJsonObject(rawOutput)
            ?: return OvpnConvertResult(
                ok = false,
                errors = listOf("配置组件返回了无效数据"),
            )
        val warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings"))
        val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
        val arr = obj.optJSONArray("nodes")
            ?: return OvpnConvertResult(
                ok = false,
                warnings = warnings,
                errors = errors.ifEmpty { listOf("convert-config output missing nodes[]") },
            )
        val nodes = buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                val nObj = arr.optJSONObject(i) ?: continue
                val secrets = WorkspaceJsonCodec.readStringList(nObj.optJSONArray("secret_files"))
                    .ifEmpty { listOfNotNull(nObj.optString("secret_file", "").takeIf { it.isNotBlank() }) }
                val structured = nObj.optJSONObject("node")?.let { WorkspaceJsonDecoder.decodeNode(it) }
                val kdl = nObj.optString("kdl", "")
                val host = nObj.optString("host", "")
                if (kdl.isNotEmpty() || structured != null || host.isNotEmpty()) {
                    add(
                        OvpnConvertedNode(
                            tag = nObj.optString("tag", ""),
                            protocol = nObj.optString("protocol", "openvpn-client").ifBlank { "openvpn-client" },
                            host = host,
                            port = nObj.optInt("port", 1194).takeIf { it in 1..65535 } ?: 1194,
                            secretFiles = secrets,
                            kdl = kdl,
                            node = structured,
                        ),
                    )
                }
            }
        }
        val ok = nodes.isNotEmpty() && errors.isEmpty() && obj.optBoolean("ok", true)
        return OvpnConvertResult(
            ok = ok,
            nodes = nodes,
            warnings = warnings,
            errors = if (!ok && errors.isEmpty()) listOf("convert-config produced no OpenVPN endpoints") else errors,
        )
    }

    fun toWorkspaceOutbounds(
        result: OvpnConvertResult,
        fallbackName: String,
        existingIds: MutableSet<String>,
        baseSortOrder: Int,
    ): List<WorkspaceOutbound> = result.nodes.mapIndexed { idx, cn ->
        val name = cn.tag.ifBlank {
            fallbackName.ifBlank {
                cn.host.takeIf { it.isNotBlank() }?.let { "ovpn-$it" } ?: "openvpn-client"
            }
        }
        val id = WorkspaceStore.makeUniqueId(WorkspaceStore.newOutboundId("ovpn"), existingIds)
        existingIds.add(id)
        val tag = WorkspaceTags.makeCollisionFreeTag("ob_", id)
        if (cn.node != null) {
            val normalized = if (cn.node.protocol.isBlank()) cn.node.copy(protocol = "openvpn-client") else cn.node
            WorkspaceOutbound(
                id = id,
                tag = tag,
                name = name,
                kind = OutboundKind.PROTOCOL,
                node = normalized,
                sortOrder = baseSortOrder + idx,
            )
        } else {
            WorkspaceOutbound(
                id = id,
                tag = tag,
                name = name,
                kind = OutboundKind.CUSTOM_KDL,
                node = NodeConfig(
                    protocol = cn.protocol.ifBlank { "openvpn-client" },
                    server = cn.host,
                    port = cn.port.takeIf { it in 1..65535 } ?: 1194,
                ),
                customKdl = cn.kdl,
                sortOrder = baseSortOrder + idx,
            )
        }
    }
}
