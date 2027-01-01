package org.nexus.android.bridge.workspace

import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.io.IOException
import java.net.URI
import java.net.URISyntaxException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.security.MessageDigest
import java.util.Base64

private val WorkspaceOutbound.meshProtocol: String?
    get() = if (kind == OutboundKind.PROTOCOL) node.protocol.trim().lowercase()
        .takeIf { it == "tailscale" || it == "netbird" } else null

fun isTailscaleControlUrl(value: String): Boolean {
    if (value.isEmpty()) return true
    // The workspace emitter only forwards these two schemes. Do not silently
    // send a private server's enrollment key to the default control server.
    if (!value.startsWith("https://") && !value.startsWith("http://")) return false
    if (value.length > 2048 || value.any { it !in '!'..'~' }) return false
    val url = try {
        URI(value)
    } catch (_: URISyntaxException) {
        return false
    }
    val host = url.host ?: return false
    if (host.isEmpty() || host.length > 253 || host.endsWith('.') || '%' in host) return false
    if (url.rawUserInfo != null || url.rawQuery != null || url.rawFragment != null) return false
    val port = if (url.port == -1) "" else ":${url.port}"
    if (url.rawAuthority != host + port || (url.port != -1 && url.port !in 1..65535)) return false
    val path = url.rawPath.orEmpty().trimEnd('/')
    return "//" !in path && path.split('/').none { it == "." || it == ".." }
}

/**
 * Bind device-local identity only on the copy sent to the composer. The portable
 * document, sync payload and share links must never acquire a local state path.
 */
internal fun WorkspaceDocument.bindMeshState(paths: RuntimeSocketPaths): WorkspaceDocument {
    var changed: MutableList<WorkspaceOutbound>? = null
    for ((index, outbound) in outbounds.withIndex()) {
        val protocol = outbound.meshProtocol ?: continue
        val tailscale = protocol == "tailscale"
        val node = outbound.node
        val extra = node.extra
        require(!extra.endpointSystem && extra.endpointInterfaceName.isBlank()) {
            "Android 的 Mesh 端点仅支持用户态模式，请编辑并保存端点"
        }
        val control = if (tailscale) extra.tsControlUrl else extra.nbControlUrl
        require(isTailscaleControlUrl(control) && (tailscale || control.isEmpty() ||
            (control.startsWith("https://") && URI(control).rawPath.orEmpty() in listOf("", "/")))) {
            "Mesh 控制服务器地址无效"
        }
        // Never follow a state directory supplied by a subscription or a synced desktop.
        val directory = if (tailscale && extra.tsEphemeral) "" else paths.identityDirectory(protocol, outbound.id, control).absolutePath
        val oldDirectory = if (tailscale) extra.tsStateDir else extra.nbStateDir
        if (directory == oldDirectory) continue
        val result = changed ?: outbounds.toMutableList().also { changed = it }
        val local = if (tailscale) extra.copy(tsStateDir = directory) else extra.copy(nbStateDir = directory)
        result[index] = outbound.copy(node = node.copy(extra = local))
    }
    return changed?.let { copy(outbounds = it) } ?: this
}

private fun RuntimeSocketPaths.identityDirectory(protocol: String, id: String, control: String): File {
    // Keep an identity through renames and key rotations, but never present it
    // to a different control server. No user-supplied path segments are used.
    val server = control.ifBlank { if (protocol == "tailscale") TAILSCALE_CONTROL_URL else "https://api.netbird.io" }.trimEnd('/')
    val digest = MessageDigest.getInstance("SHA-256")
    digest.update(id.encodeToByteArray())
    digest.update(0.toByte())
    val key = Base64.getUrlEncoder().withoutPadding().encodeToString(digest.digest(server.encodeToByteArray()))
    return File(stateDir, "$protocol-$key")
}

// The native composer can omit broken or capped outbounds. Do not create
// directories for those, or for offline route explanations.
internal fun WorkspaceDocument.prepareMeshState(paths: RuntimeSocketPaths, emitted: List<String>) {
    val tags = emitted.toHashSet()
    for (outbound in outbounds) {
        val protocol = outbound.meshProtocol ?: continue
        val extra = outbound.node.extra
        if (outbound.tag !in tags || (protocol == "tailscale" && extra.tsEphemeral)) continue
        val directory = File(if (protocol == "tailscale") extra.tsStateDir else extra.nbStateDir)
        if (directory.parentFile != paths.stateDir || !Files.isDirectory(paths.stateDir.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("无法打开 Mesh 设备身份目录")
        }
        if (directory.mkdir()) {
            SecretFileIO.restrictDir0700(directory)
        } else if (!Files.isDirectory(directory.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("无法打开 Mesh 设备身份目录")
        }
    }
}
