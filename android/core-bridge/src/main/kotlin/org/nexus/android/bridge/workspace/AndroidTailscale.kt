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

private val WorkspaceOutbound.isTailscaleEndpoint: Boolean
    get() = kind == OutboundKind.PROTOCOL && node.protocol.trim().equals("tailscale", ignoreCase = true)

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
internal fun WorkspaceDocument.bindTailscaleState(paths: RuntimeSocketPaths): WorkspaceDocument {
    var changed: MutableList<WorkspaceOutbound>? = null
    for ((index, outbound) in outbounds.withIndex()) {
        if (!outbound.isTailscaleEndpoint) continue
        val node = outbound.node
        val extra = node.extra
        require(!extra.endpointSystem && extra.endpointInterfaceName.isBlank()) {
            "Android 的 Tailscale 端点仅支持用户态模式，请编辑并保存端点"
        }
        require(isTailscaleControlUrl(extra.tsControlUrl)) { "Tailscale 控制服务器地址无效" }
        // Never follow a state directory supplied by a subscription or a synced desktop.
        val directory = if (extra.tsEphemeral) "" else paths.identityDirectory(outbound.id, extra.tsControlUrl).absolutePath
        if (directory == extra.tsStateDir) continue
        val result = changed ?: outbounds.toMutableList().also { changed = it }
        result[index] = outbound.copy(node = node.copy(extra = extra.copy(tsStateDir = directory)))
    }
    return changed?.let { copy(outbounds = it) } ?: this
}

private fun RuntimeSocketPaths.identityDirectory(id: String, control: String): File {
    // Keep an identity through renames and key rotations, but never present it
    // to a different control server. No user-supplied path segments are used.
    val server = control.ifBlank { "https://controlplane.tailscale.com" }.trimEnd('/')
    val digest = MessageDigest.getInstance("SHA-256")
    digest.update(id.encodeToByteArray())
    digest.update(0.toByte())
    val key = Base64.getUrlEncoder().withoutPadding().encodeToString(digest.digest(server.encodeToByteArray()))
    return File(stateDir, "tailscale-$key")
}

// The native composer can omit broken or capped outbounds. Do not create
// directories for those, or for offline route explanations.
internal fun WorkspaceDocument.prepareTailscaleState(paths: RuntimeSocketPaths, emitted: List<String>) {
    val tags = emitted.toHashSet()
    for (outbound in outbounds) {
        if (!outbound.isTailscaleEndpoint || outbound.node.extra.tsEphemeral || outbound.tag !in tags) continue
        val directory = File(outbound.node.extra.tsStateDir)
        if (directory.parentFile != paths.stateDir || !Files.isDirectory(paths.stateDir.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("无法打开 Tailscale 设备身份目录")
        }
        if (directory.mkdir()) {
            SecretFileIO.restrictDir0700(directory)
        } else if (!Files.isDirectory(directory.toPath(), LinkOption.NOFOLLOW_LINKS)) {
            throw IOException("无法打开 Tailscale 设备身份目录")
        }
    }
}
