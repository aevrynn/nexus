package org.nexus.android.ui

import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import org.nexus.android.bridge.profile.SecretFileIO
import org.nexus.android.bridge.workspace.OutboundKind
import org.nexus.android.bridge.workspace.OvpnConvertResult
import org.nexus.android.bridge.workspace.OvpnImportBridge
import org.nexus.android.bridge.workspace.WorkspaceDefaults
import org.nexus.android.bridge.workspace.WorkspaceOutbound
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.atomic.AtomicReference

internal const val MAX_OVPN_IMPORT_BYTES = 1024 * 1024

// Each UTF-16 code unit expands to at most three UTF-8 bytes.
internal suspend fun fitsOvpnLimit(content: String): Boolean = when {
    content.length > MAX_OVPN_IMPORT_BYTES -> false
    content.length <= MAX_OVPN_IMPORT_BYTES / 3 -> true
    else -> withContext(Dispatchers.Default) { content.toByteArray(Charsets.UTF_8).size <= MAX_OVPN_IMPORT_BYTES }
}

/**
 * Core-powered OpenVPN `.ovpn` profile import extension for [WorkspaceCoordinator].
 * Delegates conversion to `nexus convert-config --from ovpn --emit-nodes-json --secrets-dir <unique-subdir>`
 * inside a cancellation- and IO-safe cleanup scope, rolling back staged files on failure/cancel and
 * removing unused staging directories after structured-only commits.
 */
suspend fun WorkspaceCoordinator.importOvpnConfig(
    content: String,
    nameHint: String = "ovpn",
    running: Boolean,
    english: Boolean = false,
): WorkspaceSaveResult = importOvpnConfigInternal(
    content = content,
    nameHint = nameHint,
    running = running,
    english = english,
)

internal suspend fun WorkspaceCoordinator.importOvpnConfigInternal(
    content: String,
    nameHint: String = "ovpn",
    running: Boolean,
    english: Boolean = false,
    createStagingDir: (File, String, (File) -> Unit) -> File = { root, prefix, onCreated ->
        SecretFileIO.createUniquePrivateSubdir(root, prefix, onCreated)
    },
    convertOvpn: suspend (String, File) -> OvpnConvertResult = { text, dir ->
        composer.convertOvpn(text, dir)
    },
): WorkspaceSaveResult = guardWorkspaceSave(english) {
    suspend fun failure(reason: String): WorkspaceSaveResult {
        val message = if (english) "OpenVPN import failed: $reason" else ".ovpn 导入失败: $reason"
        return WorkspaceSaveResult(loadInitialState(), message, saved = false)
    }
    if (!fitsOvpnLimit(content)) {
        return@guardWorkspaceSave failure(if (english) "Content exceeds 1 MiB" else "内容超过 1 MiB")
    }
    val trimmed = content.trim()
    if (trimmed.isEmpty()) {
        return@guardWorkspaceSave failure(if (english) "Empty configuration" else ".ovpn 内容为空")
    }
    val secretsRoot = storagePaths?.secretsDir ?: File(socketPaths.dataDir, "secrets")
    val stagingDirRef = AtomicReference<File?>(null)
    val committedOutboundsRef = AtomicReference<List<WorkspaceOutbound>?>(null)
    try {
        val importSecretsDir = withContext(Dispatchers.IO) {
            createStagingDir(secretsRoot, "ovpn") { created ->
                stagingDirRef.set(created)
            }
        }
        val converted = convertOvpn(trimmed, importSecretsDir)
        if (!converted.ok || converted.nodes.isEmpty()) {
            val reason = converted.errors.firstOrNull()?.takeIf { it.isNotBlank() }
                ?: if (english) "Invalid format" else "格式无效"
            return@guardWorkspaceSave failure(reason)
        }
        val (lastItem, addedCount) = withWorkspaceLock {
            val doc = workspaceStore.loadOrInit()
            val ids = doc.outbounds.map { it.id }.toMutableSet()
            val added = OvpnImportBridge.toWorkspaceOutbounds(
                result = converted,
                fallbackName = nameHint.ifBlank { "ovpn" },
                existingIds = ids,
                baseSortOrder = doc.outbounds.size,
            )
            val last = added.last()
            val nextGroups = doc.groups.map { g ->
                if (g.id == WorkspaceDefaults.CANONICAL_PROXY_GROUP_ID && g.selectedTarget.isBlank()) {
                    g.copy(selectedTarget = last.id)
                } else g
            }
            workspaceStore.save(doc.copy(outbounds = doc.outbounds + added, groups = nextGroups))
            committedOutboundsRef.set(added)
            last to added.size
        }
        val msg = when {
            addedCount == 1 && english -> "Imported OpenVPN · ${lastItem.displayName}"
            addedCount == 1 -> "已导入 OpenVPN · ${lastItem.displayName}"
            english -> "Imported $addedCount OpenVPN endpoints"
            else -> "已导入 $addedCount 个 OpenVPN 端点"
        }
        finishSave(running, msg)
    } catch (err: IOException) {
        failure(err.message?.take(120)?.takeIf { it.isNotBlank() }
            ?: if (english) "Storage unavailable" else "存储访问失败")
    } catch (err: SecurityException) {
        failure(err.message?.take(120)?.takeIf { it.isNotBlank() }
            ?: if (english) "Storage access denied" else "存储权限不足")
    } finally {
        val stagingDir = stagingDirRef.get()
        if (stagingDir != null) {
            withContext(NonCancellable + Dispatchers.IO) {
                val committed = committedOutboundsRef.get()
                if (committed == null) {
                    SecretFileIO.wipeAndDeleteDir(stagingDir)
                } else {
                    pruneUnusedOvpnStaging(stagingDir, committed)
                }
            }
        }
    }
}

internal fun extractKdlQuotedStrings(kdl: String): Set<String> {
    val out = linkedSetOf<String>()
    val n = kdl.length
    var i = 0
    while (i < n) {
        val ch = kdl[i]
        if (ch == '/' && i + 1 < n && kdl[i + 1] == '/') {
            i += 2
            while (i < n && kdl[i] != '\n') i++
            continue
        }
        if (ch == '"') {
            i++
            val sb = StringBuilder()
            while (i < n && kdl[i] != '"') {
                val c = kdl[i]
                if (c == '\\' && i + 1 < n) {
                    i++
                    when (val esc = kdl[i]) {
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        't' -> sb.append('\t')
                        '\\', '"', '/' -> sb.append(esc)
                        else -> sb.append(esc)
                    }
                } else {
                    sb.append(c)
                }
                i++
            }
            if (i < n && kdl[i] == '"') {
                out.add(sb.toString())
                i++
            }
            continue
        }
        i++
    }
    return out
}

internal fun pruneUnusedOvpnStaging(
    stagingDir: File,
    committedOutbounds: List<WorkspaceOutbound>,
) {
    if (!stagingDir.exists()) return
    val customKdls = committedOutbounds
        .filter { it.kind == OutboundKind.CUSTOM_KDL && it.customKdl.isNotBlank() }
        .map { it.customKdl }
    if (customKdls.isEmpty()) {
        SecretFileIO.wipeAndDeleteDir(stagingDir)
        return
    }
    val referencedPaths = hashSetOf<String>()
    for (kdl in customKdls) {
        for (literal in extractKdlQuotedStrings(kdl)) {
            if (literal.isEmpty()) continue
            referencedPaths.add(literal)
            if (literal.startsWith("/")) {
                runCatching { File(literal).canonicalPath }.getOrNull()?.let { referencedPaths.add(it) }
            }
        }
    }
    var keptAnyFile = false
    stagingDir.walkBottomUp().forEach { entry ->
        if (entry == stagingDir) return@forEach
        if (Files.isSymbolicLink(entry.toPath())) {
            entry.delete()
        } else if (entry.isFile) {
            val abs = entry.absolutePath
            val canon = runCatching { entry.canonicalPath }.getOrNull()
            val referenced = abs in referencedPaths || (canon != null && canon in referencedPaths)
            if (referenced) {
                keptAnyFile = true
            } else {
                SecretFileIO.wipeAndDeleteFile(entry)
            }
        } else if (entry.isDirectory && entry.listFiles().isNullOrEmpty()) {
            entry.delete()
        }
    }
    if (!keptAnyFile) {
        SecretFileIO.wipeAndDeleteDir(stagingDir)
    }
}
