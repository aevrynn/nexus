package org.nexus.android.bridge.workspace

import org.json.JSONObject
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.core.CoreValidationResult
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.util.UUID

data class ExportShareResult(
    val ok: Boolean,
    val uri: String = "",
    val exportedCount: Int = 0,
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
)

data class ImportShareResult(
    val ok: Boolean,
    val importedIds: List<String> = emptyList(),
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val workspaceJson: String = "",
)

data class SealSyncResult(
    val ok: Boolean,
    val revision: Long = 0L,
    val updatedAtMs: Long = 0L,
    val blobName: String = WebDavSyncClient.ENVELOPE_FILENAME_V2,
    val envelopeSha256: String = "",
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val envelopeJson: String = "",
)

data class OpenSyncResult(
    val ok: Boolean,
    val sourceSchemaVersion: Int = 2,
    val revision: Long = 0L,
    val updatedAtMs: Long = 0L,
    val deviceLabel: String = "",
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val workspaceJson: String = "",
    val restoredSecretFiles: List<String> = emptyList(),
)

fun interface CoreCommandRunner {
    suspend fun run(args: List<String>, timeoutSeconds: Long): CoreValidationResult
}

/**
 * Core CLI bridge for `nexus://share/v1/...` portable Workspace v2 DAG share bundles and
 * `nexus-sync-v1` E2EE sync envelope sealing/opening (`nexus-workspace-v2.enc`).
 * Never passes passphrases on argv — uses transient `0600` files zeroed and deleted in `finally`.
 */
class WorkspaceSyncBridge(
    private val tempDir: File,
    private val secretsDir: File? = null,
    private val commandRunner: CoreCommandRunner,
) {
    constructor(
        supervisor: CoreProcessSupervisor,
        tempDir: File,
        secretsDir: File? = null,
    ) : this(
        tempDir = tempDir,
        secretsDir = secretsDir,
        commandRunner = CoreCommandRunner { args, timeoutSeconds ->
            supervisor.runCoreCommand(args, timeoutSeconds = timeoutSeconds)
        },
    )
    suspend fun exportShare(
        workspaceFile: File,
        targetIds: List<String>,
    ): ExportShareResult {
        val cleanIds = targetIds.map { it.trim() }.filter { it.isNotEmpty() }
        if (cleanIds.isEmpty()) {
            return ExportShareResult(ok = false, errors = listOf("未选择分享项"))
        }
        val args = buildList {
            add("workspace"); add("export-share")
            add("--workspace"); add(workspaceFile.absolutePath)
            cleanIds.forEach { id -> add("--id"); add(id) }
            add("--json-result")
        }
        val raw = commandRunner.run(args, 10L)
        return parseExportShareJson(raw.output, fallbackOk = raw.ok)
    }

    suspend fun importShare(
        workspaceFile: File,
        uri: String,
        subscriptionId: String = "",
        outWorkspaceFile: File? = null,
    ): ImportShareResult {
        val cleanUri = uri.trim()
        if (!cleanUri.startsWith(SHARE_URI_PREFIX)) {
            return ImportShareResult(ok = false, errors = listOf("分享链接无效"))
        }
        return withTransientPassphraseFile(tempDir, cleanUri) { uriFile ->
            val args = buildList {
                add("workspace"); add("import-share")
                add("--workspace"); add(workspaceFile.absolutePath)
                add("--uri-file"); add(uriFile.absolutePath)
                if (subscriptionId.isNotBlank()) {
                    add("--subscription-id"); add(subscriptionId.trim())
                }
                if (outWorkspaceFile != null) {
                    add("--out-workspace"); add(outWorkspaceFile.absolutePath)
                }
                add("--json-result")
            }
            val raw = commandRunner.run(args, 10L)
            parseImportShareJson(raw.output, fallbackOk = raw.ok)
        }
    }

    suspend fun sealSync(
        workspaceFile: File,
        passphrase: String,
        deviceLabel: String = "Android",
        outEnvelopeFile: File? = null,
        secretsDir: File? = this.secretsDir,
    ): SealSyncResult {
        if (passphrase.isEmpty()) {
            return SealSyncResult(ok = false, errors = listOf("未设置同步口令"))
        }
        return withTransientPassphraseFile(tempDir, passphrase) { passFile ->
            outEnvelopeFile?.parentFile?.mkdirs()
            val args = buildSealSyncArgs(
                workspaceFile = workspaceFile,
                passphraseFile = passFile,
                deviceLabel = deviceLabel,
                outEnvelopeFile = outEnvelopeFile,
                secretsDir = secretsDir,
            )
            val raw = commandRunner.run(args, 15L)
            parseSealSyncJson(raw.output, fallbackOk = raw.ok)
        }
    }

    suspend fun openSync(
        envelopeFile: File,
        passphrase: String,
        outWorkspaceFile: File? = null,
        secretsDir: File? = this.secretsDir,
    ): OpenSyncResult {
        if (passphrase.isEmpty()) {
            return OpenSyncResult(ok = false, errors = listOf("未设置同步口令"))
        }
        return withTransientPassphraseFile(tempDir, passphrase) { passFile ->
            outWorkspaceFile?.parentFile?.mkdirs()
            if (secretsDir != null && !secretsDir.exists()) {
                secretsDir.mkdirs()
                SecretFileIO.restrictDir0700(secretsDir)
            }
            val args = buildOpenSyncArgs(
                envelopeFile = envelopeFile,
                passphraseFile = passFile,
                outWorkspaceFile = outWorkspaceFile,
                secretsDir = secretsDir,
            )
            val raw = commandRunner.run(args, 15L)
            parseOpenSyncJson(raw.output, fallbackOk = raw.ok)
        }
    }

    companion object {
        const val SHARE_URI_PREFIX = "nexus://share/v1/"

        fun buildSealSyncArgs(
            workspaceFile: File,
            passphraseFile: File,
            deviceLabel: String = "Android",
            outEnvelopeFile: File? = null,
            secretsDir: File? = null,
        ): List<String> = buildList {
            add("workspace"); add("seal-sync")
            add("--workspace"); add(workspaceFile.absolutePath)
            add("--passphrase-file"); add(passphraseFile.absolutePath)
            if (secretsDir != null) {
                add("--secrets-dir"); add(secretsDir.absolutePath)
            }
            if (deviceLabel.isNotBlank()) {
                add("--device-label"); add(deviceLabel.trim().take(64))
            }
            if (outEnvelopeFile != null) {
                add("--out"); add(outEnvelopeFile.absolutePath)
            }
            add("--json-result")
        }

        fun buildOpenSyncArgs(
            envelopeFile: File,
            passphraseFile: File,
            outWorkspaceFile: File? = null,
            secretsDir: File? = null,
        ): List<String> = buildList {
            add("workspace"); add("open-sync")
            add("--envelope"); add(envelopeFile.absolutePath)
            add("--passphrase-file"); add(passphraseFile.absolutePath)
            if (secretsDir != null) {
                add("--secrets-dir"); add(secretsDir.absolutePath)
            }
            if (outWorkspaceFile != null) {
                add("--out-workspace"); add(outWorkspaceFile.absolutePath)
            }
            add("--json-result")
        }

        suspend fun <T> withTransientPassphraseFile(
            dir: File,
            passphrase: String,
            block: suspend (File) -> T,
        ): T {
            dir.mkdirs()
            val file = File(dir, ".nexus-pass-${UUID.randomUUID()}.secret")
            SecretFileIO.atomicWriteSecret0600(file, passphrase)
            return try {
                block(file)
            } finally {
                SecretFileIO.wipeAndDeleteFile(file)
            }
        }

        fun parseExportShareJson(rawOutput: String, fallbackOk: Boolean = true): ExportShareResult {
            val obj = extractJsonObject(rawOutput)
                ?: return ExportShareResult(ok = false, errors = listOf(rawOutput.trim().ifEmpty { "Empty export-share response" }))
            val ok = fallbackOk && obj.optBoolean("ok", false)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return ExportShareResult(
                ok = ok && errors.isEmpty(),
                uri = obj.optString("uri", ""),
                exportedCount = obj.optInt("exported_count", 0),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("导出失败") else errors,
            )
        }

        fun parseImportShareJson(rawOutput: String, fallbackOk: Boolean = true): ImportShareResult {
            val obj = extractJsonObject(rawOutput)
                ?: return ImportShareResult(ok = false, errors = listOf(rawOutput.trim().ifEmpty { "Empty import-share response" }))
            val ok = fallbackOk && obj.optBoolean("ok", false)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return ImportShareResult(
                ok = ok && errors.isEmpty(),
                importedIds = WorkspaceJsonCodec.readStringList(obj.optJSONArray("imported_ids")),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("导入失败") else errors,
                workspaceJson = obj.optString("workspace_json", ""),
            )
        }

        fun parseSealSyncJson(rawOutput: String, fallbackOk: Boolean = true): SealSyncResult {
            val obj = extractJsonObject(rawOutput)
                ?: return SealSyncResult(ok = false, errors = listOf(rawOutput.trim().ifEmpty { "Empty seal-sync response" }))
            val ok = fallbackOk && obj.optBoolean("ok", false)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return SealSyncResult(
                ok = ok && errors.isEmpty(),
                revision = obj.optLong("revision", 0L),
                updatedAtMs = obj.optLong("updated_at_ms", 0L),
                blobName = obj.optString("blob_name", WebDavSyncClient.ENVELOPE_FILENAME_V2)
                    .ifBlank { WebDavSyncClient.ENVELOPE_FILENAME_V2 },
                envelopeSha256 = obj.optString("envelope_sha256", ""),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("加密快照失败") else errors,
                envelopeJson = obj.optString("envelope_json", ""),
            )
        }

        fun parseOpenSyncJson(rawOutput: String, fallbackOk: Boolean = true): OpenSyncResult {
            val obj = extractJsonObject(rawOutput)
                ?: return OpenSyncResult(ok = false, errors = listOf(rawOutput.trim().ifEmpty { "Empty open-sync response" }))
            val ok = fallbackOk && obj.optBoolean("ok", false)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return OpenSyncResult(
                ok = ok && errors.isEmpty(),
                sourceSchemaVersion = obj.optInt("source_schema_version", 2),
                revision = obj.optLong("revision", 0L),
                updatedAtMs = obj.optLong("updated_at_ms", 0L),
                deviceLabel = obj.optString("device_label", ""),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("解密失败") else errors,
                workspaceJson = obj.optString("workspace_json", ""),
                restoredSecretFiles = WorkspaceJsonCodec.readStringList(obj.optJSONArray("restored_secret_files")),
            )
        }

        internal fun extractJsonObject(rawOutput: String): JSONObject? {
            val trimmed = rawOutput.trim()
            val start = trimmed.indexOf('{')
            val end = trimmed.lastIndexOf('}')
            if (start < 0 || end <= start) return null
            return runCatching { ExactJsonParser.parseObject(trimmed.substring(start, end + 1)) }.getOrNull()
        }
    }
}
