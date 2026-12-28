package org.nexus.android.bridge.workspace

import org.json.JSONObject
import java.io.File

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
    val revision: Long = 0L,
    val updatedAtMs: Long = 0L,
    val deviceLabel: String = "",
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val workspaceJson: String = "",
    val restoredSecretFiles: List<String> = emptyList(),
)

class WorkspaceSyncBridge(private val secretsDir: File) {
    suspend fun exportShare(workspaceJson: String, targetIds: List<String>): ExportShareResult {
        val ids = targetIds.map { it.trim() }.filter { it.isNotEmpty() }
        if (ids.isEmpty()) return ExportShareResult(false, errors = listOf("未选择分享项"))
        return workspaceCall({ ExportShareResult(false, errors = listOf(it)) }) {
            val result = exportShare(workspaceJson.encodeToByteArray(), ids.map { it.encodeToByteArray() }.toTypedArray())
            parseExportShareJson(result.decodeToString())
        }
    }

    suspend fun importShare(workspaceJson: String, uri: String, subscriptionId: String = ""): ImportShareResult {
        val cleanUri = uri.trim()
        if (!cleanUri.startsWith(SHARE_URI_PREFIX)) return ImportShareResult(false, errors = listOf("分享链接无效"))
        return workspaceCall({ ImportShareResult(false, errors = listOf(it)) }) {
            val result = importShare(
                workspaceJson.encodeToByteArray(), cleanUri.encodeToByteArray(), subscriptionId.trim().encodeToByteArray(),
            )
            parseImportShareJson(result.decodeToString())
        }
    }

    suspend fun sealSync(workspaceJson: String, passphrase: String, deviceLabel: String = "Android"): SealSyncResult {
        if (passphrase.isEmpty()) return SealSyncResult(false, errors = listOf("未设置同步口令"))
        return workspaceCall({ SealSyncResult(false, errors = listOf(it)) }) {
            val result = passphrase.withPassphraseBytes { key ->
                seal(workspaceJson.encodeToByteArray(), key, deviceLabel.encodeToByteArray(), secretsDir.absolutePath.encodeToByteArray())
            }
            parseSealSyncJson(result.decodeToString())
        }
    }

    suspend fun openSync(envelopeJson: String, passphrase: String): OpenSyncResult {
        if (passphrase.isEmpty()) return OpenSyncResult(false, errors = listOf("未设置同步口令"))
        return workspaceCall({ OpenSyncResult(false, errors = listOf(it)) }) {
            val result = passphrase.withPassphraseBytes { key ->
                open(envelopeJson.encodeToByteArray(), key, secretsDir.absolutePath.encodeToByteArray())
            }
            parseOpenSyncJson(result.decodeToString())
        }
    }

    companion object {
        const val SHARE_URI_PREFIX = "nexus://share/v1/"

        fun parseExportShareJson(rawOutput: String): ExportShareResult {
            val obj = extractJsonObject(rawOutput)
                ?: return ExportShareResult(ok = false, errors = listOf("配置组件返回了无效数据"))
            val ok = obj.optBoolean("ok", false)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return ExportShareResult(
                ok = ok && errors.isEmpty(),
                uri = obj.optString("uri", ""),
                exportedCount = obj.optInt("exported_count", 0),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("导出失败") else errors,
            )
        }

        fun parseImportShareJson(rawOutput: String): ImportShareResult {
            val obj = extractJsonObject(rawOutput)
                ?: return ImportShareResult(ok = false, errors = listOf("配置组件返回了无效数据"))
            val ok = obj.optBoolean("ok", false)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return ImportShareResult(
                ok = ok && errors.isEmpty(),
                importedIds = WorkspaceJsonCodec.readStringList(obj.optJSONArray("imported_ids")),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("导入失败") else errors,
                workspaceJson = obj.optString("workspace_json", ""),
            )
        }

        fun parseSealSyncJson(rawOutput: String): SealSyncResult {
            val obj = extractJsonObject(rawOutput)
                ?: return SealSyncResult(ok = false, errors = listOf("配置组件返回了无效数据"))
            val ok = obj.optBoolean("ok", false)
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

        fun parseOpenSyncJson(rawOutput: String): OpenSyncResult {
            val obj = extractJsonObject(rawOutput)
                ?: return OpenSyncResult(ok = false, errors = listOf("配置组件返回了无效数据"))
            val ok = obj.optBoolean("ok", false)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return OpenSyncResult(
                ok = ok && errors.isEmpty(),
                revision = obj.optLong("revision", 0L),
                updatedAtMs = obj.optLong("updated_at_ms", 0L),
                deviceLabel = obj.optString("device_label", ""),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("解密失败") else errors,
                workspaceJson = obj.optString("workspace_json", ""),
                restoredSecretFiles = WorkspaceJsonCodec.readStringList(obj.optJSONArray("restored_secret_files")),
            )
        }

        internal fun extractJsonObject(rawOutput: String): JSONObject? =
            runCatching { ExactJsonParser.parseObject(rawOutput) }.getOrNull()
    }
}
