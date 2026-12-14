package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject
import org.nexus.android.bridge.core.CoreProcessSupervisor
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File
import java.util.UUID

data class WorkspaceDiagnostic(
    val code: String = "",
    val entityId: String = "",
    val message: String = "",
)

data class ComposeResult(
    val ok: Boolean,
    val activeTag: String = "",
    val activeInboundTag: String = "",
    val selectorTag: String = WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG,
    val selectorMembers: List<String> = emptyList(),
    val emittedOutboundTags: List<String> = emptyList(),
    val omittedGroupIds: List<String> = emptyList(),
    val quarantinedRuleIds: List<String> = emptyList(),
    val diagnostics: List<WorkspaceDiagnostic> = emptyList(),
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val secretFiles: List<String> = emptyList(),
    val kdl: String = "",
)

data class CoreRefreshSubscriptionResult(
    val ok: Boolean,
    val matchedNodes: Int = 0,
    val addedNodes: Int = 0,
    val removedNodes: Int = 0,
    val matchedGroups: Int = 0,
    val addedGroups: Int = 0,
    val removedGroups: Int = 0,
    val removedOutboundIds: List<String> = emptyList(),
    val emptyGroupIds: List<String> = emptyList(),
    val brokenDetourIds: List<String> = emptyList(),
    val quarantinedRuleIds: List<String> = emptyList(),
    val diagnostics: List<WorkspaceDiagnostic> = emptyList(),
    val warnings: List<String> = emptyList(),
    val errors: List<String> = emptyList(),
    val workspaceJson: String = "",
)

/**
 * Single-source Core Workspace v2 bridge:
 * - `workspace compose` (native Core Android inbounds — zero KDL brace-scanning!)
 * - `workspace compose --host-override --raw-kdl` (for Settings -> Advanced Raw Configs)
 * - `workspace refresh-subscription` (Core canonical URI/Base64/SIP008/Clash/Sing-Box parser & 5-tier matcher)
 * - 1ms `PUT /v1/groups/{tag}` hot-switch resolution using immutable `ob_...` / `grp_...` tags.
 */
class WorkspaceComposer(
    private val supervisor: CoreProcessSupervisor,
) {
    @Volatile
    private var previousSecretFiles: List<String> = emptyList()

    suspend fun composeWorkspace(
        workspaceFile: File,
        hostFile: File,
        secretsDir: File,
        activeTargetId: String = "",
        emitKdlFile: File,
        gcSecrets: Boolean = true,
    ): ComposeResult {
        secretsDir.mkdirs()
        emitKdlFile.parentFile?.mkdirs()
        val prevSecrets = if (gcSecrets) previousSecretFiles else emptyList()
        val raw = supervisor.composeWorkspace(
            workspaceFile = workspaceFile,
            hostFile = hostFile,
            secretsDir = secretsDir,
            activeTargetId = activeTargetId,
            emitKdlFile = emitKdlFile,
            previousSecretFiles = prevSecrets,
            gcSecrets = gcSecrets,
        )
        val parsed = parseComposeResultJson(raw.output, fallbackOk = raw.ok)
        if (parsed.ok && gcSecrets) {
            ProfileReplacement.gcOrphanSecretFiles(
                secretsDir = secretsDir,
                activeSecretFiles = parsed.secretFiles,
                previousSecretFiles = prevSecrets,
                composeOk = true,
            )
            previousSecretFiles = parsed.secretFiles
        }
        return parsed
    }

    suspend fun composeRawKdlOverride(
        rawKdlContent: String,
        hostFile: File,
        secretsDir: File,
        workspaceDnsFile: File? = null,
        untrusted: Boolean = false,
        overrideDns: Boolean = false,
        emitKdlFile: File,
    ): ComposeResult {
        secretsDir.mkdirs()
        emitKdlFile.parentFile?.mkdirs()
        val tmpRaw = File(emitKdlFile.parentFile ?: secretsDir, ".raw-input-${UUID.randomUUID()}.kdl")
        return try {
            SecretFileIO.atomicWriteSecret0600(tmpRaw, rawKdlContent)
            val raw = supervisor.composeRawKdlOverride(
                rawKdlFile = tmpRaw,
                hostFile = hostFile,
                secretsDir = secretsDir,
                workspaceDnsFile = workspaceDnsFile,
                untrusted = untrusted,
                overrideDns = overrideDns,
                emitKdlFile = emitKdlFile,
            )
            parseComposeResultJson(raw.output, fallbackOk = raw.ok)
        } finally {
            SecretFileIO.wipeAndDeleteFile(tmpRaw)
        }
    }

    suspend fun refreshSubscription(
        workspaceFile: File,
        subscriptionId: String,
        payloadContent: String,
        format: String = "auto",
        nowMs: Long = System.currentTimeMillis(),
        outWorkspaceFile: File? = null,
    ): CoreRefreshSubscriptionResult {
        val workDir = workspaceFile.parentFile ?: File(".")
        workDir.mkdirs()
        val payloadFile = File(workDir, ".sub-payload-${UUID.randomUUID()}.tmp")
        return try {
            SecretFileIO.atomicWriteSecret0600(payloadFile, payloadContent)
            val raw = supervisor.refreshSubscription(
                workspaceFile = workspaceFile,
                subscriptionId = subscriptionId,
                payloadFile = payloadFile,
                format = format,
                nowMs = nowMs,
                outWorkspaceFile = outWorkspaceFile,
            )
            parseRefreshSubscriptionJson(raw.output, fallbackOk = raw.ok)
        } finally {
            SecretFileIO.wipeAndDeleteFile(payloadFile)
        }
    }

    suspend fun convertOvpn(
        ovpnContent: String,
        secretsDir: File,
    ): OvpnConvertResult {
        secretsDir.mkdirs()
        val tmpOvpn = File(secretsDir.parentFile ?: secretsDir, ".import-${UUID.randomUUID()}.ovpn")
        return try {
            SecretFileIO.atomicWriteSecret0600(tmpOvpn, ovpnContent)
            val raw = supervisor.convertOvpnConfig(
                ovpnFile = tmpOvpn,
                secretsDir = secretsDir,
                emitNodesJson = true,
            )
            OvpnImportBridge.parseConvertOvpnNodesJson(raw.output, fallbackOk = raw.ok)
        } finally {
            SecretFileIO.wipeAndDeleteFile(tmpOvpn)
        }
    }

    companion object {
        fun parseComposeResultJson(rawOutput: String, fallbackOk: Boolean = false): ComposeResult {
            val obj = WorkspaceSyncBridge.extractJsonObject(rawOutput)
                ?: return ComposeResult(
                    ok = false,
                    errors = listOf(rawOutput.trim().take(512).ifEmpty { "Empty response from nexus workspace compose" }),
                )
            val ok = obj.optBoolean("ok", fallbackOk)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return ComposeResult(
                ok = ok && errors.isEmpty(),
                activeTag = obj.optString("active_tag", ""),
                selectorTag = obj.optString("selector_tag", WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG)
                    .ifBlank { WorkspaceDefaults.CANONICAL_PROXY_GROUP_TAG },
                selectorMembers = WorkspaceJsonCodec.readStringList(obj.optJSONArray("selector_members")),
                emittedOutboundTags = WorkspaceJsonCodec.readStringList(obj.optJSONArray("emitted_outbound_tags")),
                omittedGroupIds = WorkspaceJsonCodec.readStringList(obj.optJSONArray("omitted_group_ids")),
                quarantinedRuleIds = WorkspaceJsonCodec.readStringList(obj.optJSONArray("quarantined_rule_ids")),
                diagnostics = parseDiagnostics(obj.optJSONArray("diagnostics")),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("Workspace compose failed") else errors,
                secretFiles = WorkspaceJsonCodec.readStringList(obj.optJSONArray("secret_files")),
                kdl = obj.optString("kdl", ""),
            )
        }

        fun parseRefreshSubscriptionJson(rawOutput: String, fallbackOk: Boolean = false): CoreRefreshSubscriptionResult {
            val obj = WorkspaceSyncBridge.extractJsonObject(rawOutput)
                ?: return CoreRefreshSubscriptionResult(
                    ok = false,
                    errors = listOf(rawOutput.trim().take(512).ifEmpty { "Empty response from nexus workspace refresh-subscription" }),
                )
            val ok = obj.optBoolean("ok", fallbackOk)
            val errors = WorkspaceJsonCodec.readStringList(obj.optJSONArray("errors"))
            return CoreRefreshSubscriptionResult(
                ok = ok && errors.isEmpty(),
                matchedNodes = obj.optInt("matched_nodes", 0),
                addedNodes = obj.optInt("added_nodes", 0),
                removedNodes = obj.optInt("removed_nodes", 0),
                matchedGroups = obj.optInt("matched_groups", 0),
                addedGroups = obj.optInt("added_groups", 0),
                removedGroups = obj.optInt("removed_groups", 0),
                removedOutboundIds = WorkspaceJsonCodec.readStringList(obj.optJSONArray("removed_outbound_ids")),
                emptyGroupIds = WorkspaceJsonCodec.readStringList(obj.optJSONArray("empty_group_ids")),
                brokenDetourIds = WorkspaceJsonCodec.readStringList(obj.optJSONArray("broken_detour_ids")),
                quarantinedRuleIds = WorkspaceJsonCodec.readStringList(obj.optJSONArray("quarantined_rule_ids")),
                diagnostics = parseDiagnostics(obj.optJSONArray("diagnostics")),
                warnings = WorkspaceJsonCodec.readStringList(obj.optJSONArray("warnings")),
                errors = if (!ok && errors.isEmpty()) listOf("Subscription refresh failed") else errors,
                workspaceJson = obj.optString("workspace_json", ""),
            )
        }

        private fun parseDiagnostics(arr: JSONArray?): List<WorkspaceDiagnostic> {
            if (arr == null) return emptyList()
            return buildList(arr.length()) {
                for (i in 0 until arr.length()) {
                    val o = arr.optJSONObject(i) ?: continue
                    add(
                        WorkspaceDiagnostic(
                            code = o.optString("code", ""),
                            entityId = o.optString("entity_id", ""),
                            message = o.optString("message", ""),
                        ),
                    )
                }
            }
        }

        /**
         * Resolves the immutable Core tag (`ob_...`, `grp_...`, `"proxy"`, `"direct"`, `"block"`)
         * for any Workspace v2 target ID or tag so 1ms `PUT /v1/groups/{tag}` never breaks on renames.
         */
        fun resolveImmutableTag(targetRef: String, doc: WorkspaceDocument): String {
            val norm = WorkspaceTags.normalizeTargetRef(targetRef)
            if (norm == "direct" || norm == "block") return norm
            doc.groups.firstOrNull { it.id == norm || it.tag == norm }?.let { return it.tag }
            doc.outbounds.firstOrNull { it.id == norm || it.tag == norm }?.let { return it.tag }
            return ""
        }

        /**
         * Resolves a Core-emitted immutable tag back to its canonical Workspace v2 ID (`ob_...` / `grp_...`).
         */
        fun resolveIdFromTag(tag: String, doc: WorkspaceDocument): String {
            val t = tag.trim()
            if (t == "direct" || t == "block") return t
            doc.groups.firstOrNull { it.tag == t || it.id == t }?.let { return it.id }
            doc.outbounds.firstOrNull { it.tag == t || it.id == t }?.let { return it.id }
            return t
        }

        /**
         * Returns true when switching selection in [selectorTag] can happen live via
         * `PUT /v1/groups/{tag}` in ~1ms on BOTH VPN/TUN and Proxy-Only modes.
         */
        fun canHotSwitchViaSelector(
            running: Boolean,
            targetTag: String,
            selectorTag: String,
            selectorMembers: List<String>,
        ): Boolean {
            if (!running) return false
            if (targetTag.isBlank() || selectorTag.isBlank()) return false
            return selectorMembers.isEmpty() || targetTag in selectorMembers
        }
    }
}
