package org.nexus.android.bridge.workspace

import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import org.json.JSONArray
import org.nexus.android.bridge.model.RuntimeSocketPaths
import org.nexus.android.bridge.profile.SecretFileIO
import java.io.File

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
    val hasTailscaleEndpoint: Boolean = false,
    val needsTailscaleRoutes: Boolean = false,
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

class WorkspaceComposer {
    suspend fun composeWorkspace(
        workspace: WorkspaceDocument,
        hostJson: String,
        paths: RuntimeSocketPaths,
        secretsDir: File,
        emitKdlFile: File,
        previousSecretFiles: List<String>? = null,
    ): ComposeResult = composeAndPublish(emitKdlFile) {
        val document = workspace.bindTailscaleState(paths)
        val result = composeDocument(WorkspaceJsonCodec.encode(document, indentSpaces = 0), hostJson, secretsDir, "", previousSecretFiles)
        if (result.ok && result.hasTailscaleEndpoint && emitKdlFile == paths.composedConfigFile) {
            document.prepareTailscaleState(paths, result.emittedOutboundTags)
        }
        result
    }

    suspend fun composeWorkspace(
        workspaceJson: String,
        hostJson: String,
        secretsDir: File,
        activeTargetId: String = "",
        emitKdlFile: File,
        previousSecretFiles: List<String>? = null,
    ): ComposeResult = composeAndPublish(emitKdlFile) {
        composeDocument(workspaceJson, hostJson, secretsDir, activeTargetId, previousSecretFiles)
    }

    private fun WorkspaceNative.composeDocument(
        workspaceJson: String,
        hostJson: String,
        secretsDir: File,
        activeTargetId: String,
        previousSecretFiles: List<String>?,
    ): ComposeResult {
        // JNI distinguishes "no reliable previous generation" from a verified
        // empty list. Only the latter permits collecting orphaned credentials.
        val response = compose(
            workspaceJson.encodeToByteArray(), hostJson.encodeToByteArray(), secretsDir.absolutePath.encodeToByteArray(),
            activeTargetId.encodeToByteArray(), previousSecretFiles?.map { it.encodeToByteArray() }?.toTypedArray(),
        )
        return parseComposeResultJson(response.decodeToString())
    }

    suspend fun composeRawKdlOverride(
        rawKdlContent: String,
        hostJson: String,
        secretsDir: File,
        workspaceDnsJson: String? = null,
        untrusted: Boolean = false,
        overrideDns: Boolean = false,
        emitKdlFile: File,
    ): ComposeResult = composeAndPublish(emitKdlFile) {
        val response = composeRaw(
            rawKdlContent.encodeToByteArray(), hostJson.encodeToByteArray(), secretsDir.absolutePath.encodeToByteArray(),
            workspaceDnsJson?.encodeToByteArray(), untrusted, overrideDns,
        )
        parseComposeResultJson(response.decodeToString())
    }

    private suspend fun composeAndPublish(target: File, operation: WorkspaceNative.() -> ComposeResult): ComposeResult {
        val context = currentCoroutineContext()
        return workspaceCall({ ComposeResult(false, errors = listOf(it)) }) {
            val result = operation()
            context.ensureActive()
            if (!result.ok) return@workspaceCall result
            if (result.kdl.isBlank()) return@workspaceCall ComposeResult(false, errors = listOf("生成的配置为空"))
            if (!target.isFile || target.readText() != result.kdl) {
                SecretFileIO.atomicWriteSecret0600(target, result.kdl) { context.ensureActive() }
            }
            result
        }
    }

    suspend fun refreshSubscription(
        workspaceJson: String,
        subscriptionId: String,
        payloadContent: String,
        nowMs: Long = System.currentTimeMillis(),
    ): CoreRefreshSubscriptionResult = workspaceCall({ CoreRefreshSubscriptionResult(false, errors = listOf(it)) }) {
        val result = refresh(
            workspaceJson.encodeToByteArray(), subscriptionId.encodeToByteArray(), payloadContent.encodeToByteArray(), nowMs,
        )
        parseRefreshSubscriptionJson(result.decodeToString())
    }

    suspend fun convertOvpn(ovpnContent: String, secretsDir: File): OvpnConvertResult =
        workspaceCall({ OvpnConvertResult(false, errors = listOf(it)) }) {
            val raw = importOvpn(ovpnContent.encodeToByteArray(), secretsDir.absolutePath.encodeToByteArray())
            OvpnImportBridge.parseConvertOvpnNodesJson(raw.decodeToString())
        }

    companion object {
        fun parseComposeResultJson(rawOutput: String): ComposeResult {
            val obj = WorkspaceSyncBridge.extractJsonObject(rawOutput)
                ?: return ComposeResult(
                    ok = false,
                    errors = listOf("配置组件返回了无效数据"),
                )
            val ok = obj.optBoolean("ok", false)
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
                hasTailscaleEndpoint = obj.optBoolean("android_tailscale_endpoint", false),
            )
        }

        fun parseRefreshSubscriptionJson(rawOutput: String): CoreRefreshSubscriptionResult {
            val obj = WorkspaceSyncBridge.extractJsonObject(rawOutput)
                ?: return CoreRefreshSubscriptionResult(
                    ok = false,
                    errors = listOf("配置组件返回了无效数据"),
                )
            val ok = obj.optBoolean("ok", false)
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
