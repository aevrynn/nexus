package org.nexus.android.bridge.workspace

import org.nexus.android.bridge.profile.SecretFileIO
import java.util.UUID

/** Portable workspaces live in SQLite. Only explicit exports create a portable document. */
class WorkspaceStore(private val db: NexusClientDatabase) {
    fun loadOrInit(): WorkspaceDocument {
        db.loadWorkspace()?.let { return it }
        val initial = WorkspaceDocument(
            schemaVersion = WorkspaceDocument.SCHEMA_VERSION,
            revision = 1L,
            updatedAtMs = System.currentTimeMillis(),
            groups = listOf(WorkspaceDefaults.canonicalProxyGroup()),
            routingSchemes = WorkspaceDefaults.defaultRoutingSchemes(),
        )
        db.saveWorkspaceIfEmpty(initial)
        return db.loadWorkspace() ?: initial
    }

    fun save(doc: WorkspaceDocument, bumpRevision: Boolean = true): WorkspaceDocument {
        val persisted = doc.copy(
            schemaVersion = WorkspaceDocument.SCHEMA_VERSION,
            revision = if (bumpRevision) (doc.revision + 1L).coerceAtLeast(1L) else doc.revision.coerceAtLeast(1L),
            updatedAtMs = System.currentTimeMillis(),
        )
        db.saveWorkspace(persisted)
        return persisted
    }

    fun saveIfUnchanged(
        expected: WorkspaceDocument,
        replacement: WorkspaceDocument,
        bumpRevision: Boolean = true,
    ): Boolean {
        val next = if (bumpRevision) replacement.copy(
            revision = Math.addExact(expected.revision, 1L),
            updatedAtMs = System.currentTimeMillis(),
        ) else replacement
        return db.commitWorkspaceIfUnchanged(expected, next)
    }

    fun listOutboundSummaries(): List<OutboundSummary> {
        if (!db.hasWorkspaceData()) loadOrInit()
        return db.listOutboundSummaries()
    }

    fun updateGroupSelectedTarget(groupId: String, selectedTarget: String) {
        db.updateGroupSelectedTarget(groupId, selectedTarget)
    }

    fun workspaceJson(doc: WorkspaceDocument = loadOrInit()): String =
        WorkspaceJsonCodec.encode(doc, indentSpaces = 0)

    fun exportPortableJson(doc: WorkspaceDocument = loadOrInit()): String =
        WorkspaceJsonCodec.encode(doc, indentSpaces = 2)

    companion object {
        fun newOutboundId(prefix: String = "ob"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun newGroupId(prefix: String = "grp"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun newSchemeId(prefix: String = "rs"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun newRawConfigId(prefix: String = "raw"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun newRuleId(prefix: String = "rule"): String =
            "${SecretFileIO.sanitizeId(prefix)}_${UUID.randomUUID().toString().replace("-", "").take(10)}"

        fun makeUniqueId(base: String, existing: Set<String>): String {
            var candidate = SecretFileIO.sanitizeId(base)
            var suffix = 2
            while (candidate in existing) {
                candidate = "${SecretFileIO.sanitizeId(base)}-$suffix"
                suffix++
            }
            return candidate
        }
    }
}
