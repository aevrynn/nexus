import Foundation
import SQLite3

/// Swift 6 native SQLite 3 (WAL) unified client database implementing cross-platform Schema v2
/// (`user_version = 2`). Initializes fresh v2 schema directly and fails closed on unsupported versions.
public actor NexusClientDatabase {
    public static let schemaVersion: Int32 = 2
    public static let defaultFileName = "nexus-client.db"

    public nonisolated let dbURL: URL
    public nonisolated let secretVault: WorkspaceSecretVault?
    private let handle = SQLiteHandleBox()

    public init(dbURL: URL, secretVault: WorkspaceSecretVault?) {
        self.dbURL = dbURL
        self.secretVault = secretVault
    }

    public init(dbURL: URL) {
        self.dbURL = dbURL
        self.secretVault = WorkspaceSecretVault.live(
            workspaceID: WorkspaceSecretVault.workspaceID(forDatabaseURL: dbURL)
        )
    }

    public init(
        rootDirectory: URL,
        fileName: String = NexusClientDatabase.defaultFileName,
        secretVault: WorkspaceSecretVault?
    ) {
        let url = rootDirectory.appendingPathComponent(fileName)
        self.dbURL = url
        self.secretVault = secretVault
    }

    public init(
        rootDirectory: URL,
        fileName: String = NexusClientDatabase.defaultFileName
    ) {
        let url = rootDirectory.appendingPathComponent(fileName)
        self.dbURL = url
        self.secretVault = WorkspaceSecretVault.live(
            workspaceID: WorkspaceSecretVault.workspaceID(forDatabaseURL: url)
        )
    }

    public func close() {
        handle.close()
    }

    public func checkpointAndClose() throws {
        if let db = handle.pointer {
            try SQLiteCore.executeRaw(db, sql: "PRAGMA wal_checkpoint(TRUNCATE);")
        }
        handle.close()
    }

    public func schemaUserVersion() throws -> Int32 {
        let db = try ensureOpen()
        return try SQLiteCore.readInt32Pragma(db, sql: "PRAGMA user_version;")
    }

    public func hasWorkspaceData() throws -> Bool {
        let db = try ensureOpen()
        return try SQLiteCore.hasWorkspaceDataLocked(db)
    }

    public func hasTelemetryData() throws -> Bool {
        let db = try ensureOpen()
        return try SQLiteCore.hasTelemetryDataLocked(db)
    }

    public func loadWorkspace() throws -> WorkspaceDocument? {
        guard let loaded = try withReadTransaction({ db in
            try SQLiteCore.loadWorkspaceLocked(db)
        }) else {
            return nil
        }
        // Migrate legacy plaintext credentials and v1 Keychain refs into fresh bound v2 accounts
        // under the cross-handle exclusive vault lock before returning the workspace.
        if let secretVault, secretVault.needsPersistenceMigration(in: loaded) {
            return try migrateLoadedWorkspaceIfNeeded(using: secretVault)
        }
        return loaded
    }

    public func saveWorkspace(_ doc: WorkspaceDocument) throws {
        _ = try saveWorkspaceReturningPersisted(doc)
    }

    internal func saveWorkspaceReturningPersisted(_ doc: WorkspaceDocument) throws -> WorkspaceDocument {
        guard let secretVault else {
            try withTransaction { db in
                try SQLiteCore.writeWorkspaceLocked(db, doc: doc, requireVaulted: false, secretVault: nil)
            }
            return doc
        }
        return try NexusDatabaseVaultLock.withExclusiveLock(forDatabaseURL: dbURL) {
            var stagedAccounts: [String] = []
            var retiredAfterCommit: Set<String> = []
            let committed: WorkspaceDocument
            do {
                committed = try withTransaction { db in
                    let existing = try SQLiteCore.loadWorkspaceLocked(db)
                    let previousAccounts = existing.map { secretVault.referencedAccounts(in: $0) } ?? []
                    let staged = try secretVault.stageSecrets(in: doc)
                    stagedAccounts = staged.stagedAccounts
                    try SQLiteCore.writeWorkspaceLocked(
                        db,
                        doc: staged.document,
                        requireVaulted: true,
                        secretVault: secretVault
                    )
                    retiredAfterCommit = previousAccounts.subtracting(staged.referencedAccounts)
                    return staged.document
                }
            } catch {
                secretVault.deleteAccounts(stagedAccounts)
                throw error
            }
            secretVault.deleteAccounts(retiredAfterCommit)
            return committed
        }
    }

    /// Atomically persists `doc` only when the workspace tables are still empty.
    /// Checks emptiness under the vault lock BEFORE staging Keychain accounts so an existing
    /// workspace is never disturbed.
    public func saveWorkspaceIfEmpty(_ doc: WorkspaceDocument) throws -> WorkspaceDocument {
        guard let secretVault else {
            return try withTransaction { db in
                if let existing = try SQLiteCore.loadWorkspaceLocked(db) {
                    return existing
                }
                try SQLiteCore.writeWorkspaceLocked(db, doc: doc, requireVaulted: false, secretVault: nil)
                return doc
            }
        }
        return try NexusDatabaseVaultLock.withExclusiveLock(forDatabaseURL: dbURL) {
            var stagedAccounts: [String] = []
            var retiredAfterCommit: Set<String> = []
            let committed: WorkspaceDocument
            do {
                committed = try withTransaction { db in
                    if let existing = try SQLiteCore.loadWorkspaceLocked(db) {
                        guard secretVault.needsPersistenceMigration(in: existing) else {
                            return existing
                        }
                        let previousAccounts = secretVault.referencedAccounts(in: existing)
                        let migrated = try secretVault.stageSecrets(in: existing)
                        stagedAccounts = migrated.stagedAccounts
                        try SQLiteCore.writeWorkspaceLocked(
                            db,
                            doc: migrated.document,
                            requireVaulted: true,
                            secretVault: secretVault
                        )
                        retiredAfterCommit = previousAccounts
                            .subtracting(migrated.referencedAccounts)
                        return migrated.document
                    }
                    let staged = try secretVault.stageSecrets(in: doc)
                    stagedAccounts = staged.stagedAccounts
                    try SQLiteCore.writeWorkspaceLocked(
                        db,
                        doc: staged.document,
                        requireVaulted: true,
                        secretVault: secretVault
                    )
                    return staged.document
                }
            } catch {
                secretVault.deleteAccounts(stagedAccounts)
                throw error
            }
            secretVault.deleteAccounts(retiredAfterCommit)
            return committed
        }
    }

    private func migrateLoadedWorkspaceIfNeeded(
        using secretVault: WorkspaceSecretVault
    ) throws -> WorkspaceDocument? {
        try NexusDatabaseVaultLock.withExclusiveLock(forDatabaseURL: dbURL) {
            var stagedAccounts: [String] = []
            var retiredAfterCommit: Set<String> = []
            let committed: WorkspaceDocument?
            do {
                committed = try withTransaction { db in
                    guard let current = try SQLiteCore.loadWorkspaceLocked(db) else {
                        return nil
                    }
                    guard secretVault.needsPersistenceMigration(in: current) else {
                        return current
                    }
                    let previousAccounts = secretVault.referencedAccounts(in: current)
                    let migrated = try secretVault.stageSecrets(in: current)
                    stagedAccounts = migrated.stagedAccounts
                    try SQLiteCore.writeWorkspaceLocked(
                        db,
                        doc: migrated.document,
                        requireVaulted: true,
                        secretVault: secretVault
                    )
                    retiredAfterCommit = previousAccounts
                        .subtracting(migrated.referencedAccounts)
                    return migrated.document
                }
            } catch {
                secretVault.deleteAccounts(stagedAccounts)
                throw error
            }
            secretVault.deleteAccounts(retiredAfterCommit)
            return committed
        }
    }

    /// Fast index-only list from `outbounds` without reading `outbound_payloads`.
    public func listOutboundSummaries(
        subscriptionId: String? = nil,
        kind: WorkspaceOutboundKind? = nil
    ) throws -> [OutboundSummaryRecord] {
        let db = try ensureOpen()
        var clauses: [String] = []
        var bindings: [String] = []
        if let subscriptionId {
            clauses.append("subscription_id = ?")
            bindings.append(subscriptionId)
        }
        if let kind {
            clauses.append("kind = ?")
            bindings.append(kind.rawValue)
        }
        let whereClause = clauses.isEmpty ? "" : " WHERE " + clauses.joined(separator: " AND ")
        let sql = """
        SELECT id, tag, name, subscription_id, kind, protocol, server, port, detour_target, detour_broken, sort_order, pinned, updated_at
        FROM outbounds\(whereClause)
        ORDER BY pinned DESC, sort_order ASC, id ASC;
        """
        let stmt = try SQLiteCore.prepare(db, sql: sql)
        defer { sqlite3_finalize(stmt) }
        for (idx, val) in bindings.enumerated() {
            try SQLiteCore.bindText(stmt, index: Int32(idx + 1), value: val)
        }
        var out: [OutboundSummaryRecord] = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                out.append(OutboundSummaryRecord(
                    id: SQLiteCore.columnText(stmt, index: 0),
                    tag: SQLiteCore.columnText(stmt, index: 1),
                    name: SQLiteCore.columnText(stmt, index: 2),
                    subscriptionId: SQLiteCore.columnText(stmt, index: 3),
                    kind: WorkspaceOutboundKind.fromWire(SQLiteCore.columnText(stmt, index: 4)),
                    protocolName: SQLiteCore.columnText(stmt, index: 5),
                    server: SQLiteCore.columnText(stmt, index: 6),
                    port: Int(sqlite3_column_int(stmt, 7)),
                    detourTarget: SQLiteCore.columnText(stmt, index: 8),
                    detourBroken: sqlite3_column_int(stmt, 9) != 0,
                    sortOrder: Int(sqlite3_column_int(stmt, 10)),
                    pinned: sqlite3_column_int(stmt, 11) != 0,
                    updatedAt: sqlite3_column_int64(stmt, 12)
                ))
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
            }
        }
        return out
    }

    public func loadOutboundPayload(id: String) throws -> WorkspaceOutbound? {
        let db = try ensureOpen()
        let stmt = try SQLiteCore.prepare(db, sql: "SELECT payload_json FROM outbound_payloads WHERE outbound_id = ?;")
        defer { sqlite3_finalize(stmt) }
        try SQLiteCore.bindText(stmt, index: 1, value: id)
        let rc = sqlite3_step(stmt)
        if rc == SQLITE_ROW {
            return try SQLiteCore.decodeJSON(WorkspaceOutbound.self, from: SQLiteCore.columnText(stmt, index: 0))
        }
        if rc == SQLITE_DONE { return nil }
        throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
    }

    public func deleteOutbound(id: String) throws {
        try NexusDatabaseVaultLock.withExclusiveLock(forDatabaseURL: dbURL) {
            let retiredAccounts: Set<String> = try withTransaction { db in
                var toRetire: Set<String> = []
                if let secretVault {
                    let selStmt = try SQLiteCore.prepare(
                        db,
                        sql: "SELECT payload_json FROM outbound_payloads WHERE outbound_id = ?;"
                    )
                    defer { sqlite3_finalize(selStmt) }
                    try SQLiteCore.bindText(selStmt, index: 1, value: id)
                    let rc = sqlite3_step(selStmt)
                    if rc == SQLITE_ROW {
                        let existing = try SQLiteCore.decodeJSON(
                            WorkspaceOutbound.self,
                            from: SQLiteCore.columnText(selStmt, index: 0)
                        )
                        toRetire = secretVault.referencedAccounts(in: existing)
                    } else if rc != SQLITE_DONE {
                        throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
                    }
                }
                let delStmt = try SQLiteCore.prepare(db, sql: "DELETE FROM outbounds WHERE id = ?;")
                defer { sqlite3_finalize(delStmt) }
                try SQLiteCore.bindText(delStmt, index: 1, value: id)
                try SQLiteCore.stepDone(db, stmt: delStmt)
                return toRetire
            }
            secretVault?.deleteAccounts(retiredAccounts)
        }
    }

    internal func ensureOpen() throws -> OpaquePointer {
        if let ptr = handle.pointer { return ptr }
        let parent = dbURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        SQLiteCore.preCreateRestrictedFile0600(at: dbURL)

        var rawPtr: OpaquePointer?
        let flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX
        let rc = sqlite3_open_v2(dbURL.path, &rawPtr, flags, nil)
        guard rc == SQLITE_OK, let ptr = rawPtr else {
            let msg = SQLiteCore.lastErrorMessage(rawPtr)
            if let rawPtr { sqlite3_close_v2(rawPtr) }
            throw NexusDatabaseError.sqlite(code: rc, message: msg)
        }
        handle.pointer = ptr
        do {
            try SQLiteCore.executeRaw(ptr, sql: SQLiteSchemaV2.pragmasSQL)
            let currentVersion = try SQLiteCore.readInt32Pragma(ptr, sql: "PRAGMA user_version;")
            if currentVersion == 0 {
                try SQLiteCore.executeRaw(ptr, sql: "BEGIN IMMEDIATE;")
                do {
                    let recheckedVersion = try SQLiteCore.readInt32Pragma(ptr, sql: "PRAGMA user_version;")
                    if recheckedVersion == 0 {
                        let existingObjects = try SQLiteCore.readInt64Scalar(
                            ptr,
                            sql: "SELECT COUNT(*) FROM sqlite_master WHERE substr(name, 1, 7) != 'sqlite_';"
                        )
                        guard existingObjects == 0 else {
                            throw NexusDatabaseError.corruptSchema(
                                "user_version=0 database already contains \(existingObjects) schema object(s)"
                            )
                        }
                        try SQLiteCore.executeRaw(ptr, sql: SQLiteSchemaV2.freshInstallSQL)
                        try SQLiteCore.executeRaw(ptr, sql: "COMMIT;")
                    } else if recheckedVersion != Self.schemaVersion {
                        throw NexusDatabaseError.unsupportedSchemaVersion(recheckedVersion)
                    } else {
                        try SQLiteCore.executeRaw(ptr, sql: "COMMIT;")
                    }
                } catch {
                    _ = sqlite3_exec(ptr, "ROLLBACK;", nil, nil, nil)
                    throw error
                }
                try Self.verifyV2SchemaTables(ptr)
            } else if currentVersion != Self.schemaVersion {
                throw NexusDatabaseError.unsupportedSchemaVersion(currentVersion)
            } else {
                try Self.verifyV2SchemaTables(ptr)
            }
            SQLiteCore.enforceFilePermissions0600(at: dbURL)
        } catch {
            handle.close()
            throw error
        }
        return ptr
    }

    private static func verifyV2SchemaTables(_ db: OpaquePointer) throws {
        let stmt = try SQLiteCore.prepare(db, sql: "SELECT name FROM sqlite_master WHERE type = 'table';")
        defer { sqlite3_finalize(stmt) }
        var existing: Set<String> = []
        while true {
            let rc = sqlite3_step(stmt)
            if rc == SQLITE_ROW {
                existing.insert(SQLiteCore.columnText(stmt, index: 0))
            } else if rc == SQLITE_DONE {
                break
            } else {
                throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
            }
        }
        let missing = SQLiteSchemaV2.requiredTables.filter { !existing.contains($0) }
        if !missing.isEmpty {
            throw NexusDatabaseError.corruptSchema("missing v2 tables: \(missing.joined(separator: ", "))")
        }
        for spec in SQLiteSchemaV2.requiredColumnsByTable {
            let colStmt = try SQLiteCore.prepare(db, sql: "PRAGMA table_info(\(spec.table));")
            defer { sqlite3_finalize(colStmt) }
            var actualCols: Set<String> = []
            while true {
                let rc = sqlite3_step(colStmt)
                if rc == SQLITE_ROW {
                    actualCols.insert(SQLiteCore.columnText(colStmt, index: 1).lowercased())
                } else if rc == SQLITE_DONE {
                    break
                } else {
                    throw NexusDatabaseError.sqlite(code: rc, message: SQLiteCore.lastErrorMessage(db))
                }
            }
            let missingCols = spec.columns.filter { !actualCols.contains($0) }
            if !missingCols.isEmpty {
                throw NexusDatabaseError.corruptSchema(
                    "table '\(spec.table)' missing column(s): \(missingCols.joined(separator: ", "))"
                )
            }
        }
    }

    internal func withReadTransaction<T>(_ body: (OpaquePointer) throws -> T) throws -> T {
        let db = try ensureOpen()
        try SQLiteCore.executeRaw(db, sql: "BEGIN DEFERRED;")
        do {
            let result = try body(db)
            try SQLiteCore.executeRaw(db, sql: "COMMIT;")
            return result
        } catch {
            _ = sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw error
        }
    }

    internal func withTransaction<T>(abortIfCancelled: Bool = false, _ body: (OpaquePointer) throws -> T) throws -> T {
        if abortIfCancelled && Task.isCancelled {
            throw CancellationError()
        }
        let db = try ensureOpen()
        try SQLiteCore.executeRaw(db, sql: "BEGIN IMMEDIATE;")
        do {
            let result = try body(db)
            if abortIfCancelled && Task.isCancelled {
                throw CancellationError()
            }
            try SQLiteCore.executeRaw(db, sql: "COMMIT;")
            SQLiteCore.enforceFilePermissions0600(at: dbURL)
            return result
        } catch {
            _ = sqlite3_exec(db, "ROLLBACK;", nil, nil, nil)
            throw error
        }
    }
}
