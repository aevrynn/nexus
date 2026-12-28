import Foundation
import SQLite3
import XCTest
@testable import NexusCoreBridge

private actor RawSelectionRecorder {
    var pairs: [(String, String)] = []
    func record(_ groupTag: String, _ memberTag: String) { pairs.append((groupTag, memberTag)) }
    func snapshot() -> [(String, String)] { pairs }
}

final class NexusClientDatabaseTests: XCTestCase {
    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-sqlite-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testSchemaV2VerticalSplitAndLosslessWorkspaceRoundTrip() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let backing = InMemorySecretBacking()
        let vault = WorkspaceSecretVault(backing: backing)
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: vault)
        let version = try await db.schemaUserVersion()
        XCTAssertEqual(version, NexusClientDatabase.schemaVersion)
        XCTAssertEqual(version, 2)
        let hasDataInitially = try await db.hasWorkspaceData()
        XCTAssertFalse(hasDataInitially)
        let emptyLoad = try await db.loadWorkspace()
        XCTAssertNil(emptyLoad)

        let attrs = try FileManager.default.attributesOfItem(atPath: db.dbURL.path)
        XCTAssertEqual((attrs[.posixPermissions] as? NSNumber)?.intValue, 0o600)

        let obVless = WorkspaceOutbound(
            id: "ob_jp_1",
            name: "Tokyo-VLESS",
            subscriptionId: "sub_jp",
            kind: .protocol,
            node: WorkspaceNodeConfig(
                protocolName: "vless",
                server: "jp.example.com",
                port: 443,
                password: "secret-uuid",
                flow: "xtls-rprx-vision",
                tls: WorkspaceTlsConfig(enabled: true, sni: "jp.example.com", realityPublicKey: "pbk1", realityShortId: "aa11"),
                transport: WorkspaceTransportConfig(type: "websocket", path: "/ws")
            ),
            pinned: true,
            sortOrder: 0
        )
        let obExit = WorkspaceOutbound(
            id: "ob_us_exit",
            name: "US-Exit",
            kind: .protocol,
            node: WorkspaceNodeConfig(protocolName: "trojan", server: "us.example.com", port: 443, password: "pw"),
            detourTarget: "ob_jp_1",
            sortOrder: 1
        )
        let grpProxy = WorkspaceGroup.canonicalProxy(selectedTarget: "ob_jp_1")
        let grpAuto = WorkspaceGroup(
            id: "grp_auto_jp",
            name: "Auto-JP",
            mode: "url-test",
            staticMembers: ["ob_jp_1"],
            filters: [WorkspaceGroupFilter(subscriptionId: "sub_jp", includeRegex: "Tokyo")],
            probe: WorkspaceGroupProbe(toleranceMs: 40),
            interruptExistConnections: true
        )
        let doc = WorkspaceDocument(
            schemaVersion: 2,
            revision: 7,
            updatedAtMs: 1_700_000_007_000,
            activeConfigMode: "workspace",
            activeRoutingSchemeId: "rs_default",
            outbounds: [obVless, obExit],
            groups: [grpProxy, grpAuto],
            subscriptions: [
                WorkspaceSubscriptionItem(
                    id: "sub_jp",
                    name: "Japan Feed",
                    kind: .nodeList,
                    defaultDetourTarget: "ob_jp_1",
                    url: "https://sub.example.com/jp",
                    moreUrls: ["https://mirror.example.com/jp"],
                    requestHeaders: ["X-Client": "Nexus-Apple"],
                    usage: WorkspaceSubscriptionUsage(
                        uploadBytes: 1024,
                        downloadBytes: 4096,
                        totalBytes: 1_073_741_824,
                        expireUnixSec: 1_900_000_000,
                        profileTitle: "JP Plan"
                    ),
                    updatedAtMs: 1_700_000_001_000
                ),
            ],
            routingSchemes: WorkspaceDocument.defaultRoutingSchemes(),
            dns: WorkspaceDnsConfig(
                mode: "simple",
                simple: WorkspaceSimpleDnsConfig(
                    remoteDetourTarget: "grp_proxy",
                    fakeIpEnabled: true,
                    hosts: ["corp.lan": "10.0.1.9"]
                )
            ),
            ruleSets: [
                WorkspaceRuleSetAsset(tag: "cn-ip", sourceType: "local", format: "nxmm", path: "/var/lib/nexus/cn.nxmm"),
            ],
            rawConfigs: [
                WorkspaceRawConfig(id: "raw_1", name: "Raw-1", kdl: "workers 1\n"),
            ]
        )

        try await db.saveWorkspace(doc)
        let loadedOpt = try await db.loadWorkspace()
        let loaded = try XCTUnwrap(loadedOpt)
        XCTAssertEqual(try vault.resolveSecrets(in: loaded), doc)

        // Vertical split: fast index-only outbound summaries without touching outbound_payloads.
        let allSummaries = try await db.listOutboundSummaries()
        XCTAssertEqual(allSummaries.map(\.id), ["ob_jp_1", "ob_us_exit"])
        XCTAssertEqual(allSummaries[0].protocolName, "vless")
        XCTAssertEqual(allSummaries[0].server, "jp.example.com")
        XCTAssertEqual(allSummaries[0].port, 443)
        XCTAssertTrue(allSummaries[0].pinned)
        XCTAssertEqual(allSummaries[1].detourTarget, "ob_jp_1")

        let subSummaries = try await db.listOutboundSummaries(subscriptionId: "sub_jp")
        XCTAssertEqual(subSummaries.map(\.id), ["ob_jp_1"])

        let payloadBeforeOpt = try await db.loadOutboundPayload(id: "ob_jp_1")
        let payloadBefore = try XCTUnwrap(payloadBeforeOpt)
        XCTAssertEqual(try vault.resolveSecrets(in: payloadBefore), obVless)

        // Group hot-selection update without rewriting full workspace confirms row update (and returns false if absent).
        let updatedKnown = try await db.updateGroupSelectedTarget(groupIdOrTag: "grp_proxy", selectedTarget: "ob_us_exit")
        XCTAssertTrue(updatedKnown)
        let updatedMissing = try await db.updateGroupSelectedTarget(groupIdOrTag: "grp_nonexistent", selectedTarget: "ob_us_exit")
        XCTAssertFalse(updatedMissing)
        let afterSelect = try await db.loadWorkspace()
        XCTAssertEqual(afterSelect?.canonicalProxyGroup?.selectedTarget, "ob_us_exit")

        // Raw-config group selection persists under raw_configs.id without overwriting managed "proxy" group, and restores cleanly.
        let updatedRaw = try await db.updateRawConfigGroupSelection(rawConfigId: "raw_1", groupTag: "raw_proxy", memberTag: "hk-1")
        XCTAssertTrue(updatedRaw)
        let updatedCollidingRaw = try await db.updateRawConfigGroupSelection(rawConfigId: "raw_1", groupTag: "proxy", memberTag: "raw-us-2")
        XCTAssertTrue(updatedCollidingRaw)
        let updatedMissingRaw = try await db.updateRawConfigGroupSelection(rawConfigId: "raw_missing", groupTag: "raw_proxy", memberTag: "hk-1")
        XCTAssertFalse(updatedMissingRaw)
        let wsStore = WorkspaceStore(rootDirectory: dir, database: db)
        let loadedRawSelections = try await wsStore.loadRawConfigGroupSelections(rawConfigId: "raw_1")
        XCTAssertEqual(loadedRawSelections, ["proxy": "raw-us-2", "raw_proxy": "hk-1"])
        let managedAfterRaw = try await db.loadWorkspace()
        XCTAssertEqual(managedAfterRaw?.canonicalProxyGroup?.selectedTarget, "ob_us_exit")
        let recorder = RawSelectionRecorder()
        let restoredCount = await WorkspaceComposerBridge.restoreRawConfigSelections(
            rawConfigId: "raw_1",
            database: db
        ) { groupTag, memberTag in
            await recorder.record(groupTag, memberTag)
            return true
        }
        XCTAssertEqual(restoredCount, 2)
        let recordedPairs = await recorder.snapshot()
        XCTAssertEqual(recordedPairs.map(\.0), ["proxy", "raw_proxy"])
        XCTAssertEqual(recordedPairs.map(\.1), ["raw-us-2", "hk-1"])

        // Deleting an outbound cascades cleanly to outbound_payloads via ON DELETE CASCADE.
        try await db.deleteOutbound(id: "ob_jp_1")
        let payloadAfter = try await db.loadOutboundPayload(id: "ob_jp_1")
        XCTAssertNil(payloadAfter)

        try await db.shrinkMemory()
        await db.close()
    }

    func testNodeTelemetryTrafficLedgerHostKVAndDaemonPersistence() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let db = NexusClientDatabase(rootDirectory: dir)

        try await db.upsertNodeTelemetry(
            NodeTelemetryRecord(outboundId: "ob_1", latencyMs: 38, ewmaMs: 41, statusCode: 204, state: "up", testedAt: 1000)
        )
        try await db.upsertNodeTelemetry(
            NodeTelemetryRecord(outboundId: "ob_1", latencyMs: 29, ewmaMs: 35, statusCode: 204, state: "up", testedAt: 2000)
        )
        let nodes = try await db.listNodeTelemetry()
        XCTAssertEqual(nodes.count, 1)
        XCTAssertEqual(nodes[0].outboundId, "ob_1")
        XCTAssertEqual(nodes[0].latencyMs, 29)
        XCTAssertEqual(nodes[0].ewmaMs, 35)
        XCTAssertEqual(nodes[0].statusCode, 204)
        XCTAssertEqual(nodes[0].state, "up")

        try await db.recordTrafficDelta(bucketHour: 100, outboundId: "ob_1", uploadBytes: 1000, downloadBytes: 5000)
        try await db.recordTrafficDelta(bucketHour: 100, outboundId: "ob_1", uploadBytes: 500, downloadBytes: 2500)
        try await db.recordTrafficDelta(bucketHour: 101, outboundId: "ob_1", uploadBytes: 200, downloadBytes: 800)
        try await db.recordTrafficDelta(bucketHour: 101, outboundId: "ob_2", uploadBytes: 10, downloadBytes: 20)

        let since100 = try await db.queryTrafficLedger(sinceHour: 100, outboundId: "ob_1")
        XCTAssertEqual(since100.count, 2)
        XCTAssertEqual(since100[0], TrafficLedgerRecord(bucketHour: 100, outboundId: "ob_1", uploadBytes: 1500, downloadBytes: 7500))
        XCTAssertEqual(since100[1], TrafficLedgerRecord(bucketHour: 101, outboundId: "ob_1", uploadBytes: 200, downloadBytes: 800))

        let since101All = try await db.queryTrafficLedger(sinceHour: 101)
        XCTAssertEqual(since101All.count, 2)

        let telSnap = try await db.loadTelemetry()
        XCTAssertEqual(telSnap.outbounds["ob_1"]?.latencyMs, 29)
        XCTAssertEqual(telSnap.outbounds["ob_1"]?.uploadBytes, 1700)
        XCTAssertEqual(telSnap.outbounds["ob_1"]?.downloadBytes, 8300)

        let telStore = TelemetryStore(rootDirectory: dir, database: db)
        _ = try await telStore.updateLatency(outboundId: "ob_1", latencyMs: 18, nowMs: 3000)
        let preservedNodes = try await db.listNodeTelemetry()
        XCTAssertEqual(preservedNodes.first?.latencyMs, 18)
        XCTAssertEqual(preservedNodes.first?.testedAt, 3000)
        XCTAssertEqual(preservedNodes.first?.ewmaMs, 35)

        let missingKV = try await db.getHostKV("custom_key")
        XCTAssertNil(missingKV)
        try await db.setHostKV("custom_key", value: "{\"ok\":true}")
        let presentKV = try await db.getHostKV("custom_key")
        XCTAssertEqual(presentKV, "{\"ok\":true}")
        try await db.deleteHostKV("custom_key")
        let deletedKV = try await db.getHostKV("custom_key")
        XCTAssertNil(deletedKV)

        let defaultMode = await PrivilegedDaemonController.loadSavedElevationMode(from: db)
        XCTAssertEqual(defaultMode, .persistentDaemon)
        try await PrivilegedDaemonController.saveElevationMode(.sessionOnly, to: db)
        let loadedMode = await PrivilegedDaemonController.loadSavedElevationMode(from: db)
        XCTAssertEqual(loadedMode, .sessionOnly)

        try await db.shrinkMemory()
    }

    func testWorkspaceHostTelemetryStoresAndForwardSchemaGuard() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        let storeBacking = InMemorySecretBacking()
        let storeVault = WorkspaceSecretVault(backing: storeBacking)
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: storeVault)
        let wsStore = WorkspaceStore(rootDirectory: dir, database: db)
        let hostStore = HostConfigStore(rootDirectory: dir, database: db)
        let telStore = TelemetryStore(rootDirectory: dir, database: db)

        let initialWS = try await wsStore.loadOrInit()
        XCTAssertEqual(initialWS.schemaVersion, 2)
        XCTAssertEqual(initialWS.revision, 1)
        XCTAssertEqual(initialWS.canonicalProxyGroup?.tag, "proxy")

        var updatedWS = initialWS
        updatedWS.outbounds = [
            WorkspaceOutbound(
                id: "ob_hk",
                name: "HK Trojan",
                kind: .protocol,
                node: WorkspaceNodeConfig(protocolName: "trojan", server: "hk.example.com", port: 443, password: "pw")
            ),
        ]
        let savedWS = try await wsStore.save(updatedWS)
        XCTAssertEqual(savedWS.revision, 2)

        let customHost = AppleHostConfig(
            platform: .desktopMacOS,
            logLevel: "debug",
            workers: 20,
            workersSpec: "max-2",
            workersMax: 12,
            controlHttpListen: "127.0.0.1:9191",
            autoDetectInterface: true,
            findProcess: true
        )
        _ = try await hostStore.save(customHost)

        let customTel = TelemetryDocument(
            outboundMode: "global",
            unreadUnexpectedCrash: true,
            lastCrashTimestampMs: 9999,
            lastCrashReason: "oom",
            outbounds: ["ob_hk": OutboundTelemetryEntry(latencyMs: 55, lastTestedMs: 8888, uploadBytes: 300, downloadBytes: 900)]
        )
        _ = try await telStore.save(customTel)
        try await db.checkpointAndClose()

        let reopenedDB = NexusClientDatabase(rootDirectory: dir, secretVault: storeVault)
        let reloadedWS = try await WorkspaceStore(rootDirectory: dir, database: reopenedDB).loadOrInit()
        XCTAssertEqual(reloadedWS.revision, 2)
        XCTAssertEqual(reloadedWS.outbounds.map(\.id), ["ob_hk"])

        let reloadedHost = try await HostConfigStore(rootDirectory: dir, database: reopenedDB).loadOrInit()
        XCTAssertEqual(reloadedHost.logLevel, "debug")
        XCTAssertEqual(reloadedHost.workers, 20)
        XCTAssertTrue(reloadedHost.autoDetectInterface)
        XCTAssertTrue(reloadedHost.findProcess)
        XCTAssertEqual(reloadedHost.maxEmittedOutbounds, AppleHostConfig.defaultMacOSMaxEmittedOutbounds)

        let reloadedTel = await TelemetryStore(rootDirectory: dir, database: reopenedDB).load()
        XCTAssertEqual(reloadedTel.outboundMode, "global")
        XCTAssertTrue(reloadedTel.unreadUnexpectedCrash)
        XCTAssertEqual(reloadedTel.outbounds["ob_hk"]?.latencyMs, 55)

        // Unsupported schema versions (both v1 and > 2) must fail closed with unsupportedSchemaVersion.
        for badVersion in [Int32(1), Int32(3)] {
            let badURL = dir.appendingPathComponent("unsupported-v\(badVersion).db")
            try Self.createDatabaseWithUserVersion(at: badURL, version: badVersion)
            do {
                _ = try await NexusClientDatabase(dbURL: badURL).loadWorkspace()
                XCTFail("Expected unsupportedSchemaVersion(\(badVersion))")
            } catch let err as NexusDatabaseError {
                XCTAssertEqual(err, .unsupportedSchemaVersion(badVersion))
            }
        }
    }

    func testUserVersionZeroWithPreexistingTablesIncompleteV2AndStorageGuard() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }

        // P3A-M2: user_version == 0 with existing tables must fail closed without stamping v2.
        let partialV0URL = dir.appendingPathComponent("partial-v0.db")
        try Self.executeRawSQLite(at: partialV0URL, sql: "CREATE TABLE legacy_profiles(id TEXT PRIMARY KEY); PRAGMA user_version = 0;")
        do {
            _ = try await NexusClientDatabase(dbURL: partialV0URL).loadWorkspace()
            XCTFail("Expected corruptSchema for non-empty user_version=0 DB")
        } catch let err as NexusDatabaseError {
            guard case .corruptSchema = err else {
                return XCTFail("Expected corruptSchema, got \(err)")
            }
        }
        XCTAssertEqual(try Self.readRawUserVersion(at: partialV0URL), 0)

        // P3A-M2: user_version == 2 missing required tables must fail closed.
        let incompleteV2URL = dir.appendingPathComponent("incomplete-v2.db")
        try Self.executeRawSQLite(at: incompleteV2URL, sql: "CREATE TABLE workspace_meta(key TEXT PRIMARY KEY, value_json TEXT NOT NULL); PRAGMA user_version = 2;")
        do {
            _ = try await NexusClientDatabase(dbURL: incompleteV2URL).loadWorkspace()
            XCTFail("Expected corruptSchema for incomplete v2 DB")
        } catch let err as NexusDatabaseError {
            guard case .corruptSchema = err else {
                return XCTFail("Expected corruptSchema, got \(err)")
            }
        }

        // P3A-M2 + R2-M6: user_version == 0 with table matching unescaped LIKE 'sqlite_%' fails closed!
        let underscoreV0URL = dir.appendingPathComponent("underscore-v0.db")
        try Self.executeRawSQLite(at: underscoreV0URL, sql: "CREATE TABLE sqliteXlegacy(id TEXT PRIMARY KEY); PRAGMA user_version = 0;")
        do {
            _ = try await NexusClientDatabase(dbURL: underscoreV0URL).loadWorkspace()
            XCTFail("Expected corruptSchema for user_version=0 DB containing sqliteXlegacy")
        } catch let err as NexusDatabaseError {
            guard case .corruptSchema = err else {
                return XCTFail("Expected corruptSchema, got \(err)")
            }
        }
        XCTAssertEqual(try Self.readRawUserVersion(at: underscoreV0URL), 0)

        // R2-M1: user_version == 2 with all 10 tables present but missing a required column must fail closed!
        let missingColDir = dir.appendingPathComponent("missing-col", isDirectory: true)
        try FileManager.default.createDirectory(at: missingColDir, withIntermediateDirectories: true)
        let seedDB = NexusClientDatabase(rootDirectory: missingColDir)
        _ = try await seedDB.hasWorkspaceData()
        try await seedDB.checkpointAndClose()
        try Self.executeRawSQLite(
            at: seedDB.dbURL,
            sql: "PRAGMA foreign_keys = OFF; DROP TABLE outbounds; CREATE TABLE outbounds(id TEXT PRIMARY KEY, tag TEXT NOT NULL);"
        )
        do {
            _ = try await NexusClientDatabase(dbURL: seedDB.dbURL).loadWorkspace()
            XCTFail("Expected corruptSchema for v2 DB missing required column")
        } catch let err as NexusDatabaseError {
            guard case .corruptSchema(let detail) = err else {
                return XCTFail("Expected corruptSchema, got \(err)")
            }
            XCTAssertTrue(detail.contains("missing column"))
        }
        let blockedMissingCol = await ClientStorageGuard.loadOrBlock(
            rootDirectory: missingColDir,
            database: NexusClientDatabase(dbURL: seedDB.dbURL),
            defaultPlatform: .desktopMacOS
        )
        XCTAssertTrue(blockedMissingCol.isBlocked)

        // P3A-M9: ClientStorageGuard must surface DB errors explicitly instead of swallowing via try?.
        let v1URL = dir.appendingPathComponent("v1-blocked.db")
        try Self.createDatabaseWithUserVersion(at: v1URL, version: 1)
        let blockedV1 = await ClientStorageGuard.loadOrBlock(
            rootDirectory: dir,
            database: NexusClientDatabase(dbURL: v1URL),
            defaultPlatform: .desktopMacOS
        )
        XCTAssertTrue(blockedV1.isBlocked)
        XCTAssertTrue(blockedV1.storageErrorMessage?.contains("v1") == true)

        let blockedPartial = await ClientStorageGuard.loadOrBlock(
            rootDirectory: dir,
            database: NexusClientDatabase(dbURL: partialV0URL),
            defaultPlatform: .desktopMacOS
        )
        XCTAssertTrue(blockedPartial.isBlocked)
        XCTAssertNotNil(blockedPartial.storageErrorMessage)

        let freshDir = dir.appendingPathComponent("fresh-ok", isDirectory: true)
        try FileManager.default.createDirectory(at: freshDir, withIntermediateDirectories: true)
        let ready = await ClientStorageGuard.loadOrBlock(
            rootDirectory: freshDir,
            database: NexusClientDatabase(rootDirectory: freshDir),
            defaultPlatform: .desktopMacOS
        )
        XCTAssertFalse(ready.isBlocked)
        XCTAssertNil(ready.storageErrorMessage)

        // F1-M1: HostConfigStore.save normalizes mtu=0, rejects invalid mtu before DB write, and startup migrates legacy mtu=0.
        let mtuDB = NexusClientDatabase(rootDirectory: freshDir)
        let mtuStore = HostConfigStore(rootDirectory: freshDir, database: mtuDB)
        var zeroInbound = AppleHostInboundConfig(tag: "tun-in", type: "tun", mtu: 1400)
        zeroInbound.mtu = 0
        let savedZero = try await mtuStore.save(AppleHostConfig(platform: .desktopMacOS, inbounds: [zeroInbound]))
        XCTAssertEqual(savedZero.inbounds.first?.mtu, 1500)
        let afterZero = await ClientStorageGuard.loadOrBlock(
            rootDirectory: freshDir, database: mtuDB, defaultPlatform: .desktopMacOS
        )
        XCTAssertFalse(afterZero.isBlocked)
        var badInbound = AppleHostInboundConfig(tag: "tun-in", type: "tun", mtu: 1400)
        badInbound.mtu = 67
        do {
            _ = try await mtuStore.save(AppleHostConfig(platform: .desktopMacOS, inbounds: [badInbound]))
            XCTFail("Expected invalid MTU save to throw")
        } catch {}
        // Simulate legacy stored mtu=0 written by older client; ClientStorageGuard must migrate, not lock out.
        try await mtuDB.setHostKV(
            HostConfigStore.hostKVKey,
            value: #"{"schema_version":2,"platform":"desktop-macos","inbounds":[{"tag":"tun-in","type":"tun","mtu":0}]}"#
        )
        let afterLegacy = await ClientStorageGuard.loadOrBlock(
            rootDirectory: freshDir, database: mtuDB, defaultPlatform: .desktopMacOS
        )
        if case .ready(let snap) = afterLegacy {
            XCTAssertEqual(snap.hostConfig.inbounds.first?.mtu, 1500)
        } else {
            XCTFail("Expected legacy mtu=0 to migrate cleanly, got \(afterLegacy)")
        }
    }

    private static func createDatabaseWithUserVersion(at url: URL, version: Int32) throws {
        try executeRawSQLite(at: url, sql: "PRAGMA user_version = \(version);")
    }

    private static func executeRawSQLite(at url: URL, sql: String) throws {
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(url.path, &rawDB, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nil), SQLITE_OK)
        let opened = try XCTUnwrap(rawDB)
        defer { sqlite3_close_v2(opened) }
        XCTAssertEqual(sqlite3_exec(opened, sql, nil, nil, nil), SQLITE_OK)
    }

    private static func readRawUserVersion(at url: URL) throws -> Int32 {
        var rawDB: OpaquePointer?
        XCTAssertEqual(sqlite3_open_v2(url.path, &rawDB, SQLITE_OPEN_READONLY, nil), SQLITE_OK)
        let opened = try XCTUnwrap(rawDB)
        defer { sqlite3_close_v2(opened) }
        var stmt: OpaquePointer?
        XCTAssertEqual(sqlite3_prepare_v2(opened, "PRAGMA user_version;", -1, &stmt, nil), SQLITE_OK)
        defer { sqlite3_finalize(stmt) }
        XCTAssertEqual(sqlite3_step(stmt), SQLITE_ROW)
        return sqlite3_column_int(stmt, 0)
    }
}
