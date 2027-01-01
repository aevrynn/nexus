import Foundation

/// Wire-compatible JSON Codable implementation for `WorkspaceNodeExtraConfig`,
/// matching Core's `src/provider/workspace_types.cppm::WorkspaceNodeExtra` defaults exactly.
extension WorkspaceNodeExtraConfig: Codable {
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.hy2Ports = try c.decodeIfPresent(String.self, forKey: .hy2Ports) ?? ""
        self.hy2HopIntervalMs = try c.decodeIfPresent(Int.self, forKey: .hy2HopIntervalMs) ?? 0
        self.hy2UpMbps = try c.decodeIfPresent(Int.self, forKey: .hy2UpMbps) ?? 0
        self.hy2DownMbps = try c.decodeIfPresent(Int.self, forKey: .hy2DownMbps) ?? 0
        self.hy2SalamanderPassword = try c.decodeIfPresent(String.self, forKey: .hy2SalamanderPassword) ?? ""
        self.tuicCongestionControl = try c.decodeIfPresent(String.self, forKey: .tuicCongestionControl) ?? ""
        self.tuicUdpOverStream = try c.decodeIfPresent(Bool.self, forKey: .tuicUdpOverStream) ?? false
        self.wgPeerPublicKey = try c.decodeIfPresent(String.self, forKey: .wgPeerPublicKey) ?? ""
        self.wgPresharedKey = try c.decodeIfPresent(String.self, forKey: .wgPresharedKey) ?? ""
        self.wgLocalAddresses = try c.decodeIfPresent([String].self, forKey: .wgLocalAddresses) ?? []
        self.wgReserved = try c.decodeIfPresent(String.self, forKey: .wgReserved) ?? ""
        self.wgMtu = try c.decodeIfPresent(Int.self, forKey: .wgMtu) ?? 1420
        self.wgKeepaliveS = try c.decodeIfPresent(Int.self, forKey: .wgKeepaliveS) ?? 0
        self.wgListenPort = try c.decodeIfPresent(Int.self, forKey: .wgListenPort) ?? 0
        self.wgPeers = try c.decodeIfPresent([WorkspaceWireGuardPeer].self, forKey: .wgPeers) ?? []
        self.masqueMode = try c.decodeIfPresent(String.self, forKey: .masqueMode) ?? ""
        self.masqueAuthority = try c.decodeIfPresent(String.self, forKey: .masqueAuthority) ?? ""
        self.masquePath = try c.decodeIfPresent(String.self, forKey: .masquePath) ?? ""
        self.masqueLocalAddresses = try c.decodeIfPresent([String].self, forKey: .masqueLocalAddresses) ?? []
        self.masqueVersion = try c.decodeIfPresent(Int.self, forKey: .masqueVersion) ?? 3
        self.masqueDisableVersionFallback = try c.decodeIfPresent(Bool.self, forKey: .masqueDisableVersionFallback) ?? false
        self.masqueAdvertiseRoutes = try c.decodeIfPresent([String].self, forKey: .masqueAdvertiseRoutes) ?? []
        self.masqueRemotePublicKey = try c.decodeIfPresent(String.self, forKey: .masqueRemotePublicKey) ?? ""
        self.masqueMtu = try c.decodeIfPresent(Int.self, forKey: .masqueMtu) ?? 0
        self.naiveProtocol = try c.decodeIfPresent(String.self, forKey: .naiveProtocol) ?? ""
        self.snellVersion = try c.decodeIfPresent(Int.self, forKey: .snellVersion) ?? 4
        self.snellMode = try c.decodeIfPresent(String.self, forKey: .snellMode) ?? ""
        self.snellObfs = try c.decodeIfPresent(String.self, forKey: .snellObfs) ?? ""
        self.snellObfsHost = try c.decodeIfPresent(String.self, forKey: .snellObfsHost) ?? ""
        self.snellObfsUri = try c.decodeIfPresent(String.self, forKey: .snellObfsUri) ?? ""
        self.snellUserKey = try c.decodeIfPresent(String.self, forKey: .snellUserKey) ?? ""
        self.snellReuse = try c.decodeIfPresent(Bool.self, forKey: .snellReuse) ?? false
        self.snellUdp = try c.decodeIfPresent(Bool.self, forKey: .snellUdp) ?? true
        self.sshHostKeySha256 = try c.decodeIfPresent([String].self, forKey: .sshHostKeySha256) ?? []
        self.sshPrivateKeyPassphrase = try c.decodeIfPresent(String.self, forKey: .sshPrivateKeyPassphrase) ?? ""
        self.sshClientVersion = try c.decodeIfPresent(String.self, forKey: .sshClientVersion) ?? ""
        self.shadowtlsStrictTls13 = try c.decodeIfPresent(Bool.self, forKey: .shadowtlsStrictTls13) ?? true
        self.endpointSystem = try c.decodeIfPresent(Bool.self, forKey: .endpointSystem) ?? false
        self.endpointInterfaceName = try c.decodeIfPresent(String.self, forKey: .endpointInterfaceName) ?? ""
        self.endpointOnDemand = try c.decodeIfPresent(Bool.self, forKey: .endpointOnDemand) ?? false
        self.l3IdleTimeoutS = try c.decodeIfPresent(Int.self, forKey: .l3IdleTimeoutS) ?? 0
        self.tsControlUrl = try c.decodeIfPresent(String.self, forKey: .tsControlUrl) ?? ""
        self.tsAuthKey = try c.decodeIfPresent(String.self, forKey: .tsAuthKey) ?? ""
        self.tsStateDir = try c.decodeIfPresent(String.self, forKey: .tsStateDir) ?? ""
        self.nbControlUrl = try c.decodeIfPresent(String.self, forKey: .nbControlUrl) ?? ""
        self.nbSetupKey = try c.decodeIfPresent(String.self, forKey: .nbSetupKey) ?? ""
        self.nbStateDir = try c.decodeIfPresent(String.self, forKey: .nbStateDir) ?? ""
        self.nbHostname = try c.decodeIfPresent(String.self, forKey: .nbHostname) ?? ""
        self.nbExitNode = try c.decodeIfPresent(String.self, forKey: .nbExitNode) ?? ""
        self.nbRelayDetour = try c.decodeIfPresent(String.self, forKey: .nbRelayDetour) ?? ""
        self.tsHostname = try c.decodeIfPresent(String.self, forKey: .tsHostname) ?? ""
        self.tsEphemeral = try c.decodeIfPresent(Bool.self, forKey: .tsEphemeral) ?? false
        self.tsAcceptRoutes = try c.decodeIfPresent(Bool.self, forKey: .tsAcceptRoutes) ?? false
        self.tsAdvertiseRoutes = try c.decodeIfPresent([String].self, forKey: .tsAdvertiseRoutes) ?? []
        self.tsExitNode = try c.decodeIfPresent(String.self, forKey: .tsExitNode) ?? ""
        self.tsExitNodeAllowLan = try c.decodeIfPresent(Bool.self, forKey: .tsExitNodeAllowLan) ?? false
        self.ovpnTransport = try c.decodeIfPresent(String.self, forKey: .ovpnTransport) ?? ""
        self.ovpnCipher = try c.decodeIfPresent(String.self, forKey: .ovpnCipher) ?? ""
        self.ovpnDataCiphers = try c.decodeIfPresent([String].self, forKey: .ovpnDataCiphers) ?? []
        self.ovpnTlsAuthMode = try c.decodeIfPresent(String.self, forKey: .ovpnTlsAuthMode) ?? ""
        self.ovpnStaticKeyPem = try c.decodeIfPresent(String.self, forKey: .ovpnStaticKeyPem) ?? ""
        self.ovpnKeyDirection = try c.decodeIfPresent(Int.self, forKey: .ovpnKeyDirection)
        self.ovpnTlsAuthSha1 = try c.decodeIfPresent(Bool.self, forKey: .ovpnTlsAuthSha1) ?? false
        self.ovpnRemoteRandom = try c.decodeIfPresent(Bool.self, forKey: .ovpnRemoteRandom) ?? false
        self.ovpnMtu = try c.decodeIfPresent(Int.self, forKey: .ovpnMtu) ?? 0
        self.ovpnMssFix = try c.decodeIfPresent(Int.self, forKey: .ovpnMssFix) ?? 0
        self.ovpnRouteNoPull = try c.decodeIfPresent(Bool.self, forKey: .ovpnRouteNoPull) ?? false
        self.ovpnRenegSec = try c.decodeIfPresent(Int.self, forKey: .ovpnRenegSec) ?? 0
        self.ovpnRenegBytes = try c.decodeIfPresent(UInt64.self, forKey: .ovpnRenegBytes) ?? 0
        self.ovpnRenegPkts = try c.decodeIfPresent(UInt64.self, forKey: .ovpnRenegPkts) ?? 0
        self.ovpnKeepaliveS = try c.decodeIfPresent(Int.self, forKey: .ovpnKeepaliveS) ?? 0
        self.ovpnKeepaliveTimeoutS = try c.decodeIfPresent(Int.self, forKey: .ovpnKeepaliveTimeoutS) ?? 0
        self.ovpnExplicitExitNotify = try c.decodeIfPresent(Int.self, forKey: .ovpnExplicitExitNotify) ?? 0
        self.ovpnRemotes = try c.decodeIfPresent([String].self, forKey: .ovpnRemotes) ?? []
        self.ovpnPullFilters = try c.decodeIfPresent([WorkspaceOvpnPullFilter].self, forKey: .ovpnPullFilters) ?? []
        self.ocGroup = try c.decodeIfPresent(String.self, forKey: .ocGroup) ?? ""
        self.ocCookie = try c.decodeIfPresent(String.self, forKey: .ocCookie) ?? ""
        self.ocTokenMode = try c.decodeIfPresent(String.self, forKey: .ocTokenMode) ?? ""
        self.ocTokenSecret = try c.decodeIfPresent(String.self, forKey: .ocTokenSecret) ?? ""
        self.ocDtls = try c.decodeIfPresent(Bool.self, forKey: .ocDtls) ?? true
        self.ocUserAgent = try c.decodeIfPresent(String.self, forKey: .ocUserAgent) ?? ""
        self.ocMtu = try c.decodeIfPresent(Int.self, forKey: .ocMtu) ?? 0
        self.finalmaskType = try c.decodeIfPresent(String.self, forKey: .finalmaskType) ?? ""
        self.finalmaskParam = try c.decodeIfPresent(String.self, forKey: .finalmaskParam) ?? ""
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        if !hy2Ports.isEmpty { try c.encode(hy2Ports, forKey: .hy2Ports) }
        if hy2HopIntervalMs != 0 { try c.encode(hy2HopIntervalMs, forKey: .hy2HopIntervalMs) }
        if hy2UpMbps != 0 { try c.encode(hy2UpMbps, forKey: .hy2UpMbps) }
        if hy2DownMbps != 0 { try c.encode(hy2DownMbps, forKey: .hy2DownMbps) }
        if !hy2SalamanderPassword.isEmpty { try c.encode(hy2SalamanderPassword, forKey: .hy2SalamanderPassword) }
        if !tuicCongestionControl.isEmpty { try c.encode(tuicCongestionControl, forKey: .tuicCongestionControl) }
        if tuicUdpOverStream { try c.encode(tuicUdpOverStream, forKey: .tuicUdpOverStream) }
        if !wgPeerPublicKey.isEmpty { try c.encode(wgPeerPublicKey, forKey: .wgPeerPublicKey) }
        if !wgPresharedKey.isEmpty { try c.encode(wgPresharedKey, forKey: .wgPresharedKey) }
        if !wgLocalAddresses.isEmpty { try c.encode(wgLocalAddresses, forKey: .wgLocalAddresses) }
        if !wgReserved.isEmpty { try c.encode(wgReserved, forKey: .wgReserved) }
        if wgMtu != 1420 { try c.encode(wgMtu, forKey: .wgMtu) }
        if wgKeepaliveS != 0 { try c.encode(wgKeepaliveS, forKey: .wgKeepaliveS) }
        if wgListenPort != 0 { try c.encode(wgListenPort, forKey: .wgListenPort) }
        if !wgPeers.isEmpty { try c.encode(wgPeers, forKey: .wgPeers) }
        if !masqueMode.isEmpty { try c.encode(masqueMode, forKey: .masqueMode) }
        if !masqueAuthority.isEmpty { try c.encode(masqueAuthority, forKey: .masqueAuthority) }
        if !masquePath.isEmpty { try c.encode(masquePath, forKey: .masquePath) }
        if !masqueLocalAddresses.isEmpty { try c.encode(masqueLocalAddresses, forKey: .masqueLocalAddresses) }
        if masqueVersion != 3 { try c.encode(masqueVersion, forKey: .masqueVersion) }
        if masqueDisableVersionFallback { try c.encode(masqueDisableVersionFallback, forKey: .masqueDisableVersionFallback) }
        if !masqueAdvertiseRoutes.isEmpty { try c.encode(masqueAdvertiseRoutes, forKey: .masqueAdvertiseRoutes) }
        if !masqueRemotePublicKey.isEmpty { try c.encode(masqueRemotePublicKey, forKey: .masqueRemotePublicKey) }
        if masqueMtu > 0 { try c.encode(masqueMtu, forKey: .masqueMtu) }
        if !naiveProtocol.isEmpty { try c.encode(naiveProtocol, forKey: .naiveProtocol) }
        if !sshHostKeySha256.isEmpty { try c.encode(sshHostKeySha256, forKey: .sshHostKeySha256) }
        if !sshPrivateKeyPassphrase.isEmpty { try c.encode(sshPrivateKeyPassphrase, forKey: .sshPrivateKeyPassphrase) }
        if !sshClientVersion.isEmpty { try c.encode(sshClientVersion, forKey: .sshClientVersion) }
        if snellVersion > 0 && snellVersion != 4 { try c.encode(snellVersion, forKey: .snellVersion) }
        if !snellMode.isEmpty { try c.encode(snellMode, forKey: .snellMode) }
        if !snellObfs.isEmpty { try c.encode(snellObfs, forKey: .snellObfs) }
        if !snellObfsHost.isEmpty { try c.encode(snellObfsHost, forKey: .snellObfsHost) }
        if !snellObfsUri.isEmpty { try c.encode(snellObfsUri, forKey: .snellObfsUri) }
        if !snellUserKey.isEmpty { try c.encode(snellUserKey, forKey: .snellUserKey) }
        if snellReuse { try c.encode(snellReuse, forKey: .snellReuse) }
        if !snellUdp { try c.encode(snellUdp, forKey: .snellUdp) }
        if !shadowtlsStrictTls13 { try c.encode(shadowtlsStrictTls13, forKey: .shadowtlsStrictTls13) }
        if endpointSystem { try c.encode(endpointSystem, forKey: .endpointSystem) }
        if !endpointInterfaceName.isEmpty { try c.encode(endpointInterfaceName, forKey: .endpointInterfaceName) }
        if endpointOnDemand { try c.encode(endpointOnDemand, forKey: .endpointOnDemand) }
        // Core wire default is 0; always encode explicit non-zero values (including 120).
        if l3IdleTimeoutS != 0 { try c.encode(l3IdleTimeoutS, forKey: .l3IdleTimeoutS) }
        if !tsControlUrl.isEmpty { try c.encode(tsControlUrl, forKey: .tsControlUrl) }
        if !tsAuthKey.isEmpty { try c.encode(tsAuthKey, forKey: .tsAuthKey) }
        if !tsStateDir.isEmpty { try c.encode(tsStateDir, forKey: .tsStateDir) }
        if !nbControlUrl.isEmpty { try c.encode(nbControlUrl, forKey: .nbControlUrl) }
        if !nbSetupKey.isEmpty { try c.encode(nbSetupKey, forKey: .nbSetupKey) }
        if !nbStateDir.isEmpty { try c.encode(nbStateDir, forKey: .nbStateDir) }
        if !nbHostname.isEmpty { try c.encode(nbHostname, forKey: .nbHostname) }
        if !nbExitNode.isEmpty { try c.encode(nbExitNode, forKey: .nbExitNode) }
        if !nbRelayDetour.isEmpty { try c.encode(nbRelayDetour, forKey: .nbRelayDetour) }
        if !tsHostname.isEmpty { try c.encode(tsHostname, forKey: .tsHostname) }
        if tsEphemeral { try c.encode(tsEphemeral, forKey: .tsEphemeral) }
        if tsAcceptRoutes { try c.encode(tsAcceptRoutes, forKey: .tsAcceptRoutes) }
        if !tsAdvertiseRoutes.isEmpty { try c.encode(tsAdvertiseRoutes, forKey: .tsAdvertiseRoutes) }
        if !tsExitNode.isEmpty { try c.encode(tsExitNode, forKey: .tsExitNode) }
        // Core reads omitted ts_exit_node_allow_lan as false; always encode explicitly.
        try c.encode(tsExitNodeAllowLan, forKey: .tsExitNodeAllowLan)
        if !ovpnTransport.isEmpty { try c.encode(ovpnTransport, forKey: .ovpnTransport) }
        if !ovpnCipher.isEmpty { try c.encode(ovpnCipher, forKey: .ovpnCipher) }
        if !ovpnDataCiphers.isEmpty { try c.encode(ovpnDataCiphers, forKey: .ovpnDataCiphers) }
        if !ovpnTlsAuthMode.isEmpty { try c.encode(ovpnTlsAuthMode, forKey: .ovpnTlsAuthMode) }
        if !ovpnStaticKeyPem.isEmpty { try c.encode(ovpnStaticKeyPem, forKey: .ovpnStaticKeyPem) }
        if let ovpnKeyDirection { try c.encode(ovpnKeyDirection, forKey: .ovpnKeyDirection) }
        if ovpnTlsAuthSha1 { try c.encode(ovpnTlsAuthSha1, forKey: .ovpnTlsAuthSha1) }
        if ovpnRemoteRandom { try c.encode(ovpnRemoteRandom, forKey: .ovpnRemoteRandom) }
        if ovpnMtu > 0 { try c.encode(ovpnMtu, forKey: .ovpnMtu) }
        if ovpnMssFix != 0 { try c.encode(ovpnMssFix, forKey: .ovpnMssFix) }
        if ovpnRouteNoPull { try c.encode(ovpnRouteNoPull, forKey: .ovpnRouteNoPull) }
        if ovpnRenegSec > 0 { try c.encode(ovpnRenegSec, forKey: .ovpnRenegSec) }
        if ovpnRenegBytes != 0 { try c.encode(ovpnRenegBytes, forKey: .ovpnRenegBytes) }
        if ovpnRenegPkts != 0 { try c.encode(ovpnRenegPkts, forKey: .ovpnRenegPkts) }
        if ovpnKeepaliveS > 0 { try c.encode(ovpnKeepaliveS, forKey: .ovpnKeepaliveS) }
        if ovpnKeepaliveTimeoutS > 0 { try c.encode(ovpnKeepaliveTimeoutS, forKey: .ovpnKeepaliveTimeoutS) }
        if ovpnExplicitExitNotify != 0 { try c.encode(ovpnExplicitExitNotify, forKey: .ovpnExplicitExitNotify) }
        if !ovpnRemotes.isEmpty { try c.encode(ovpnRemotes, forKey: .ovpnRemotes) }
        if !ovpnPullFilters.isEmpty { try c.encode(ovpnPullFilters, forKey: .ovpnPullFilters) }
        if !ocGroup.isEmpty { try c.encode(ocGroup, forKey: .ocGroup) }
        if !ocCookie.isEmpty { try c.encode(ocCookie, forKey: .ocCookie) }
        if !ocTokenMode.isEmpty { try c.encode(ocTokenMode, forKey: .ocTokenMode) }
        if !ocTokenSecret.isEmpty { try c.encode(ocTokenSecret, forKey: .ocTokenSecret) }
        if !ocDtls { try c.encode(ocDtls, forKey: .ocDtls) }
        if !ocUserAgent.isEmpty { try c.encode(ocUserAgent, forKey: .ocUserAgent) }
        if ocMtu > 0 { try c.encode(ocMtu, forKey: .ocMtu) }
        if !finalmaskType.isEmpty { try c.encode(finalmaskType, forKey: .finalmaskType) }
        if !finalmaskParam.isEmpty { try c.encode(finalmaskParam, forKey: .finalmaskParam) }
    }
}
