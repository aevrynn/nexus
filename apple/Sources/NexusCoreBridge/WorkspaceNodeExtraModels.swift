import Foundation

/// Protocol-specific & L3 endpoint parameters persisted inside `WorkspaceNodeConfig.extra`,
/// aligned 1:1 with `src/provider/workspace_types.cppm::WorkspaceNodeExtra` (Wave 4C v2 schema).
public struct WorkspaceNodeExtraConfig: Sendable, Equatable {
    // Hysteria2
    public var hy2Ports: String
    public var hy2HopIntervalMs: Int
    public var hy2UpMbps: Int
    public var hy2DownMbps: Int
    public var hy2SalamanderPassword: String
    // TUIC
    public var tuicCongestionControl: String
    public var tuicUdpOverStream: Bool
    // WireGuard L3 endpoint
    public var wgPeerPublicKey: String
    public var wgPresharedKey: String
    public var wgLocalAddresses: [String]
    public var wgReserved: String
    public var wgMtu: Int
    public var wgKeepaliveS: Int
    public var wgListenPort: Int
    public var wgPeers: [WorkspaceWireGuardPeer]
    // MASQUE / MASQUE Client L3 endpoint
    public var masqueMode: String
    public var masqueAuthority: String
    public var masquePath: String
    public var masqueLocalAddresses: [String]
    public var masqueVersion: Int
    public var masqueDisableVersionFallback: Bool
    public var masqueAdvertiseRoutes: [String]
    public var masqueRemotePublicKey: String
    public var masqueMtu: Int
    // Naive / SSH
    public var naiveProtocol: String
    public var sshHostKeySha256: [String]
    public var sshPrivateKeyPassphrase: String
    public var sshClientVersion: String
    // Snell v4 / v6
    public var snellVersion: Int
    public var snellMode: String
    public var snellObfs: String
    public var snellObfsHost: String
    public var snellObfsUri: String
    public var snellUserKey: String
    public var snellReuse: Bool
    public var snellUdp: Bool
    // ShadowTLS
    public var shadowtlsStrictTls13: Bool
    // Shared L3 endpoint options
    public var endpointSystem: Bool
    public var endpointInterfaceName: String
    public var endpointOnDemand: Bool
    public var l3IdleTimeoutS: Int
    // Tailscale L3 endpoint
    public var tsControlUrl: String
    public var tsAuthKey: String
    public var tsStateDir: String
    public var nbControlUrl: String
    public var nbSetupKey: String
    public var nbStateDir: String
    public var nbHostname: String
    public var nbExitNode: String
    public var nbRelayDetour: String
    public var tsHostname: String
    public var tsEphemeral: Bool
    public var tsAcceptRoutes: Bool
    public var tsAdvertiseRoutes: [String]
    public var tsExitNode: String
    public var tsExitNodeAllowLan: Bool
    // OpenVPN Client L3 endpoint
    public var ovpnTransport: String
    public var ovpnCipher: String
    public var ovpnDataCiphers: [String]
    public var ovpnTlsAuthMode: String
    public var ovpnStaticKeyPem: String
    public var ovpnKeyDirection: Int?
    public var ovpnTlsAuthSha1: Bool
    public var ovpnRemoteRandom: Bool
    public var ovpnMtu: Int
    public var ovpnMssFix: Int
    public var ovpnRouteNoPull: Bool
    public var ovpnRenegSec: Int
    public var ovpnRenegBytes: UInt64
    public var ovpnRenegPkts: UInt64
    public var ovpnKeepaliveS: Int
    public var ovpnKeepaliveTimeoutS: Int
    public var ovpnExplicitExitNotify: Int
    public var ovpnRemotes: [String]
    public var ovpnPullFilters: [WorkspaceOvpnPullFilter]
    // OpenConnect L3 endpoint
    public var ocGroup: String
    public var ocCookie: String
    public var ocTokenMode: String
    public var ocTokenSecret: String
    public var ocDtls: Bool
    public var ocUserAgent: String
    public var ocMtu: Int
    public var finalmaskType: String
    public var finalmaskParam: String

    /// Alias matching KDL `obfs-mode` for Snell v4 (`"none"` | `"http"` | `"tls"`).
    public var obfsMode: String {
        get { snellObfs }
        set { snellObfs = newValue }
    }

    internal enum CodingKeys: String, CodingKey {
        case hy2Ports = "hy2_ports"
        case hy2HopIntervalMs = "hy2_hop_interval_ms"
        case hy2UpMbps = "hy2_up_mbps"
        case hy2DownMbps = "hy2_down_mbps"
        case hy2SalamanderPassword = "hy2_salamander_password"
        case tuicCongestionControl = "tuic_congestion_control"
        case tuicUdpOverStream = "tuic_udp_over_stream"
        case wgPeerPublicKey = "wg_peer_public_key"
        case wgPresharedKey = "wg_preshared_key"
        case wgLocalAddresses = "wg_local_addresses"
        case wgReserved = "wg_reserved"
        case wgMtu = "wg_mtu"
        case wgKeepaliveS = "wg_keepalive_s"
        case wgListenPort = "wg_listen_port"
        case wgPeers = "wg_peers"
        case masqueMode = "masque_mode"
        case masqueAuthority = "masque_authority"
        case masquePath = "masque_path"
        case masqueLocalAddresses = "masque_local_addresses"
        case masqueVersion = "masque_version"
        case masqueDisableVersionFallback = "masque_disable_version_fallback"
        case masqueAdvertiseRoutes = "masque_advertise_routes"
        case masqueRemotePublicKey = "masque_remote_public_key"
        case masqueMtu = "masque_mtu"
        case naiveProtocol = "naive_protocol"
        case sshHostKeySha256 = "ssh_host_key_sha256"
        case sshPrivateKeyPassphrase = "ssh_private_key_passphrase"
        case sshClientVersion = "ssh_client_version"
        case snellVersion = "snell_version"
        case snellMode = "snell_mode"
        case snellObfs = "snell_obfs"
        case snellObfsHost = "snell_obfs_host"
        case snellObfsUri = "snell_obfs_uri"
        case snellUserKey = "snell_userkey"
        case snellReuse = "snell_reuse"
        case snellUdp = "snell_udp"
        case shadowtlsStrictTls13 = "shadowtls_strict_tls13"
        case endpointSystem = "endpoint_system"
        case endpointInterfaceName = "endpoint_interface_name"
        case endpointOnDemand = "endpoint_on_demand"
        case l3IdleTimeoutS = "l3_idle_timeout_s"
        case tsControlUrl = "ts_control_url"
        case tsAuthKey = "ts_auth_key"
        case tsStateDir = "ts_state_dir"
        case nbControlUrl = "nb_control_url"
        case nbSetupKey = "nb_setup_key"
        case nbStateDir = "nb_state_dir"
        case nbHostname = "nb_hostname"
        case nbExitNode = "nb_exit_node"
        case nbRelayDetour = "nb_relay_detour"
        case tsHostname = "ts_hostname"
        case tsEphemeral = "ts_ephemeral"
        case tsAcceptRoutes = "ts_accept_routes"
        case tsAdvertiseRoutes = "ts_advertise_routes"
        case tsExitNode = "ts_exit_node"
        case tsExitNodeAllowLan = "ts_exit_node_allow_lan"
        case ovpnTransport = "ovpn_transport"
        case ovpnCipher = "ovpn_cipher"
        case ovpnDataCiphers = "ovpn_data_ciphers"
        case ovpnTlsAuthMode = "ovpn_tls_auth_mode"
        case ovpnStaticKeyPem = "ovpn_static_key_pem"
        case ovpnKeyDirection = "ovpn_key_direction"
        case ovpnTlsAuthSha1 = "ovpn_tls_auth_sha1"
        case ovpnRemoteRandom = "ovpn_remote_random"
        case ovpnMtu = "ovpn_mtu"
        case ovpnMssFix = "ovpn_mss_fix"
        case ovpnRouteNoPull = "ovpn_route_no_pull"
        case ovpnRenegSec = "ovpn_reneg_sec"
        case ovpnRenegBytes = "ovpn_reneg_bytes"
        case ovpnRenegPkts = "ovpn_reneg_pkts"
        case ovpnKeepaliveS = "ovpn_keepalive_s"
        case ovpnKeepaliveTimeoutS = "ovpn_keepalive_timeout_s"
        case ovpnExplicitExitNotify = "ovpn_explicit_exit_notify"
        case ovpnRemotes = "ovpn_remotes"
        case ovpnPullFilters = "ovpn_pull_filters"
        case ocGroup = "oc_group"
        case ocCookie = "oc_cookie"
        case ocTokenMode = "oc_token_mode"
        case ocTokenSecret = "oc_token_secret"
        case ocDtls = "oc_dtls"
        case ocUserAgent = "oc_user_agent"
        case ocMtu = "oc_mtu"
        case finalmaskType = "finalmask_type"
        case finalmaskParam = "finalmask_param"
    }

    public init(
        hy2Ports: String = "",
        hy2HopIntervalMs: Int = 0,
        hy2UpMbps: Int = 0,
        hy2DownMbps: Int = 0,
        hy2SalamanderPassword: String = "",
        tuicCongestionControl: String = "",
        tuicUdpOverStream: Bool = false,
        wgPeerPublicKey: String = "",
        wgPresharedKey: String = "",
        wgLocalAddresses: [String] = [],
        wgReserved: String = "",
        wgMtu: Int = 1420,
        wgKeepaliveS: Int = 0,
        wgListenPort: Int = 0,
        wgPeers: [WorkspaceWireGuardPeer] = [],
        masqueMode: String = "",
        masqueAuthority: String = "",
        masquePath: String = "",
        masqueLocalAddresses: [String] = [],
        masqueVersion: Int = 3,
        masqueDisableVersionFallback: Bool = false,
        masqueAdvertiseRoutes: [String] = [],
        masqueRemotePublicKey: String = "",
        masqueMtu: Int = 0,
        naiveProtocol: String = "",
        snellVersion: Int = 4,
        snellMode: String = "",
        snellObfs: String = "",
        snellObfsHost: String = "",
        snellObfsUri: String = "",
        snellUserKey: String = "",
        snellReuse: Bool = false,
        snellUdp: Bool = true,
        sshHostKeySha256: [String] = [],
        sshPrivateKeyPassphrase: String = "",
        sshClientVersion: String = "",
        shadowtlsStrictTls13: Bool = true,
        endpointSystem: Bool = false,
        endpointInterfaceName: String = "",
        endpointOnDemand: Bool = false,
        l3IdleTimeoutS: Int = 0,
        tsControlUrl: String = "",
        tsAuthKey: String = "",
        tsStateDir: String = "",
        nbControlUrl: String = "",
        nbSetupKey: String = "",
        nbStateDir: String = "",
        nbHostname: String = "",
        nbExitNode: String = "",
        nbRelayDetour: String = "",
        tsHostname: String = "",
        tsEphemeral: Bool = false,
        tsAcceptRoutes: Bool = false,
        tsAdvertiseRoutes: [String] = [],
        tsExitNode: String = "",
        tsExitNodeAllowLan: Bool = false,
        ovpnTransport: String = "",
        ovpnCipher: String = "",
        ovpnDataCiphers: [String] = [],
        ovpnTlsAuthMode: String = "",
        ovpnStaticKeyPem: String = "",
        ovpnKeyDirection: Int? = nil,
        ovpnTlsAuthSha1: Bool = false,
        ovpnRemoteRandom: Bool = false,
        ovpnMtu: Int = 0,
        ovpnMssFix: Int = 0,
        ovpnRouteNoPull: Bool = false,
        ovpnRenegSec: Int = 0,
        ovpnRenegBytes: UInt64 = 0,
        ovpnRenegPkts: UInt64 = 0,
        ovpnKeepaliveS: Int = 0,
        ovpnKeepaliveTimeoutS: Int = 0,
        ovpnExplicitExitNotify: Int = 0,
        ovpnRemotes: [String] = [],
        ovpnPullFilters: [WorkspaceOvpnPullFilter] = [],
        ocGroup: String = "",
        ocCookie: String = "",
        ocTokenMode: String = "",
        ocTokenSecret: String = "",
        ocDtls: Bool = true,
        ocUserAgent: String = "",
        ocMtu: Int = 0,
        finalmaskType: String = "",
        finalmaskParam: String = ""
    ) {
        self.hy2Ports = hy2Ports
        self.hy2HopIntervalMs = hy2HopIntervalMs
        self.hy2UpMbps = hy2UpMbps
        self.hy2DownMbps = hy2DownMbps
        self.hy2SalamanderPassword = hy2SalamanderPassword
        self.tuicCongestionControl = tuicCongestionControl
        self.tuicUdpOverStream = tuicUdpOverStream
        self.wgPeerPublicKey = wgPeerPublicKey
        self.wgPresharedKey = wgPresharedKey
        self.wgLocalAddresses = wgLocalAddresses
        self.wgReserved = wgReserved
        self.wgMtu = wgMtu
        self.wgKeepaliveS = wgKeepaliveS
        self.wgListenPort = wgListenPort
        self.wgPeers = wgPeers
        self.masqueMode = masqueMode
        self.masqueAuthority = masqueAuthority
        self.masquePath = masquePath
        self.masqueLocalAddresses = masqueLocalAddresses
        self.masqueVersion = masqueVersion
        self.masqueDisableVersionFallback = masqueDisableVersionFallback
        self.masqueAdvertiseRoutes = masqueAdvertiseRoutes
        self.masqueRemotePublicKey = masqueRemotePublicKey
        self.masqueMtu = masqueMtu
        self.naiveProtocol = naiveProtocol
        self.snellVersion = snellVersion
        self.snellMode = snellMode
        self.snellObfs = snellObfs
        self.snellObfsHost = snellObfsHost
        self.snellObfsUri = snellObfsUri
        self.snellUserKey = snellUserKey
        self.snellReuse = snellReuse
        self.snellUdp = snellUdp
        self.sshHostKeySha256 = sshHostKeySha256
        self.sshPrivateKeyPassphrase = sshPrivateKeyPassphrase
        self.sshClientVersion = sshClientVersion
        self.shadowtlsStrictTls13 = shadowtlsStrictTls13
        self.endpointSystem = endpointSystem
        self.endpointInterfaceName = endpointInterfaceName
        self.endpointOnDemand = endpointOnDemand
        self.l3IdleTimeoutS = l3IdleTimeoutS
        self.tsControlUrl = tsControlUrl
        self.tsAuthKey = tsAuthKey
        self.tsStateDir = tsStateDir
        self.nbControlUrl = nbControlUrl
        self.nbSetupKey = nbSetupKey
        self.nbStateDir = nbStateDir
        self.nbHostname = nbHostname
        self.nbExitNode = nbExitNode
        self.nbRelayDetour = nbRelayDetour
        self.tsHostname = tsHostname
        self.tsEphemeral = tsEphemeral
        self.tsAcceptRoutes = tsAcceptRoutes
        self.tsAdvertiseRoutes = tsAdvertiseRoutes
        self.tsExitNode = tsExitNode
        self.tsExitNodeAllowLan = tsExitNodeAllowLan
        self.ovpnTransport = ovpnTransport
        self.ovpnCipher = ovpnCipher
        self.ovpnDataCiphers = ovpnDataCiphers
        self.ovpnTlsAuthMode = ovpnTlsAuthMode
        self.ovpnStaticKeyPem = ovpnStaticKeyPem
        self.ovpnKeyDirection = ovpnKeyDirection
        self.ovpnTlsAuthSha1 = ovpnTlsAuthSha1
        self.ovpnRemoteRandom = ovpnRemoteRandom
        self.ovpnMtu = ovpnMtu
        self.ovpnMssFix = ovpnMssFix
        self.ovpnRouteNoPull = ovpnRouteNoPull
        self.ovpnRenegSec = ovpnRenegSec
        self.ovpnRenegBytes = ovpnRenegBytes
        self.ovpnRenegPkts = ovpnRenegPkts
        self.ovpnKeepaliveS = ovpnKeepaliveS
        self.ovpnKeepaliveTimeoutS = ovpnKeepaliveTimeoutS
        self.ovpnExplicitExitNotify = ovpnExplicitExitNotify
        self.ovpnRemotes = ovpnRemotes
        self.ovpnPullFilters = ovpnPullFilters
        self.ocGroup = ocGroup
        self.ocCookie = ocCookie
        self.ocTokenMode = ocTokenMode
        self.ocTokenSecret = ocTokenSecret
        self.ocDtls = ocDtls
        self.ocUserAgent = ocUserAgent
        self.ocMtu = ocMtu
        self.finalmaskType = finalmaskType
        self.finalmaskParam = finalmaskParam
    }
}
