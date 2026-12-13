export module masque.http3;
export import quic.h3_datagram_boundary;

export namespace masque {
    using quic::SettingsError;
    using quic::LocalSettings;
    using quic::Http3StreamKind;
    using quic::Http3StreamState;
    using quic::Http3DatagramAction;
    using quic::ReceivedHttp3Datagram;
    using quic::SendError;
    using quic::Http3DatagramPrefix;
    using quic::Http3DatagramBoundary;
}
