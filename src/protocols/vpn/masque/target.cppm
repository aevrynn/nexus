export module masque.target;
export import quic.connect_udp_target;

export namespace masque {
    using quic::TargetError;
    using quic::UdpTarget;
    using quic::parse_well_known_udp_target;
}
