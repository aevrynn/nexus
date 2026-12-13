export module masque.datagram;
export import quic.h3_datagram;

export namespace masque {
    using quic::max_quarter_stream_id;
    using quic::max_udp_payload;
    using quic::DatagramError;
    using quic::Http3DatagramView;
    using quic::ProxyDatagramView;
    using quic::parse_http3_datagram;
    using quic::parse_proxy_datagram;
    using quic::write_http3_datagram_prefix;
    using quic::write_proxy_datagram_prefix;
}
