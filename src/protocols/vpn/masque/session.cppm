export module masque.session;
export import quic.h3_datagram_session;

export namespace masque {
    template<class Tls, class Hooks, bool HttpDatagrams = true>
    using Session = quic::Http3DatagramSession<Tls, Hooks, HttpDatagrams>;
}
