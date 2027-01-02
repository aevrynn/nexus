import std;
import net.udp_authorization;

int main() {
    using Error = net::UdpAuthorizationError;
    using Reply = net::UdpReplyAuthorization;
    net::UdpAuthorization a, b;
    net::UdpEndpoint first{4,{127,0,0,1},53}, second{4,{127,0,0,2},53};
    auto token=a.begin(first);
    if (!token || a.classify(first)!=Reply::pending || a.classify(second)!=Reply::rejected ||
        a.accepts(first) || a.begin(second)!=std::unexpected(Error::busy) ||
        a.finish(*token+1,true)!=std::unexpected(Error::stale)) return 1;
    if (!a.finish(*token,false) || a.classify(first)!=Reply::rejected || a.accepts(first)) return 2;
    token=a.begin(first);
    if (!token || !a.finish(*token,true) || a.classify(first)!=Reply::accepted ||
        !a.accepts(first) || b.accepts(first)) return 3;
    for (unsigned i=2;i<=64;++i) {
        net::UdpEndpoint peer{4,{10,0,0,static_cast<std::uint8_t>(i)},53};
        auto n=a.begin(peer); if (!n || !a.finish(*n,true)) return 4;
    }
    token=a.begin(second);
    if (!token || a.classify(first)!=Reply::accepted || a.classify(second)!=Reply::pending ||
        !a.finish(*token,false) || !a.accepts(first) || a.accepts(second)) return 5;
    token=a.begin(second); if (!token || !a.finish(*token,true) || !a.accepts(first) || !a.accepts(second)) return 6;
    if (a.begin({4,{},53})!=std::unexpected(Error::invalid_address)) return 7;
    token=a.begin(first); if (!token) return 8;
    a.close();
    if (a.accepts(second) || a.finish(*token,true)!=std::unexpected(Error::closed) ||
        a.begin(first)!=std::unexpected(Error::closed)) return 9;
}
