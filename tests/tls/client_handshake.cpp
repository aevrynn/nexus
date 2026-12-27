import std;
import tls.client_handshake;
import tls.outbound_fragment;
import capy;
import corosio;
static thread_local int fail_after=-1;
void* operator new(std::size_t size) {
    if (fail_after==0) { fail_after=-1; throw std::bad_alloc{}; }
    if (fail_after>0) --fail_after;
    if (auto p=std::malloc(size ? size : 1)) return p;
    throw std::bad_alloc{};
}
void operator delete(void* p) noexcept { std::free(p); }
void operator delete(void* p,std::size_t) noexcept { std::free(p); }
namespace t=tls; namespace c = ::crypto;
using Bytes=std::vector<std::uint8_t>; using View=std::span<std::uint8_t const>;
auto read(std::string const& file) -> Bytes { std::ifstream f("tests/fixtures/tls-trust/"+file,std::ios::binary); return Bytes(std::istreambuf_iterator<char>(f),{}); }
auto hex(std::string_view s) -> Bytes { auto n=[](char x){return x<='9'?x-'0':x-'a'+10;}; Bytes b; for (std::size_t i=0;i<s.size();i+=2) b.push_back(static_cast<std::uint8_t>((n(s[i])<<4)|n(s[i+1]))); return b; }
auto dns(std::string_view s) -> View { return {reinterpret_cast<std::uint8_t const*>(s.data()),s.size()}; }

namespace {
    struct FragmentSink {
        Bytes sent;
        std::vector<std::size_t> requests;
        std::size_t limit=64;
        auto write_some(capy::const_buffer bytes) -> capy::task<capy::results<std::size_t>> {
            requests.push_back(bytes.size());
            auto size=std::min(bytes.size(),limit);
            auto* first=static_cast<std::uint8_t const*>(bytes.data());
            sent.insert(sent.end(),first,first+size);
            co_return capy::results<std::size_t>{std::error_code{},size};
        }
    };

    auto check_fragments(bool& passed) -> capy::task<void> {
        // Dummy CCS, short ClientHello, then two bytes of the next record.
        auto wire=hex("140303000101160303000501000001001703");
        auto records=hex("1403030001011603030003010000160303000201001703");
        auto deadline=std::chrono::steady_clock::time_point::max();
        t::OutboundFragmentOptions opts{.enabled=true,.min_bytes=3,.max_bytes=3,.fallback_delay_ms=0};
        FragmentSink tcp;
        if (co_await t::write_fragmented_client_hello(tcp,wire,opts,deadline)) co_return;
        if (tcp.sent!=wire || tcp.requests!=std::vector<std::size_t>{6,3,3,3,1,2}) co_return;
        opts.record_fragment=true;
        FragmentSink both;
        if (co_await t::write_fragmented_client_hello(both,wire,opts,deadline)) co_return;
        if (both.sent!=records || both.requests!=std::vector<std::size_t>{6,8,7,2}) co_return;
        opts.enabled=false;
        FragmentSink tls_only;
        if (co_await t::write_fragmented_client_hello(tls_only,wire,opts,deadline)) co_return;
        if (tls_only.sent!=records || tls_only.requests!=std::vector<std::size_t>{6,15,2}) co_return;
        FragmentSink partial;
        partial.limit=2;
        if (co_await t::write_fragmented_client_hello(partial,wire,opts,deadline) || partial.sent!=records) co_return;
        FragmentSink stopped;
        stopped.limit=0;
        auto ec=co_await t::write_fragmented_client_hello(stopped,wire,opts,deadline);
        passed=ec==std::errc::broken_pipe && stopped.requests.size()==1;
    }
}

int main() {
    {
        auto context=corosio::make_io_context(false);
        bool passed=false;
        capy::run_async(context.get_executor())(check_fragments(passed));
        (void)context.run();
        if (!passed) return 40;
    }
    auto ch=read("client_wire.bin"), sh=read("server_wire.bin"), cert=read("certificate.bin"), sig=read("flight-signature.bin"), root=read("root.der");
    if (ch.empty() || sh.empty() || cert.empty() || sig.size()!=256 || root.empty()) return 1;
    auto private_bytes=hex("49af42ba7f7994852d713ef2784bcbcaa7911de26adc5642cb634540e7ea5005"); std::array<View,1> anchors{root};
    auto make=[&](std::string_view name) { auto key=c::X25519Private::from_bytes(private_bytes); if (!key) std::abort();
        return t::ClientHandshake::create_x25519(ch,sh,std::move(*key),anchors,t::PeerNameKind::dns,dns(name),1798761600); };
    std::vector<View> many_anchors(1024,root);
    auto many_key=c::X25519Private::from_bytes(private_bytes);
    if (!many_key || !t::ClientHandshake::create_x25519(ch,sh,std::move(*many_key),many_anchors,t::PeerNameKind::dns,dns("server.example"),1798761600)) return 31;
    many_anchors.push_back(root); auto excess_key=c::X25519Private::from_bytes(private_bytes);
    if (!excess_key) return 32;
    auto excess=t::ClientHandshake::create_x25519(ch,sh,std::move(*excess_key),many_anchors,t::PeerNameKind::dns,dns("server.example"),1798761600);
    if (excess || excess.error()!=t::ClientHandshakeError::invalid_configuration) return 33;
    Bytes ee{8,0,0,2,0,0}, cv{15,0,1,4,8,4,1,0}; cv.insert(cv.end(),sig.begin(),sig.end());
    auto transcript=t::Transcript::create(c::Hash::sha256); if (!transcript || !transcript->append(ch) || !transcript->append(sh) || !transcript->append(ee) || !transcript->append(cert) || !transcript->append(cv)) return 2;
    auto digest=transcript->snapshot(); auto traffic=hex("b67b7d690cc16c4e75e54213cb2d37b4e9c912bcded9105d42befd59d391ad38");
    auto finished=t::finished_verify_data(c::Hash::sha256,traffic,*digest); if (!finished) return 3;
    Bytes fin{20,0,0,32}; fin.insert(fin.end(),finished->view().begin(),finished->view().end());
    Bytes all=ee; all.insert(all.end(),cert.begin(),cert.end()); all.insert(all.end(),cv.begin(),cv.end()); all.insert(all.end(),fin.begin(),fin.end());
    auto key=t::expand_label(c::Hash::sha256,traffic,"key",{},16), iv=t::expand_label(c::Hash::sha256,traffic,"iv",{},12); if (!key || !iv) return 4;
    auto sender=t::RecordLayer::create(t::RecordDirection::send,c::Aead::aes_128_gcm,key->view(),iv->view()); if (!sender) return 5;
    Bytes wire; for (std::size_t p=0;p<all.size();) { auto n=std::min<std::size_t>(113,all.size()-p); auto r=sender->seal(t::ContentType::handshake,View(all).subspan(p,n)); if (!r) return 6; wire.insert(wire.end(),r->begin(),r->end()); p+=n; }
    auto client=make("server.example"); if (!client || client->take_application_records()) return 7;
    Bytes ccs{20,3,3,0,1,1};
    for (auto byte:ccs) { auto out=client->feed(View(&byte,1)); if (!out || out->consumed!=1 || out->client_finished_record) return 27; }
    std::optional<Bytes> response;
    for (auto byte:wire) { auto out=client->feed(View(&byte,1)); if (!out || out->consumed!=1) return 8; if (out->client_finished_record) response=std::move(out->client_finished_record); }
    if (!response || !client->negotiated() || !client->take_application_records() || client->take_application_records() || client->feed({})) return 9;
    auto client_traffic=hex("b3eddb126e067f35a780b3abf45e2d8f3b1a950738f52e9600746a0e27a55a21");
    auto ck=t::expand_label(c::Hash::sha256,client_traffic,"key",{},16), ci=t::expand_label(c::Hash::sha256,client_traffic,"iv",{},12);
    if (!ck || !ci) return 19; auto reader=t::RecordLayer::create(t::RecordDirection::receive,c::Aead::aes_128_gcm,ck->view(),ci->view());
    if (!reader) return 20; auto client_fin=reader->open(*response);
    if (!client_fin || client_fin->type!=t::ContentType::handshake || client_fin->content.size()!=36) return 21;
    auto single_sender=t::RecordLayer::create(t::RecordDirection::send,c::Aead::aes_128_gcm,key->view(),iv->view());
    if (!single_sender) return 22; auto single=single_sender->seal(t::ContentType::handshake,all); auto single_client=make("server.example");
    if (!single || !single_client) return 23; auto single_result=single_client->feed(*single);
    if (!single_result || !single_result->client_finished_record || !single_client->take_application_records()) return 24;
    auto custom_key=c::X25519Private::from_bytes(private_bytes); bool called=false;
    t::CertificateVerifier accept=[&](std::span<View const> chain) { called=true; return chain.size()==2; };
    if (!custom_key) return 37;
    auto custom=t::ClientHandshake::create_x25519_with_verifier(ch,sh,std::move(*custom_key),std::move(accept));
    if (!custom) return 38; auto custom_result=custom->feed(*single);
    if (!called || !custom_result || !custom_result->client_finished_record || !custom->take_application_records()) return 39;
    auto denied_key=c::X25519Private::from_bytes(private_bytes); if (!denied_key) return 40;
    t::CertificateVerifier deny=[](std::span<View const>) { return false; };
    auto denied=t::ClientHandshake::create_x25519_with_verifier(ch,sh,std::move(*denied_key),std::move(deny));
    if (!denied || denied->feed(*single).error()!=t::ClientHandshakeError::authentication_failed || denied->take_application_records()) return 41;
    int failures=0; bool reached_success=false;
    for (int index=0;index<256;++index) {
        auto candidate=make("server.example"); if (!candidate) return 34;
        bool threw=false; fail_after=index;
        try { auto result=candidate->feed(*single); if (result && result->client_finished_record) reached_success=true; }
        catch (std::bad_alloc const&) { threw=true; }
        fail_after=-1;
        if (threw) {
            ++failures; auto again=candidate->feed(*single);
            if (again || again.error()!=t::ClientHandshakeError::invalid_state || candidate->finish_input() || candidate->take_application_records()) return 35;
        } else if (reached_success) break;
    }
    if (failures<5 || !reached_success) return 36;
    auto extra_sender=t::RecordLayer::create(t::RecordDirection::send,c::Aead::aes_128_gcm,key->view(),iv->view());
    auto extra=all; extra.push_back(1); if (!extra_sender) return 25; auto extra_record=extra_sender->seal(t::ContentType::handshake,extra); auto extra_client=make("server.example");
    if (!extra_record || !extra_client || extra_client->feed(*extra_record) || extra_client->take_application_records()) return 26;
    auto wrong=make("wrong.example"); if (!wrong) return 10;
    bool failed=false; for (std::size_t p=0;p<wire.size();) { auto out=wrong->feed(View(wire).subspan(p)); if (!out) { failed=true; break; } if (!out->consumed) return 11; p+=out->consumed; }
    if (!failed || wrong->feed({}) || wrong->take_application_records()) return 12;
    auto truncated=make("server.example"); if (!truncated) return 13;
    if (!truncated->feed(View(wire).first(3)) || truncated->finish_input() || truncated->feed(View(wire).subspan(3))) return 14;
    auto bad_sender=t::RecordLayer::create(t::RecordDirection::send,c::Aead::aes_128_gcm,key->view(),iv->view()); if (!bad_sender) return 15;
    auto bad_record=bad_sender->seal(t::ContentType::handshake,cv); auto bad=make("server.example");
    if (!bad_record || !bad || bad->feed(*bad_record) || bad->feed(*bad_record)) return 16;
    auto together=make("server.example"); if (!together) return 17;
    auto out=together->feed(wire); if (!out || out->consumed>=wire.size()) return 18;
    auto interleaved=make("server.example"); if (!interleaved) return 28;
    auto first_size=5+(std::size_t{wire[3]}<<8)+wire[4];
    if (!interleaved->feed(View(wire).first(first_size)) || interleaved->feed(ccs).error()!=t::ClientHandshakeError::invalid_record || interleaved->feed({})) return 29;
    auto invalid=make("server.example"); auto bad_ccs=ccs; bad_ccs.back()=2;
    if (!invalid || invalid->feed(bad_ccs).error()!=t::ClientHandshakeError::invalid_record || invalid->feed({})) return 30;
    std::cout << "TLS client handshake record and message reassembly passed\n";
}
