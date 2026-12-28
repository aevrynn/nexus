
import std;
import relay.sni_demux;

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

namespace {
    auto build_client_hello(std::string_view sni, std::initializer_list<std::string_view> alpns) -> std::vector<std::uint8_t> {
        std::vector<std::uint8_t> ext;
        if (!sni.empty()) {
            std::uint16_t list_len = static_cast<std::uint16_t>(1 + 2 + sni.size());
            std::uint16_t ext_len = static_cast<std::uint16_t>(2 + list_len);
            ext.insert(ext.end(), {0x00, 0x00, static_cast<std::uint8_t>(ext_len >> 8), static_cast<std::uint8_t>(ext_len)});
            ext.insert(ext.end(), {static_cast<std::uint8_t>(list_len >> 8), static_cast<std::uint8_t>(list_len), 0x00});
            ext.insert(ext.end(), {static_cast<std::uint8_t>(sni.size() >> 8), static_cast<std::uint8_t>(sni.size())});
            ext.insert(ext.end(), sni.begin(), sni.end());
        }
        if (alpns.size() > 0) {
            std::vector<std::uint8_t> alist;
            for (auto p : alpns) {
                alist.push_back(static_cast<std::uint8_t>(p.size()));
                alist.insert(alist.end(), p.begin(), p.end());
            }
            std::uint16_t list_len = static_cast<std::uint16_t>(alist.size());
            std::uint16_t ext_len = static_cast<std::uint16_t>(2 + list_len);
            ext.insert(ext.end(), {0x00, 0x10, static_cast<std::uint8_t>(ext_len >> 8), static_cast<std::uint8_t>(ext_len)});
            ext.insert(ext.end(), {static_cast<std::uint8_t>(list_len >> 8), static_cast<std::uint8_t>(list_len)});
            ext.insert(ext.end(), alist.begin(), alist.end());
        }

        std::vector<std::uint8_t> hello;
        hello.insert(hello.end(), {0x03, 0x03}); // TLS 1.2 legacy version
        hello.resize(hello.size() + 32, 0x11);   // random
        hello.push_back(0x00);                   // empty session_id
        hello.insert(hello.end(), {0x00, 0x02, 0x13, 0x01}); // TLS_AES_128_GCM_SHA256
        hello.insert(hello.end(), {0x01, 0x00}); // null compression
        hello.push_back(static_cast<std::uint8_t>(ext.size() >> 8));
        hello.push_back(static_cast<std::uint8_t>(ext.size()));
        hello.insert(hello.end(), ext.begin(), ext.end());

        std::vector<std::uint8_t> out;
        std::size_t hs_len = hello.size();
        std::size_t rec_len = hs_len + 4;
        out.insert(out.end(), {0x16, 0x03, 0x01, static_cast<std::uint8_t>(rec_len >> 8), static_cast<std::uint8_t>(rec_len)});
        out.insert(out.end(), {0x01, static_cast<std::uint8_t>(hs_len >> 16), static_cast<std::uint8_t>(hs_len >> 8), static_cast<std::uint8_t>(hs_len)});
        out.insert(out.end(), hello.begin(), hello.end());
        return out;
    }
}

int main() {
    auto proxy_hello = build_client_hello("proxy.edge.example", {"h2", "http/1.1"});
    auto web_hello = build_client_hello("panel.edge.example", {"http/1.1"});
    auto site_hello = build_client_hello("static.other.com", {"h2"});

    std::array rules{relay::DemuxRule{"proxy.edge.example", "h2"}, relay::DemuxRule{"*.edge.example", ""}};
    auto match = [&](std::span<std::uint8_t const> bytes) {
        return relay::match_sni_rule(rules, relay::inspect_client_hello(bytes));
    };
    require(match(proxy_hello) == 0);
    require(match(web_hello) == 1);
    require(!match(site_hello));
    auto late_alpn = build_client_hello("proxy.edge.example", {"a", "b", "c", "d", "e", "f", "g", "h", "h2"});
    require(match(late_alpn) == 0);
    auto other_alpn = build_client_hello("proxy.edge.example", {"http/1.1"});
    require(match(other_alpn) == 1);

    // Partial ClientHello -> incomplete
    auto partial = relay::inspect_client_hello(std::span(proxy_hello).first(proxy_hello.size() - 4));
    require(partial.status == relay::SniPeekStatus::incomplete);

    // Non-TLS HTTP -> non_tls & fallback
    std::vector<std::uint8_t> http_get{'G', 'E', 'T', ' ', '/', ' ', 'H', 'T', 'T', 'P'};
    require(!match(http_get));
    require(relay::inspect_client_hello(http_get).status == relay::SniPeekStatus::non_tls);

    // Malformed TLS record length -> malformed & safe
    std::vector<std::uint8_t> bad{0x16, 0x03, 0x01, 0xff, 0xff, 0x01};
    require(relay::inspect_client_hello(bad).status == relay::SniPeekStatus::malformed);

    std::println("L4 SNI demux unit tests passed");
    return 0;
}
