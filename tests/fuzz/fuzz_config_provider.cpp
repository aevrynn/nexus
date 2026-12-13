// Coverage-guided libFuzzer + ASan/UBSan harness for untrusted configuration & subscription
// parsers: KDL 2.0, share URIs, Clash YAML, sing-box JSON, SIP008, and .ovpn profiles.
import std;
import config;
import provider;

extern "C" int LLVMFuzzerTestOneInput(std::uint8_t const* data, std::size_t size) {
    if (size < 2 || size > 32768) return 0;
    auto sel = data[0];
    std::string_view text(reinterpret_cast<char const*>(data + 1), size - 1);

    constexpr std::array<provider::ProviderFormat, 7> kFmts{
        provider::ProviderFormat::auto_detect,
        provider::ProviderFormat::uri_list,
        provider::ProviderFormat::base64_uri,
        provider::ProviderFormat::clash_yaml,
        provider::ProviderFormat::singbox_json,
        provider::ProviderFormat::sip008_json,
        provider::ProviderFormat::ovpn,
    };

    switch (sel % 9) {
        case 0:
            (void)config::parse_kdl(text);
            break;
        case 1:
            (void)provider::parse_share_uri(text);
            break;
        default:
            (void)provider::parse_subscription(text, kFmts[(sel - 2) % kFmts.size()], false);
            break;
    }
    return 0;
}

#ifndef NEXUS_LIBFUZZER
auto main(int argc, char** argv) -> int {
    std::string_view const smoke = "\x00schema-version 1\nrole \"client\"\n";
    for (std::uint8_t s = 0; s < 9; ++s) {
        std::vector<std::uint8_t> copy(smoke.begin(), smoke.end());
        copy[0] = s;
        LLVMFuzzerTestOneInput(copy.data(), copy.size());
    }
    for (int i = 1; i < argc; ++i) {
        std::ifstream fh(argv[i], std::ios::binary);
        if (!fh) continue;
        std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(fh)), {});
        LLVMFuzzerTestOneInput(bytes.data(), bytes.size());
    }
    return 0;
}
#endif
