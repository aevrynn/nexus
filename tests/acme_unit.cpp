#include <openssl/bio.h>
#include <openssl/nid.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

import std;
import boringssl;
import acme.types;
import acme.jws;
import acme.store;
import acme.client;

template <class T>
inline auto require(T const& cond, std::source_location loc = std::source_location::current()) -> void {
    if (!static_cast<bool>(cond)) { std::cerr << "FAIL " << loc.file_name() << ":" << loc.line() << "\n"; std::exit(1); }
}

namespace {
    using namespace boringssl;

    auto extract_json_str(std::string_view json, std::string_view key) -> std::string {
        auto pat = std::format("\"{}\":\"", key);
        auto pos = json.find(pat);
        if (pos == std::string_view::npos) return {};
        pos += pat.size();
        auto end = json.find('"', pos);
        return end == std::string_view::npos ? std::string{} : std::string(json.substr(pos, end - pos));
    }

    auto require_dns_san(STACK_OF(X509_EXTENSION) const* extensions, std::span<std::string const> expected) -> void {
        require(extensions);
        int critical = -1;
        std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)> names(
            static_cast<GENERAL_NAMES*>(X509V3_get_d2i(extensions, NID_subject_alt_name, &critical, nullptr)),
            GENERAL_NAMES_free);
        require(names && critical == 0 && sk_GENERAL_NAME_num(names.get()) == expected.size());
        for (std::size_t i = 0; i < expected.size(); ++i) {
            auto const* name = sk_GENERAL_NAME_value(names.get(), i);
            require(name && name->type == GEN_DNS && name->d.dNSName);
            auto const* value = name->d.dNSName;
            auto const* bytes = ASN1_STRING_get0_data(value);
            require(bytes && ASN1_STRING_length(value) > 0);
            require(std::string_view(reinterpret_cast<char const*>(bytes),
                static_cast<std::size_t>(ASN1_STRING_length(value))) == expected[i]);
        }
    }

    auto check_csr_dns_names() -> void {
        std::string const label(63, 'a');
        std::array<std::string, 3> domains{"Edge.example.com", "*.example.com",
            label + "." + label + "." + label + "." + std::string(61, 'b')};
        auto csr = acme::generate_csr(domains);
        require(csr);
        auto der = acme::base64url_decode(csr->csr_der_base64url);
        require(der);
        auto const* cursor = der->data();
        std::unique_ptr<X509_REQ, decltype(&X509_REQ_free)> req(
            d2i_X509_REQ(nullptr, &cursor, static_cast<long>(der->size())), X509_REQ_free);
        require(req && cursor == der->data() + der->size());
        auto free_extensions = [](STACK_OF(X509_EXTENSION)* s) { sk_X509_EXTENSION_pop_free(s, X509_EXTENSION_free); };
        std::unique_ptr<STACK_OF(X509_EXTENSION), decltype(free_extensions)> extensions(
            X509_REQ_get_extensions(req.get()), free_extensions);
        require(extensions);
        require_dns_san(extensions.get(), domains);
        domains.back() += 'b';
        require(!acme::generate_csr(domains));
        for (auto bad : {"", "example.com,DNS:additional.example.com", "a\\b.example", "a\"b.example", "\xc3\xa9.example"}) {
            domains.back() = bad;
            require(!acme::generate_csr(domains));
        }
    }

    auto sign_cert_from_csr_der(std::span<std::uint8_t const> csr_der) -> std::string {
        auto const* p = csr_der.data();
        std::unique_ptr<X509_REQ, decltype(&X509_REQ_free)> req(
            d2i_X509_REQ(nullptr, &p, static_cast<long>(csr_der.size())), X509_REQ_free);
        require(req != nullptr);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> pub(X509_REQ_get_pubkey(req.get()), EVP_PKEY_free);
        require(pub != nullptr);
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> ca_key(
            EVP_PKEY_generate_from_alg(EVP_pkey_ed25519()), EVP_PKEY_free);
        require(ca_key != nullptr);
        std::unique_ptr<X509, decltype(&X509_free)> cert(X509_new(), X509_free);
        require(cert && X509_set_version(cert.get(), 2) == 1 && ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert.get()), 7) == 1);
        require(X509_gmtime_adj(X509_getm_notBefore(cert.get()), -60) &&
               X509_gmtime_adj(X509_getm_notAfter(cert.get()), 86400 * 90));
        require(X509_set_pubkey(cert.get(), pub.get()) == 1);
        require(X509_set_subject_name(cert.get(), X509_REQ_get_subject_name(req.get())) == 1);
        require(X509_set_issuer_name(cert.get(), X509_REQ_get_subject_name(req.get())) == 1);
        require(X509_sign(cert.get(), ca_key.get(), nullptr) > 0);
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(BIO_new(BIO_s_mem()), BIO_free);
        require(bio && PEM_write_bio_X509(bio.get(), cert.get()) == 1);
        char* data = nullptr;
        auto len = BIO_get_mem_data(bio.get(), &data);
        return std::string(data, static_cast<std::size_t>(len));
    }

    struct MockAcmeServer {
        std::string override_cert_pem;
        std::string issued_cert_pem;
        std::string alpn_cert_pem;
        std::string http_token, http_key_auth;
        std::string dns_domain, dns_txt;
        std::string order_status = "pending";
        unsigned pending_polls_before_ready = 0;
        unsigned processing_polls_before_valid = 0;
        unsigned order_polls = 0;
        unsigned post_fin_polls = 0;
        unsigned finalize_calls = 0;
        bool finalized = false;
        unsigned challenge_acks = 0;

        auto exchange(acme::HttpRequest const& req) -> std::expected<acme::HttpResponse, std::string> {
            using R = acme::HttpResponse;
            if (req.method == "GET" && req.url == "https://mock.acme/dir")
                return R{200, "n1", {}, R"({"newNonce":"https://mock.acme/nonce","newAccount":"https://mock.acme/acc","newOrder":"https://mock.acme/order"})"};
            if (req.method == "HEAD" && req.url == "https://mock.acme/nonce")
                return R{200, "n2", {}, {}};
            if (req.url == "https://mock.acme/acc")
                return R{201, "n3", "https://mock.acme/acct/1", R"({"status":"valid"})"};
            if (req.url == "https://mock.acme/order")
                return R{201, "n4", "https://mock.acme/order/1",
                    R"({"status":"pending","authorizations":["https://mock.acme/authz/1"],"finalize":"https://mock.acme/fin/1"})"};
            if (req.url == "https://mock.acme/authz/1")
                return R{200, "n5", {},
                    R"({"identifier":{"type":"dns","value":"edge.example.com"},"status":"pending","challenges":[{"type":"http-01","url":"https://mock.acme/ch/http","token":"tokHTTP","status":"pending"},{"type":"tls-alpn-01","url":"https://mock.acme/ch/alpn","token":"tokALPN","status":"pending"},{"type":"dns-01","url":"https://mock.acme/ch/dns","token":"tokDNS","status":"pending"}]})"};
            if (req.url.starts_with("https://mock.acme/ch/")) {
                ++challenge_acks;
                order_status = (pending_polls_before_ready == 0) ? "ready" : "pending";
                return R{200, "n6", {}, R"({"status":"valid"})"};
            }
            if (req.url == "https://mock.acme/fin/1") {
                ++finalize_calls;
                finalized = true;
                require(req.body.contains("signature") && req.body.contains("protected"));
                auto pay = acme::base64url_decode(extract_json_str(req.body, "payload"));
                require(pay.has_value());
                auto csr_der = acme::base64url_decode(
                    extract_json_str({reinterpret_cast<char const*>(pay->data()), pay->size()}, "csr"));
                require(csr_der.has_value());
                issued_cert_pem = override_cert_pem.empty() ? sign_cert_from_csr_der(*csr_der) : override_cert_pem;
                if (processing_polls_before_valid == 0) {
                    order_status = "valid";
                    return R{200, "n7", "https://mock.acme/order/1",
                        R"({"status":"valid","finalize":"https://mock.acme/fin/1","certificate":"https://mock.acme/cert/1"})"};
                }
                order_status = "processing";
                return R{200, "n7", "https://mock.acme/order/1",
                    R"({"status":"processing","finalize":"https://mock.acme/fin/1"})"};
            }
            if (req.url == "https://mock.acme/order/1") {
                ++order_polls;
                if (!finalized && pending_polls_before_ready > 0 && order_polls > pending_polls_before_ready)
                    order_status = "ready";
                if (finalized && order_status == "processing") {
                    ++post_fin_polls;
                    if (post_fin_polls > processing_polls_before_valid) order_status = "valid";
                }
                auto body = (order_status == "valid")
                    ? std::string(R"({"status":"valid","finalize":"https://mock.acme/fin/1","certificate":"https://mock.acme/cert/1"})")
                    : std::format(R"({{"status":"{}","finalize":"https://mock.acme/fin/1"}})", order_status);
                return R{200, "n8", "https://mock.acme/order/1", std::move(body)};
            }
            if (req.url == "https://mock.acme/cert/1")
                return R{200, "n9", {}, issued_cert_pem};
            return std::unexpected("unexpected URL");
        }
    };

    auto write_file_mode(std::filesystem::path const& p, std::string_view text, bool priv) -> void {
        std::ofstream(p, std::ios::binary | std::ios::trunc).write(text.data(), static_cast<std::streamsize>(text.size()));
        if (priv) {
            std::filesystem::permissions(p, std::filesystem::perms::owner_read | std::filesystem::perms::owner_write,
                std::filesystem::perm_options::replace);
        }
    }
}

int main() {
    check_csr_dns_names();
    auto key = acme::EcAccountKey::generate_p256();
    require(key.has_value());
    auto reloaded = acme::EcAccountKey::from_pem(key->to_pem());
    require(reloaded.has_value() && *reloaded->jwk_thumbprint() == *key->jwk_thumbprint());

    auto alpn_dig = key->tls_alpn01_digest("tokALPN");
    require(alpn_dig.has_value());
    auto sample_cert = acme::generate_alpn01_cert("edge.example.com", *alpn_dig);
    require(sample_cert.has_value() && sample_cert->cert_pem.contains("BEGIN CERTIFICATE"));
    {
        std::unique_ptr<BIO, decltype(&BIO_free)> bio(
            BIO_new_mem_buf(sample_cert->cert_pem.data(), static_cast<int>(sample_cert->cert_pem.size())), BIO_free);
        require(bio);
        std::unique_ptr<X509, decltype(&X509_free)> cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), X509_free);
        require(cert);
        require_dns_san(X509_get0_extensions(cert.get()), std::array{std::string("edge.example.com")});
        require(!acme::generate_alpn01_cert(std::string_view("edge\0.example", 13), *alpn_dig));
    }
    require(acme::verify_cert_key_pair(sample_cert->cert_pem, sample_cert->key_pem).has_value());
    auto sample_cert2 = acme::generate_alpn01_cert("edge.example.com", *alpn_dig);
    require(sample_cert2.has_value());
    require(!acme::verify_cert_key_pair(sample_cert->cert_pem, sample_cert2->key_pem).has_value());
    auto now_ep = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();

    auto tmp_dir = std::filesystem::temp_directory_path() / std::format("nexus_acme_unit_test_{}_{}",
        std::chrono::steady_clock::now().time_since_epoch().count(), std::random_device{}());
    for (auto ch_type : {acme::ChallengeType::http01, acme::ChallengeType::tls_alpn01, acme::ChallengeType::dns01}) {
        MockAcmeServer srv{};
        acme::CertificateStore store;
        std::filesystem::remove_all(tmp_dir);

        acme::AcmeConfig cfg{
            .directory_url = "https://mock.acme/dir", .domains = {"edge.example.com"},
            .email = "ops@example.com", .challenge = ch_type, .state_dir = tmp_dir,
            .renew_before_seconds = 3600, .poll_initial_backoff_ms = 0,
        };
        bool published = false;
        acme::ChallengeHooks hooks{
            .publish_http01 = [&](std::string_view t, std::string_view ka) { srv.http_token = t; srv.http_key_auth = ka; return true; },
            .publish_alpn01 = [&](std::string_view, std::string_view cp, std::string_view) { srv.alpn_cert_pem = cp; return true; },
            .publish_dns01 = [&](std::string_view d, std::string_view txt) { srv.dns_domain = d; srv.dns_txt = txt; return true; },
            .publish_certificate = [&](acme::CertificateBundle const& b) -> std::expected<void, std::string> {
                require(acme::verify_cert_key_pair(b.cert_pem, b.key_pem).has_value());
                published = true;
                return {};
            },
        };
        auto ok = acme::ensure_certificate(cfg, store, *key,
            [&](acme::HttpRequest const& req) { return srv.exchange(req); }, hooks, now_ep);
        require(ok.has_value() && *ok && srv.finalized && srv.challenge_acks == 1 && published);
        auto cur = store.current();
        require(cur && cur->cert_pem == srv.issued_cert_pem && !cur->key_pem.empty());
        require(acme::verify_cert_key_pair(cur->cert_pem, cur->key_pem).has_value());
        require(!store.needs_renewal(now_ep, 3600));
        require(store.needs_renewal(cur->not_after_epoch - 100, 3600));

        auto disk = acme::CertificateStore::load_from_dir(tmp_dir);
        require(disk.has_value() && disk->cert_pem == srv.issued_cert_pem && disk->key_pem == cur->key_pem);
        std::filesystem::remove_all(tmp_dir);
    }

    // R6 P1-3: Mismatched certificate returned by CA must be rejected before publish, disk save, or store install.
    {
        std::filesystem::remove_all(tmp_dir);
        MockAcmeServer bad_srv{.override_cert_pem = sample_cert->cert_pem};
        acme::CertificateStore store;
        acme::AcmeConfig cfg{
            .directory_url = "https://mock.acme/dir", .domains = {"edge.example.com"},
            .email = "ops@example.com", .challenge = acme::ChallengeType::http01,
            .state_dir = tmp_dir, .renew_before_seconds = 3600, .poll_initial_backoff_ms = 0,
        };
        bool published = false;
        acme::ChallengeHooks hooks{
            .publish_http01 = [&](std::string_view, std::string_view) { return true; },
            .publish_certificate = [&](acme::CertificateBundle const&) -> std::expected<void, std::string> {
                published = true;
                return {};
            },
        };
        auto res = acme::ensure_certificate(cfg, store, *key,
            [&](acme::HttpRequest const& req) { return bad_srv.exchange(req); }, hooks, now_ep);
        require(!res.has_value() && res.error().contains("does not match private key"));
        require(!published && !store.current() && store.needs_renewal(now_ep, 3600));
        require(!acme::CertificateStore::load_from_dir(tmp_dir).has_value());
    }

    // R6 P1-3: Live publish failure propagates and prevents disk commit or advancing renewal state.
    {
        std::filesystem::remove_all(tmp_dir);
        MockAcmeServer srv{};
        acme::CertificateStore store;
        acme::AcmeConfig cfg{
            .directory_url = "https://mock.acme/dir", .domains = {"edge.example.com"},
            .email = "ops@example.com", .challenge = acme::ChallengeType::http01,
            .state_dir = tmp_dir, .renew_before_seconds = 3600, .poll_initial_backoff_ms = 0,
        };
        acme::ChallengeHooks hooks{
            .publish_http01 = [&](std::string_view, std::string_view) { return true; },
            .publish_certificate = [&](acme::CertificateBundle const&) -> std::expected<void, std::string> {
                return std::unexpected("live TLS swap rejected");
            },
        };
        auto res = acme::ensure_certificate(cfg, store, *key,
            [&](acme::HttpRequest const& req) { return srv.exchange(req); }, hooks, now_ep);
        require(!res.has_value() && res.error().contains("live TLS swap rejected"));
        require(!store.current() && store.needs_renewal(now_ep, 3600));
        require(!acme::CertificateStore::load_from_dir(tmp_dir).has_value());
    }

    // R6 P1-3: Cold-start load_from_dir only reads paired credential.pem (split files are ignored)
    // and rejects mismatched credential.pem; existing valid gen 1 survives failed mismatched renewal.
    {
        std::filesystem::remove_all(tmp_dir);
        std::filesystem::create_directories(tmp_dir);
        write_file_mode(tmp_dir / "fullchain.pem", sample_cert->cert_pem, false);
        write_file_mode(tmp_dir / "privkey.pem", sample_cert->key_pem, true);
        require(!acme::CertificateStore::load_from_dir(tmp_dir).has_value());

        write_file_mode(tmp_dir / "credential.pem", sample_cert2->key_pem + "\n" + sample_cert->cert_pem, true);
        require(!acme::CertificateStore::load_from_dir(tmp_dir).has_value());

        std::filesystem::remove_all(tmp_dir);
        MockAcmeServer gen1_srv{};
        acme::CertificateStore store;
        acme::AcmeConfig cfg{
            .directory_url = "https://mock.acme/dir", .domains = {"edge.example.com"},
            .email = "ops@example.com", .challenge = acme::ChallengeType::http01,
            .state_dir = tmp_dir, .renew_before_seconds = 3600, .poll_initial_backoff_ms = 0,
        };
        acme::ChallengeHooks hooks{.publish_http01 = [&](std::string_view, std::string_view) { return true; }};
        auto r1 = acme::ensure_certificate(cfg, store, *key,
            [&](acme::HttpRequest const& req) { return gen1_srv.exchange(req); }, hooks, now_ep);
        require(r1.has_value() && *r1);
        auto gen1 = store.current();
        require(gen1 != nullptr);

        // Renew near expiry with a mismatched gen 2 cert -> must fail and preserve gen 1 on disk & in store.
        MockAcmeServer gen2_bad{.override_cert_pem = sample_cert->cert_pem};
        auto r2 = acme::ensure_certificate(cfg, store, *key,
            [&](acme::HttpRequest const& req) { return gen2_bad.exchange(req); }, hooks, gen1->not_after_epoch - 60);
        require(!r2.has_value());
        require(store.current() && store.current()->cert_pem == gen1->cert_pem && store.current()->key_pem == gen1->key_pem);
        auto reloaded_gen1 = acme::CertificateStore::load_from_dir(tmp_dir);
        require(reloaded_gen1 && reloaded_gen1->cert_pem == gen1->cert_pem && reloaded_gen1->key_pem == gen1->key_pem);
        std::filesystem::remove_all(tmp_dir);
    }

    // R6 P2-3: Slow order staying pending for 15 polls (> old 10-poll limit) transitions to ready -> calls finalize ONCE -> processing -> valid.
    {
        std::filesystem::remove_all(tmp_dir);
        MockAcmeServer slow_srv{.pending_polls_before_ready = 15, .processing_polls_before_valid = 2};
        acme::CertificateStore store;
        acme::AcmeConfig cfg{
            .directory_url = "https://mock.acme/dir", .domains = {"edge.example.com"},
            .email = "ops@example.com", .challenge = acme::ChallengeType::http01,
            .state_dir = tmp_dir, .renew_before_seconds = 3600,
            .max_poll_attempts = 30, .poll_initial_backoff_ms = 1, .poll_max_backoff_ms = 4, .poll_deadline_ms = 5000,
        };
        acme::ChallengeHooks hooks{.publish_http01 = [&](std::string_view, std::string_view) { return true; }};
        auto ok = acme::ensure_certificate(cfg, store, *key,
            [&](acme::HttpRequest const& req) { return slow_srv.exchange(req); }, hooks, now_ep);
        require(ok.has_value() && *ok && slow_srv.finalize_calls == 1 && slow_srv.order_polls >= 16 &&
               store.current() && acme::verify_cert_key_pair(store.current()->cert_pem, store.current()->key_pem).has_value());
        std::filesystem::remove_all(tmp_dir);
    }

    // R6 P2-3: Order stuck pending past poll_deadline_ms exits cleanly with error.
    {
        MockAcmeServer stuck_srv{.pending_polls_before_ready = 9999};
        acme::CertificateStore store;
        acme::AcmeConfig cfg{
            .directory_url = "https://mock.acme/dir", .domains = {"edge.example.com"},
            .email = "ops@example.com", .challenge = acme::ChallengeType::http01,
            .max_poll_attempts = 200, .poll_initial_backoff_ms = 5, .poll_max_backoff_ms = 15, .poll_deadline_ms = 50,
        };
        acme::ChallengeHooks hooks{.publish_http01 = [&](std::string_view, std::string_view) { return true; }};
        auto res = acme::ensure_certificate(cfg, store, *key,
            [&](acme::HttpRequest const& req) { return stuck_srv.exchange(req); }, hooks, now_ep);
        require(!res.has_value() && !stuck_srv.finalized && !store.current());
    }

    // Phase 4: ACME P-384 account key (ES384 JWS) & P-384 leaf CSR rotation end-to-end.
    {
        auto p384 = acme::EcAccountKey::generate_p384();
        require(p384.has_value() && p384->key_type() == acme::KeyType::p384 && p384->jws_alg() == "ES384");
        require(p384->jwk_json().contains("\"crv\":\"P-384\""));
        auto reloaded = acme::EcAccountKey::from_pem(p384->to_pem());
        require(reloaded.has_value() && reloaded->key_type() == acme::KeyType::p384 &&
               reloaded->jwk_json() == p384->jwk_json());
        auto sig = reloaded->sign_raw({reinterpret_cast<std::uint8_t const*>("es384-test"), 10});
        require(sig.has_value() && sig->size() == 96);
        auto jws = acme::sign_jws(*reloaded, "https://mock.acme/order", "n-p384", "{}");
        require(jws.has_value() && jws->contains("\"protected\""));
        std::vector<std::string> p384_domains{"p384.example.com"};
        auto csr384 = acme::generate_csr_p384(p384_domains);
        require(csr384.has_value() && !csr384->csr_der_base64url.empty() && !csr384->key_pem.empty());

        std::filesystem::remove_all(tmp_dir);
        MockAcmeServer p384_srv{};
        acme::CertificateStore store;
        acme::AcmeConfig cfg{
            .directory_url = "https://mock.acme/dir", .domains = {"edge.example.com"},
            .email = "ops@example.com", .challenge = acme::ChallengeType::http01,
            .state_dir = tmp_dir, .renew_before_seconds = 3600, .poll_initial_backoff_ms = 0,
            .key_type = acme::KeyType::p384,
        };
        acme::ChallengeHooks hooks{.publish_http01 = [&](std::string_view, std::string_view) { return true; }};
        auto issued = acme::ensure_certificate(cfg, store, *reloaded,
            [&](acme::HttpRequest const& req) { return p384_srv.exchange(req); }, hooks, now_ep);
        require(issued.has_value() && *issued && store.current() != nullptr);
        require(acme::verify_cert_key_pair(store.current()->cert_pem, store.current()->key_pem).has_value());
        // Wave 8: SAN renewal verification — matching domain does not renew; added domain triggers renewal!
        std::vector<std::string> same_dom{"edge.example.com"};
        std::vector<std::string> extra_dom{"edge.example.com", "extra.example.com"};
        require(!store.needs_renewal(now_ep, 3600, same_dom));
        require(store.needs_renewal(now_ep, 3600, extra_dom));
        auto reloaded_disk = acme::CertificateStore::load_from_dir(tmp_dir);
        require(reloaded_disk && !reloaded_disk->domains.empty());
        std::filesystem::remove_all(tmp_dir);
    }

    std::println("ACME unit tests (HTTP-01 / TLS-ALPN-01 / DNS-01 / CSR P-256 & P-384 / R6 P1-3 / R6 P2-3) passed");
    return 0;
}
