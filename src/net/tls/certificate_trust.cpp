module;
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/mem.h>
module tls.certificate_trust;
import crypto.backend_errors;
import crypto;
import std;

namespace tls {
    namespace detail {
        inline constexpr std::array<std::uint8_t, 8> kOsDelegatedSentinel{
            'N', 'X', 'O', 'S', 'T', 'R', 'S', 'T'
        };

        auto os_delegated_anchor_view() noexcept -> std::span<std::uint8_t const> {
            return std::span<std::uint8_t const>(kOsDelegatedSentinel);
        }

        auto is_os_delegated_anchor(std::span<std::uint8_t const> anchor) noexcept -> bool {
            return anchor.data() == kOsDelegatedSentinel.data() && anchor.size() == kOsDelegatedSentinel.size();
        }

        auto make_os_delegated_trust_anchors() -> SharedTrustAnchors {
            auto anchors = std::make_shared<TrustAnchors>();
            anchors->views.push_back(os_delegated_anchor_view());
            anchors->valid_limits = true;
            return anchors;
        }
    }

    TrustAnchors::TrustAnchors(std::vector<std::vector<std::uint8_t>> certs)
        : certificates(std::move(certs)) {
        static std::atomic<std::uint64_t> next_cache_id{1};
        views.reserve(certificates.size());
        bool ok = !certificates.empty() && certificates.size() <= 1024;
        std::size_t sum = 0;
        for (auto const& cert : certificates) {
            views.emplace_back(cert);
            if (cert.empty() || cert.size() > 1048576 || cert.size() > 4194304 - sum) ok = false;
            else sum += cert.size();
        }
        total_bytes = sum;
        valid_limits = ok;
        cache_id = ok ? next_cache_id.fetch_add(1, std::memory_order_relaxed) : 0;
    }

    auto make_shared_trust_anchors(std::vector<std::vector<std::uint8_t>> certificates) -> SharedTrustAnchors {
        return std::make_shared<TrustAnchors const>(std::move(certificates));
    }

    auto make_shared_trust_anchors(std::span<std::span<std::uint8_t const> const> certificates) -> SharedTrustAnchors {
        std::vector<std::vector<std::uint8_t>> copies;
        copies.reserve(certificates.size());
        for (auto cert : certificates) copies.emplace_back(cert.begin(), cert.end());
        return std::make_shared<TrustAnchors const>(std::move(copies));
    }

    auto trust_anchor_views(SharedTrustAnchors const& anchors) noexcept -> std::span<std::span<std::uint8_t const> const> {
        return anchors ? std::span<std::span<std::uint8_t const> const>(anchors->views)
                       : std::span<std::span<std::uint8_t const> const>{};
    }

    namespace detail {
        auto parse_trust_bundle_raw(std::string_view pem, bool skip_duplicates)
            -> std::expected<ParsedTrustBundle, TrustBundleError> {
            constexpr std::size_t max_bytes=4194304, max_cert=1048576, max_count=1024;
            constexpr std::string_view begin="-----BEGIN CERTIFICATE-----", end="-----END CERTIFICATE-----";
            if (pem.empty()) return std::unexpected(TrustBundleError::invalid_input);
            if (pem.size()>max_bytes) return std::unexpected(TrustBundleError::limit_exceeded);
            auto whitespace=[](char c) { return c==' ' || c=='\t' || c=='\r' || c=='\n'; };
            ParsedTrustBundle out;
            auto& result = out.certificates;
            std::size_t total=0;
            while (true) {
                while (true) {
                    while (!pem.empty() && whitespace(pem.front())) pem.remove_prefix(1);
                    if (pem.empty() || pem.front()!='#') break;
                    auto newline=pem.find('\n'); auto comment=pem.substr(0,newline);
                    if (std::ranges::any_of(comment,[](unsigned char c) { return c<0x20 && c!='\t' && c!='\r'; })) return std::unexpected(TrustBundleError::invalid_pem);
                    pem.remove_prefix(newline==std::string_view::npos ? pem.size() : newline+1);
                }
                if (pem.empty()) break;
                if (!pem.starts_with(begin)) return std::unexpected(TrustBundleError::invalid_pem);
                auto pos=pem.find(end,begin.size());
                if (pos==std::string_view::npos) return std::unexpected(TrustBundleError::invalid_pem);
                auto block=pem.substr(0,pos+end.size());
                auto body=block.substr(begin.size(),pos-begin.size());
                if (std::ranges::any_of(body,[&](char c) { return !whitespace(c) && !(c>='A' && c<='Z') && !(c>='a' && c<='z') && !(c>='0' && c<='9') && c!='+' && c!='/' && c!='='; }))
                    return std::unexpected(TrustBundleError::invalid_pem);
                if (result.size()==max_count || block.size()>max_cert*2) return std::unexpected(TrustBundleError::limit_exceeded);
                std::unique_ptr<BIO,decltype(&BIO_free)> bio(BIO_new_mem_buf(block.data(),static_cast<int>(block.size())),BIO_free);
                if (!bio) return std::unexpected(TrustBundleError::io_error);
                std::uint8_t* raw=nullptr; long raw_size=0;
                if (!PEM_bytes_read_bio(&raw,&raw_size,nullptr,PEM_STRING_X509,bio.get(),nullptr,nullptr)) return std::unexpected(TrustBundleError::invalid_certificate);
                std::unique_ptr<std::uint8_t,decltype(&OPENSSL_free)> decoded(raw,OPENSSL_free);
                if (raw_size<=0) return std::unexpected(TrustBundleError::invalid_certificate);
                if (static_cast<std::size_t>(raw_size)>max_cert) return std::unexpected(TrustBundleError::limit_exceeded);
                auto read_cursor=static_cast<std::uint8_t const*>(decoded.get());
                std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&read_cursor,raw_size),X509_free);
                if (!cert || read_cursor!=decoded.get()+raw_size) return std::unexpected(TrustBundleError::invalid_certificate);
                auto size=i2d_X509(cert.get(),nullptr);
                if (size<=0) return std::unexpected(TrustBundleError::invalid_certificate);
                if (static_cast<std::size_t>(size)>max_cert || static_cast<std::size_t>(size)>max_bytes-total) return std::unexpected(TrustBundleError::limit_exceeded);
                std::vector<std::uint8_t> der(static_cast<std::size_t>(size)); auto cursor=der.data();
                if (i2d_X509(cert.get(),&cursor)!=size) return std::unexpected(TrustBundleError::invalid_certificate);
                if (std::ranges::find(result,der)!=result.end()) {
                    if (!skip_duplicates) return std::unexpected(TrustBundleError::invalid_certificate);
                    out.had_duplicates = true;
                } else {
                    total+=der.size(); result.push_back(std::move(der));
                }
                pem.remove_prefix(block.size());
            }
            if (result.empty()) return std::unexpected(TrustBundleError::invalid_input);
            return out;
        }
    }

    auto parse_trust_bundle(std::string_view pem) -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto parsed = detail::parse_trust_bundle_raw(pem, false);
        if (!parsed) return std::unexpected(parsed.error());
        return std::move(parsed->certificates);
    }
    namespace {
        using StorePtr = std::unique_ptr<X509_STORE, decltype(&X509_STORE_free)>;
        struct CachedTrustStore {
            std::uint64_t id = 0;
            std::uint64_t stamp = 0;
            std::weak_ptr<TrustAnchors const> owner;
            StorePtr store{nullptr, X509_STORE_free};
        };

        auto build_x509_store(std::span<std::span<std::uint8_t const> const> anchors,
                              crypto::BackendErrors& backend_errors)
            -> std::expected<StorePtr, CertificateTrustError> {
            using Cert = std::unique_ptr<X509, decltype(&X509_free)>;
            StorePtr store(X509_STORE_new(), X509_STORE_free);
            if (!store) return std::unexpected(CertificateTrustError::crypto_error);
            for (auto der : anchors) {
                auto cursor = der.data();
                Cert cert(d2i_X509(nullptr, &cursor, static_cast<long>(der.size())), X509_free);
                bool const alloc_fail = backend_errors.allocation_failed();
                if (alloc_fail || !cert || cursor != der.data() + der.size()) {
                    return std::unexpected(alloc_fail || backend_errors.allocation_failed()
                        ? CertificateTrustError::crypto_error : CertificateTrustError::invalid_certificate);
                }
                if (X509_STORE_add_cert(store.get(), cert.get()) != 1)
                    return std::unexpected(CertificateTrustError::crypto_error);
            }
            return store;
        }

        auto cached_x509_store(SharedTrustAnchors const& anchors, crypto::BackendErrors& backend_errors)
            -> std::expected<X509_STORE*, CertificateTrustError> {
            thread_local std::array<CachedTrustStore, 4> cache;
            thread_local std::uint64_t clock = 0;
            auto const id = anchors->cache_id;
            std::size_t victim = 0;
            std::uint64_t oldest = std::numeric_limits<std::uint64_t>::max();
            for (std::size_t i = 0; i < cache.size(); ++i) {
                auto& entry = cache[i];
                if (entry.store && entry.owner.expired()) {
                    entry.store.reset();
                    entry.id = 0;
                    entry.stamp = 0;
                }
                if (entry.store && entry.id == id) {
                    entry.stamp = ++clock;
                    return entry.store.get();
                }
                if (!entry.store) {
                    victim = i;
                    oldest = 0;
                } else if (entry.stamp < oldest) {
                    oldest = entry.stamp;
                    victim = i;
                }
            }
            auto built = build_x509_store(anchors->views, backend_errors);
            if (!built) return std::unexpected(built.error());
            auto& slot = cache[victim];
            slot.id = id;
            slot.stamp = ++clock;
            slot.owner = anchors;
            slot.store = std::move(*built);
            return slot.store.get();
        }

        auto verify_server_certificate_chain_impl(
            std::span<std::span<std::uint8_t const> const> chain,
            std::span<std::span<std::uint8_t const> const> anchors,
            SharedTrustAnchors const* shared_anchors,
            PeerNameKind kind,
            std::span<std::uint8_t const> name,
            std::int64_t now,
            std::span<std::array<std::uint8_t,32> const> pins) -> std::expected<void, CertificateTrustError> {
        constexpr std::size_t max_cert = 1048576, max_total = 4194304;
        if (chain.empty() || chain.size() > 16 || anchors.empty() || anchors.size() > 1024 || name.empty())
            return std::unexpected(CertificateTrustError::invalid_input);
        if (kind == PeerNameKind::dns) {
            if (name.size() > 253 || std::ranges::any_of(name, [](auto c) { return c <= 0x20 || c >= 0x7f; }))
                return std::unexpected(CertificateTrustError::invalid_input);
        } else if (kind != PeerNameKind::ip || (name.size() != 4 && name.size() != 16))
            return std::unexpected(CertificateTrustError::invalid_input);
        bool const os_delegated = (anchors.size() == 1 && detail::is_os_delegated_anchor(anchors[0]));
        std::size_t total = 0;
        for (auto der : chain) {
            if (der.empty() || der.size() > max_cert || der.size() > max_total - total)
                return std::unexpected(CertificateTrustError::invalid_input);
            total += der.size();
        }
        if (!os_delegated) {
            if (shared_anchors && *shared_anchors && (*shared_anchors)->valid_limits) {
                if ((*shared_anchors)->total_bytes > max_total - total)
                    return std::unexpected(CertificateTrustError::invalid_input);
                total += (*shared_anchors)->total_bytes;
            } else {
                for (auto der : anchors) {
                    if (der.empty() || der.size() > max_cert || der.size() > max_total - total)
                        return std::unexpected(CertificateTrustError::invalid_input);
                    total += der.size();
                }
            }
        }
        crypto::BackendErrors backend_errors;
        using Cert = std::unique_ptr<X509, decltype(&X509_free)>;
        std::vector<Cert> certs;
        bool parse_allocation_failed=false;
        auto parse = [&](auto der) {
            auto cursor = der.data();
            Cert cert(d2i_X509(nullptr, &cursor, static_cast<long>(der.size())), X509_free);
            parse_allocation_failed=backend_errors.allocation_failed();
            if (parse_allocation_failed || !cert || cursor != der.data() + der.size()) return false;
            certs.push_back(std::move(cert)); return true;
        };
        for (auto der : chain) if (!parse(der)) return std::unexpected(parse_allocation_failed || backend_errors.allocation_failed() ? CertificateTrustError::crypto_error : CertificateTrustError::invalid_certificate);
        auto check_pins = [&](auto get_count, auto get_at) -> std::expected<void, CertificateTrustError> {
            if (pins.empty()) return {};
            bool matched = false;
            auto match = [&](auto encode, auto* value) -> bool {
                std::uint8_t* bytes = nullptr;
                auto size = encode(value, &bytes);
                std::unique_ptr<std::uint8_t, decltype(&OPENSSL_free)> memory(bytes, OPENSSL_free);
                if (size <= 0 || !bytes) return false;
                auto hash = crypto::digest(crypto::Hash::sha256, {bytes, static_cast<std::size_t>(size)});
                if (!hash) return false;
                for (auto const& pin : pins) matched |= crypto::constant_time_equal(pin, *hash);
                return true;
            };
            auto const n = get_count();
            for (std::size_t i = 0; i < n; ++i) {
                auto* cert = get_at(i);
                if (!match(i2d_X509, cert) || !match(i2d_X509_PUBKEY, X509_get_X509_PUBKEY(cert)))
                    return std::unexpected(CertificateTrustError::crypto_error);
            }
            if (!matched) return std::unexpected(CertificateTrustError::verification_failed);
            return {};
        };
        auto verify_leaf_pin_only = [&]() -> std::expected<void, CertificateTrustError> {
            if (pins.empty()) return std::unexpected(CertificateTrustError::verification_failed);
            auto* leaf = certs[0].get();
            if (X509_cmp_time_posix(X509_get0_notBefore(leaf), now) >= 0 ||
                X509_cmp_time_posix(X509_get0_notAfter(leaf), now) <= 0)
                return std::unexpected(CertificateTrustError::verification_failed);
            return check_pins([]() { return std::size_t{1}; }, [leaf](std::size_t) { return leaf; });
        };
        if (os_delegated) {
            int const san_ok = (kind == PeerNameKind::dns)
                ? X509_check_host(certs[0].get(), reinterpret_cast<char const*>(name.data()), name.size(),
                                  X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, nullptr)
                : X509_check_ip(certs[0].get(), name.data(), name.size(), 0);
            if (san_ok < 0) return std::unexpected(CertificateTrustError::crypto_error);
            if (san_ok != 1) return verify_leaf_pin_only();
            auto os_res = detail::verify_server_certificate_chain_os(chain, kind, name, now);
            if (!os_res) {
                if (os_res.error() == CertificateTrustError::verification_failed && !pins.empty())
                    return verify_leaf_pin_only();
                return std::unexpected(os_res.error());
            }
            if (pins.empty()) return {};
            if (os_res->empty() || os_res->size() > 32) return std::unexpected(CertificateTrustError::verification_failed);
            std::vector<Cert> verified_certs;
            verified_certs.reserve(os_res->size());
            for (auto const& raw_der : *os_res) {
                if (raw_der.empty() || raw_der.size() > max_cert)
                    return std::unexpected(CertificateTrustError::invalid_certificate);
                auto cursor = raw_der.data();
                Cert vc(d2i_X509(nullptr, &cursor, static_cast<long>(raw_der.size())), X509_free);
                if (backend_errors.allocation_failed()) return std::unexpected(CertificateTrustError::crypto_error);
                if (!vc || cursor != raw_der.data() + raw_der.size())
                    return std::unexpected(CertificateTrustError::invalid_certificate);
                verified_certs.push_back(std::move(vc));
            }
            return check_pins([&]() { return verified_certs.size(); }, [&](std::size_t i) { return verified_certs[i].get(); });
        }
        auto chain_size = certs.size();
        StorePtr owned_store(nullptr, X509_STORE_free);
        X509_STORE* active_store = nullptr;
        if (shared_anchors && *shared_anchors && (*shared_anchors)->cache_id != 0) {
            auto cached = cached_x509_store(*shared_anchors, backend_errors);
            if (!cached) return std::unexpected(cached.error());
            active_store = *cached;
        } else {
            auto built = build_x509_store(anchors, backend_errors);
            if (!built) return std::unexpected(built.error());
            owned_store = std::move(*built);
            active_store = owned_store.get();
        }
        std::unique_ptr<STACK_OF(X509), decltype(&sk_X509_free)> intermediates(sk_X509_new_null(), sk_X509_free);
        std::unique_ptr<X509_STORE_CTX, decltype(&X509_STORE_CTX_free)> ctx(X509_STORE_CTX_new(), X509_STORE_CTX_free);
        if (!active_store || !intermediates || !ctx) return std::unexpected(CertificateTrustError::crypto_error);
        for (std::size_t i = 1; i < chain_size; ++i)
            if (!sk_X509_push(intermediates.get(), certs[i].get())) return std::unexpected(CertificateTrustError::crypto_error);
        if (X509_STORE_CTX_init(ctx.get(), active_store, certs[0].get(), intermediates.get()) != 1)
            return std::unexpected(CertificateTrustError::crypto_error);
        auto param = X509_STORE_CTX_get0_param(ctx.get());
        X509_VERIFY_PARAM_set_depth(param, 8);
        X509_VERIFY_PARAM_set_time_posix(param, now);
        X509_VERIFY_PARAM_set_hostflags(param, X509_CHECK_FLAG_NEVER_CHECK_SUBJECT);
        if (X509_VERIFY_PARAM_set_purpose(param, X509_PURPOSE_SSL_SERVER) != 1 ||
            (kind == PeerNameKind::dns ? X509_VERIFY_PARAM_set1_host(param, reinterpret_cast<char const*>(name.data()), name.size())
                                       : X509_VERIFY_PARAM_set1_ip(param, name.data(), name.size())) != 1)
            return std::unexpected(CertificateTrustError::crypto_error);
        if (X509_verify_cert(ctx.get()) != 1) {
            auto const err = X509_STORE_CTX_get_error(ctx.get());
            if (err == X509_V_ERR_OUT_OF_MEM || backend_errors.allocation_failed())
                return std::unexpected(CertificateTrustError::crypto_error);
            if (!pins.empty()) return verify_leaf_pin_only();
            return std::unexpected(CertificateTrustError::verification_failed);
        }
        if (!pins.empty()) {
            auto* verified=X509_STORE_CTX_get0_chain(ctx.get());
            if (!verified) return std::unexpected(CertificateTrustError::crypto_error);
            return check_pins(
                [verified]() -> std::size_t { return static_cast<std::size_t>(sk_X509_num(verified)); },
                [verified](std::size_t i) -> X509* { return sk_X509_value(verified, static_cast<int>(i)); });
        }
        return {};
        }
    }

    auto verify_server_certificate_chain(std::span<std::span<std::uint8_t const> const> chain,
        std::span<std::span<std::uint8_t const> const> anchors, PeerNameKind kind,
        std::span<std::uint8_t const> name, std::int64_t now, std::span<std::array<std::uint8_t,32> const> pins)
        -> std::expected<void, CertificateTrustError> {
        return verify_server_certificate_chain_impl(chain, anchors, nullptr, kind, name, now, pins);
    }

    auto verify_server_certificate_chain(std::span<std::span<std::uint8_t const> const> chain,
        SharedTrustAnchors const& anchors, PeerNameKind kind,
        std::span<std::uint8_t const> name, std::int64_t now, std::span<std::array<std::uint8_t,32> const> pins)
        -> std::expected<void, CertificateTrustError> {
        return verify_server_certificate_chain_impl(chain, trust_anchor_views(anchors), &anchors, kind, name, now, pins);
    }

    auto load_trust_bundle(std::string_view path) -> std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError> {
        auto loaded = load_shared_trust_bundle(path);
        return loaded ? std::expected<std::vector<std::vector<std::uint8_t>>, TrustBundleError>((*loaded)->certificates) : std::unexpected(loaded.error());
    }
}
