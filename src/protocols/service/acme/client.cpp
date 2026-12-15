module acme.client;
import std;
import coro.async_scheduler;
import glaze;

namespace acme {
    namespace detail {
        struct DirectoryWire { std::string newNonce, newAccount, newOrder; };
        struct IdentifierWire { std::string type, value; };
        struct OrderReqWire { std::vector<IdentifierWire> identifiers; };
        struct ChallengeWire { std::string type, url, token, status; };
        struct AuthzWire { IdentifierWire identifier; std::string status; std::vector<ChallengeWire> challenges; };
        struct OrderWire {
            std::string status, finalize, certificate;
            std::vector<std::string> authorizations;
        };
    }

    namespace {
        using detail::DirectoryWire;
        using detail::IdentifierWire;
        using detail::OrderReqWire;
        using detail::ChallengeWire;
        using detail::AuthzWire;
        using detail::OrderWire;

        auto type_name(ChallengeType t) noexcept -> std::string_view {
            switch (t) {
            case ChallengeType::http01: return "http-01";
            case ChallengeType::tls_alpn01: return "tls-alpn-01";
            case ChallengeType::dns01: return "dns-01";
            }
            return "http-01";
        }

        template<class T>
        auto parse_json(std::string_view body) -> std::expected<T, std::string> {
            T out{};
            auto err = glaze::read<glaze::opts{.error_on_unknown_keys = false}>(out, body);
            if (err) return std::unexpected("ACME JSON decode failed");
            return out;
        }

        auto valid_json_text(std::string_view s) noexcept -> bool {
            return std::ranges::none_of(s, [](unsigned char c) {
                return c <= 0x20 || c >= 0x7f || c == '"' || c == '\\';
            });
        }

        auto valid_acme_token(std::string_view s) noexcept -> bool {
            return !s.empty() && s.size() <= 256 && std::ranges::all_of(s, [](unsigned char c) {
                return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                       (c >= '0' && c <= '9') || c == '-' || c == '_';
            });
        }

        auto iequal_ascii(std::string_view a, std::string_view b) noexcept -> bool {
            if (a.size() != b.size()) return false;
            for (std::size_t i = 0; i < a.size(); ++i) {
                auto ca = static_cast<unsigned char>(a[i]);
                auto cb = static_cast<unsigned char>(b[i]);
                if (ca >= 'A' && ca <= 'Z') ca = static_cast<unsigned char>(ca - 'A' + 'a');
                if (cb >= 'A' && cb <= 'Z') cb = static_cast<unsigned char>(cb - 'A' + 'a');
                if (ca != cb) return false;
            }
            return true;
        }

        struct UrlOrigin {
            bool tls = false;
            std::string host_lower;
            std::uint16_t port = 0;
            auto operator==(UrlOrigin const&) const -> bool = default;
        };

        auto is_loopback_host(std::string_view host) noexcept -> bool {
            return host == "127.0.0.1" || host == "::1" || host == "localhost";
        }

        auto parse_url_origin(std::string_view url) -> std::expected<UrlOrigin, std::string> {
            if (url.empty() || std::ranges::any_of(url, [](unsigned char c) { return c <= 0x20 || c >= 0x7f; }))
                return std::unexpected("ACME invalid URL");
            UrlOrigin out{};
            if (url.starts_with("https://")) { out.tls = true; out.port = 443; url.remove_prefix(8); }
            else if (url.starts_with("http://")) { out.tls = false; out.port = 80; url.remove_prefix(7); }
            else return std::unexpected("ACME unsupported URL scheme");
            auto slash = url.find_first_of("/?#");
            auto auth = slash == std::string_view::npos ? url : url.substr(0, slash);
            if (auth.empty() || auth.contains('@')) return std::unexpected("ACME invalid URL authority");
            std::string_view host;
            std::string_view port_sv;
            if (auth.starts_with('[')) {
                auto rb = auth.find(']');
                if (rb == std::string_view::npos) return std::unexpected("ACME malformed IPv6 URL");
                host = auth.substr(1, rb - 1);
                if (rb + 1 < auth.size()) {
                    if (auth[rb + 1] != ':') return std::unexpected("ACME malformed IPv6 URL");
                    port_sv = auth.substr(rb + 2);
                }
            } else if (auto col = auth.rfind(':'); col != std::string_view::npos) {
                host = auth.substr(0, col);
                port_sv = auth.substr(col + 1);
            } else host = auth;
            if (host.empty()) return std::unexpected("ACME empty URL host");
            if (!port_sv.empty()) {
                unsigned p = 0;
                auto [e, ec] = std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), p);
                if (ec != std::errc{} || e != port_sv.data() + port_sv.size() || !p || p > 65535)
                    return std::unexpected("ACME invalid URL port");
                out.port = static_cast<std::uint16_t>(p);
            }
            out.host_lower.reserve(host.size());
            for (char c : host) out.host_lower.push_back(c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c);
            return out;
        }

        auto check_same_origin(UrlOrigin const& expected, std::string_view url, std::string_view label)
            -> std::expected<void, std::string> {
            auto parsed = parse_url_origin(url);
            if (!parsed) return std::unexpected(std::format("ACME {}: {}", label, parsed.error()));
            if (*parsed != expected)
                return std::unexpected(std::format("ACME {} origin mismatch (SSRF/downgrade blocked)", label));
            return {};
        }

        auto post_jws(EcAccountKey const& key, std::string_view url, std::string_view payload,
                      std::string_view kid, AcmeDirectory const& dir, std::string& nonce, HttpExchangeFn http)
            -> std::expected<HttpResponse, std::string> {
            for (int attempt = 0; attempt < 2; ++attempt) {
                if (nonce.empty()) {
                    if (dir.new_nonce.empty()) return std::unexpected("ACME missing Replay-Nonce and directory newNonce");
                    auto fresh = fetch_nonce(dir.new_nonce, http);
                    if (!fresh) return std::unexpected(fresh.error());
                    nonce = std::move(*fresh);
                }
                auto body = sign_jws(key, url, nonce, payload, kid);
                if (!body) return std::unexpected(body.error());
                nonce.clear();
                auto resp = http({"POST", url, "application/jose+json", *body});
                if (!resp) return std::unexpected(resp.error());
                if (!resp->replay_nonce.empty()) nonce = resp->replay_nonce;
                if (attempt == 0 && resp->status == 400 &&
                    resp->body.find("urn:ietf:params:acme:error:badNonce") != std::string::npos) {
                    continue;
                }
                return resp;
            }
            return std::unexpected("ACME badNonce retry exhausted");
        }

        auto prepare_challenges_with_dir(AcmeDirectory const& dir, UrlOrigin const& origin, AcmeOrder const& order,
                                         ChallengeType preferred, EcAccountKey const& key, std::string_view kid,
                                         std::string& nonce, HttpExchangeFn http)
            -> std::expected<std::vector<std::pair<std::string, AcmeChallenge>>, std::string> {
            std::vector<std::pair<std::string, AcmeChallenge>> out;
            for (auto const& authz_url : order.authorizations) {
                if (auto ok = check_same_origin(origin, authz_url, "authorization URL"); !ok)
                    return std::unexpected(ok.error());
                auto resp = post_jws(key, authz_url, {}, kid, dir, nonce, http);
                if (!resp) return std::unexpected(resp.error());
                if (resp->status < 200 || resp->status >= 300)
                    return std::unexpected(std::format("ACME authz fetch failed (HTTP {})", resp->status));
                auto authz = parse_json<AuthzWire>(resp->body);
                if (!authz) return std::unexpected(authz.error());
                if (authz->status == "valid") continue;
                auto want = type_name(preferred);
                auto it = std::ranges::find_if(authz->challenges, [&](auto const& c) { return c.type == want; });
                if (it == authz->challenges.end())
                    return std::unexpected(std::format("ACME authz {} lacks {}", authz->identifier.value, want));
                if (auto ok = check_same_origin(origin, it->url, "challenge URL"); !ok)
                    return std::unexpected(ok.error());
                if (!valid_acme_token(it->token))
                    return std::unexpected("ACME challenge token contains invalid characters");
                auto ka = key.key_authorization(it->token);
                if (!ka) return std::unexpected(ka.error());
                out.emplace_back(authz->identifier.value,
                    AcmeChallenge{preferred, it->url, it->token, it->status, std::move(*ka)});
            }
            return out;
        }
    }

    auto fetch_directory(std::string_view url, HttpExchangeFn http) -> std::expected<AcmeDirectory, std::string> {
        auto origin = parse_url_origin(url);
        if (!origin) return std::unexpected(origin.error());
        if (!origin->tls && !is_loopback_host(origin->host_lower))
            return std::unexpected("ACME directory URL must use https:// (http:// allowed only on loopback)");
        auto resp = http({"GET", url, {}, {}});
        if (!resp) return std::unexpected(resp.error());
        if (resp->status < 200 || resp->status >= 300)
            return std::unexpected(std::format("ACME directory HTTP {}", resp->status));
        auto parsed = parse_json<DirectoryWire>(resp->body);
        if (!parsed) return std::unexpected(parsed.error());
        if (parsed->newNonce.empty() || parsed->newAccount.empty() || parsed->newOrder.empty())
            return std::unexpected("ACME directory missing required endpoints");
        if (auto ok = check_same_origin(*origin, parsed->newNonce, "newNonce"); !ok) return std::unexpected(ok.error());
        if (auto ok = check_same_origin(*origin, parsed->newAccount, "newAccount"); !ok) return std::unexpected(ok.error());
        if (auto ok = check_same_origin(*origin, parsed->newOrder, "newOrder"); !ok) return std::unexpected(ok.error());
        return AcmeDirectory{std::move(parsed->newNonce), std::move(parsed->newAccount), std::move(parsed->newOrder)};
    }

    auto fetch_nonce(std::string_view new_nonce_url, HttpExchangeFn http) -> std::expected<std::string, std::string> {
        auto resp = http({"HEAD", new_nonce_url, {}, {}});
        if (!resp) return std::unexpected(resp.error());
        if (resp->replay_nonce.empty()) return std::unexpected("ACME newNonce returned empty Replay-Nonce");
        return resp->replay_nonce;
    }

    auto register_account(AcmeDirectory const& dir, EcAccountKey const& key,
                          std::string_view email, std::string& nonce, HttpExchangeFn http,
                          EabCredentials const* eab)
        -> std::expected<std::string, std::string> {
        if (!email.empty() && !valid_json_text(email)) return std::unexpected("invalid ACME contact email");
        std::string eab_part;
        if (eab && (!eab->kid.empty() || !eab->hmac_key.empty())) {
            auto eab_jws = sign_eab_jws(key, dir.new_account, eab->kid, eab->hmac_key);
            if (!eab_jws) return std::unexpected(eab_jws.error());
            eab_part = std::format(",\"externalAccountBinding\":{}", *eab_jws);
        }
        std::string payload = email.empty()
            ? std::format("{{\"termsOfServiceAgreed\":true{}}}", eab_part)
            : std::format("{{\"contact\":[\"mailto:{}\"],\"termsOfServiceAgreed\":true{}}}", email, eab_part);
        auto resp = post_jws(key, dir.new_account, payload, {}, dir, nonce, http);
        if (!resp) return std::unexpected(resp.error());
        if (resp->status < 200 || resp->status >= 300 || resp->location.empty())
            return std::unexpected(std::format("ACME account registration failed (HTTP {})", resp->status));
        return resp->location;
    }

    auto create_order(AcmeDirectory const& dir, EcAccountKey const& key, std::string_view kid,
                      std::span<std::string const> domains, std::string& nonce, HttpExchangeFn http)
        -> std::expected<AcmeOrder, std::string> {
        std::string ids;
        for (std::size_t i = 0; i < domains.size(); ++i) {
            if (domains[i].empty() || !valid_json_text(domains[i])) return std::unexpected("invalid ACME domain");
            if (i > 0) ids += ',';
            ids += std::format("{{\"type\":\"dns\",\"value\":\"{}\"}}", domains[i]);
        }
        auto payload = std::format("{{\"identifiers\":[{}]}}", ids);
        auto resp = post_jws(key, dir.new_order, payload, kid, dir, nonce, http);
        if (!resp) return std::unexpected(resp.error());
        if (resp->status < 200 || resp->status >= 300)
            return std::unexpected(std::format("ACME newOrder failed (HTTP {})", resp->status));
        auto wire = parse_json<OrderWire>(resp->body);
        if (!wire) return std::unexpected(wire.error());
        return AcmeOrder{resp->location, std::move(wire->status), std::move(wire->finalize),
                         std::move(wire->authorizations)};
    }

    auto ensure_certificate(AcmeConfig const& cfg, CertificateStore& store, EcAccountKey const& key,
                            HttpExchangeFn http, ChallengeHooks const& hooks, std::int64_t now_epoch,
                            std::stop_token stop)
        -> std::expected<bool, std::string> {
        if (cfg.domains.empty() || cfg.directory_url.empty()) return std::unexpected("invalid ACME config");
        if (!store.needs_renewal(now_epoch, cfg.renew_before_seconds, cfg.domains)) return false;

        auto origin = parse_url_origin(cfg.directory_url);
        if (!origin) return std::unexpected(origin.error());
        if (!origin->tls && !is_loopback_host(origin->host_lower))
            return std::unexpected("ACME directory URL must use https:// (http:// allowed only on loopback)");

        auto dir = fetch_directory(cfg.directory_url, http);
        if (!dir) return std::unexpected(dir.error());
        auto nonce_res = fetch_nonce(dir->new_nonce, http);
        if (!nonce_res) return std::unexpected(nonce_res.error());
        std::string nonce = std::move(*nonce_res);

        auto kid = register_account(*dir, key, cfg.email, nonce, http, cfg.eab ? &*cfg.eab : nullptr);
        if (!kid) return std::unexpected(kid.error());
        if (auto ok = check_same_origin(*origin, *kid, "account URL"); !ok) return std::unexpected(ok.error());
        auto order = create_order(*dir, key, *kid, cfg.domains, nonce, http);
        if (!order) return std::unexpected(order.error());
        if (auto ok = check_same_origin(*origin, order->url, "order URL"); !ok) return std::unexpected(ok.error());
        if (!order->finalize_url.empty()) {
            if (auto ok = check_same_origin(*origin, order->finalize_url, "finalize URL"); !ok)
                return std::unexpected(ok.error());
        }
        auto challenges = prepare_challenges_with_dir(*dir, *origin, *order, cfg.challenge, key, *kid, nonce, http);
        if (!challenges) return std::unexpected(challenges.error());

        struct Cleanup {
            ChallengeHooks const& h;
            ~Cleanup() { if (h.cleanup) (*h.cleanup)(); }
        } cleanup_guard{hooks};

        auto strip_wild = [](std::string_view s) { return s.starts_with("*.") ? s.substr(2) : s; };
        for (auto const& [authz_domain, ch] : *challenges) {
            auto matched = std::ranges::find_if(cfg.domains, [&](std::string const& d) {
                return iequal_ascii(d, authz_domain) || iequal_ascii(strip_wild(d), authz_domain);
            });
            if (matched == cfg.domains.end())
                return std::unexpected("ACME authorization domain mismatch: " + authz_domain);
            std::string_view domain = strip_wild(*matched);
            if (cfg.challenge == ChallengeType::http01 && hooks.publish_http01) {
                if (!(*hooks.publish_http01)(ch.token, ch.key_authorization)) return std::unexpected("HTTP-01 hook failed");
            } else if (cfg.challenge == ChallengeType::tls_alpn01 && hooks.publish_alpn01) {
                auto dig = key.tls_alpn01_digest(ch.token);
                if (!dig) return std::unexpected(dig.error());
                auto cert = generate_alpn01_cert(domain, *dig);
                if (!cert) return std::unexpected(cert.error());
                if (!(*hooks.publish_alpn01)(domain, cert->cert_pem, cert->key_pem))
                    return std::unexpected("TLS-ALPN-01 hook failed");
            } else if (cfg.challenge == ChallengeType::dns01 && hooks.publish_dns01) {
                auto txt = key.dns01_txt_value(ch.token);
                if (!txt) return std::unexpected(txt.error());
                if (!(*hooks.publish_dns01)(domain, *txt)) return std::unexpected("DNS-01 hook failed");
                if (hooks.wait_dns01_propagation && !(*hooks.wait_dns01_propagation)(domain, *txt))
                    return std::unexpected("DNS-01 propagation wait failed or timed out");
            }
            auto ack = post_jws(key, ch.url, "{}", *kid, *dir, nonce, http);
            if (!ack || ack->status < 200 || ack->status >= 300) return std::unexpected("ACME challenge trigger failed");
        }

        auto csr = generate_csr(cfg.domains, cfg.key_type);
        if (!csr) return std::unexpected(csr.error());

        // Unified state-machine order polling with bounded exponential backoff and overall deadline.
        OrderWire cur{};
        bool finalized = false;
        auto const deadline = std::chrono::steady_clock::now() +
            std::chrono::milliseconds(std::max<std::uint32_t>(cfg.poll_deadline_ms, 1u));
        std::uint32_t backoff_ms = cfg.poll_initial_backoff_ms;
        std::uint32_t const max_attempts = std::max<std::uint32_t>(cfg.max_poll_attempts, 1u);

        for (std::uint32_t attempt = 0; attempt < max_attempts; ++attempt) {
            if (stop.stop_requested()) return std::unexpected("ACME order poll canceled");
            auto poll = post_jws(key, order->url, {}, *kid, *dir, nonce, http);
            if (!poll || poll->status < 200 || poll->status >= 300) return std::unexpected("ACME order poll failed");
            auto parsed = parse_json<OrderWire>(poll->body);
            if (!parsed) return std::unexpected(parsed.error());
            cur = std::move(*parsed);

            if (cur.status == "invalid")
                return std::unexpected("ACME order became invalid");
            if (cur.status == "valid") {
                if (!cur.certificate.empty()) break;
            } else if (cur.status == "ready") {
                if (!finalized) {
                    auto fin_url = cur.finalize.empty() ? order->finalize_url : cur.finalize;
                    if (fin_url.empty()) return std::unexpected("ACME order missing finalize URL");
                    if (auto ok = check_same_origin(*origin, fin_url, "finalize URL"); !ok)
                        return std::unexpected(ok.error());
                    auto fin = post_jws(key, fin_url, std::format("{{\"csr\":\"{}\"}}", csr->csr_der_base64url),
                                        *kid, *dir, nonce, http);
                    if (!fin || fin->status < 200 || fin->status >= 300) return std::unexpected("ACME finalize failed");
                    auto fin_parsed = parse_json<OrderWire>(fin->body);
                    if (!fin_parsed) return std::unexpected(fin_parsed.error());
                    cur = std::move(*fin_parsed);
                    finalized = true;
                    backoff_ms = cfg.poll_initial_backoff_ms;
                    if (cur.status == "invalid") return std::unexpected("ACME order became invalid after finalize");
                    if (cur.status == "valid" && !cur.certificate.empty()) break;
                }
            } else if (cur.status != "pending" && cur.status != "processing") {
                return std::unexpected("ACME unexpected order status: " + cur.status);
            }

            auto now_tp = std::chrono::steady_clock::now();
            if (now_tp >= deadline || attempt + 1 >= max_attempts) break;
            if (backoff_ms > 0) {
                auto rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now_tp).count();
                auto wait_ms = static_cast<std::uint32_t>(std::min<std::int64_t>(backoff_ms, std::max<std::int64_t>(rem_ms, 0)));
                if (wait_ms > 0) {
                    if (coro::async_wait_for(std::chrono::milliseconds(wait_ms), stop))
                        return std::unexpected("ACME order poll canceled");
                }
                if (cfg.poll_max_backoff_ms > 0) {
                    backoff_ms = (backoff_ms <= cfg.poll_max_backoff_ms / 2u)
                        ? backoff_ms * 2u : cfg.poll_max_backoff_ms;
                }
            }
        }
        if (cur.status != "valid" || cur.certificate.empty())
            return std::unexpected(std::format("ACME order did not issue cert before deadline (status={})", cur.status));
        if (auto ok = check_same_origin(*origin, cur.certificate, "certificate URL"); !ok)
            return std::unexpected(ok.error());

        auto dl = post_jws(key, cur.certificate, {}, *kid, *dir, nonce, http);
        if (!dl || dl->status < 200 || dl->status >= 300) return std::unexpected("ACME certificate download failed");
        auto validity = verify_cert_key_pair(dl->body, csr->key_pem);
        if (!validity) return std::unexpected(validity.error());

        auto sans = extract_cert_sans(dl->body);
        auto cert_domains = (sans && !sans->empty()) ? std::move(*sans) : cfg.domains;
        CertificateBundle bundle{std::move(dl->body), std::move(csr->key_pem), validity->not_before_epoch,
                                 validity->not_after_epoch, std::move(cert_domains)};
        // Publish and activate live TLS credential FIRST so any TLS rejection fails issuance
        // before persisting to disk or advancing renewal state.
        if (hooks.publish_certificate) {
            if (auto pub = (*hooks.publish_certificate)(bundle); !pub)
                return std::unexpected("ACME live credential publish failed: " + pub.error());
        }
        if (!cfg.state_dir.empty()) {
            if (auto saved = CertificateStore::save_to_dir(cfg.state_dir, bundle); !saved)
                return std::unexpected(saved.error());
        }
        store.install(std::move(bundle));
        return true;
    }
}
