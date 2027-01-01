module cli.proxy_services;
#ifdef MCPP_FEATURE_ACME
import std;
import containers.flat_hash_map;
import capy;
import corosio;
import config;
import functional;
import logging;
import logging.cli;
import acme.types;
import acme.jws;
import acme.store;
import acme.client;
import acme.dns01_providers;
import cli.svc_acme_dns01;
import cli.svc_acme_alpn;
import cli.svc_acme_dns_check;
import http.header;
import platform.os_fs;
import rulefile;
import tls.profiles;
import tls.server_credential;
import tls.corosio_server_handshake;

namespace cli {
    namespace {
        using Clock = std::chrono::steady_clock;
        using namespace std::chrono_literals;
        using namespace acme_detail;

        struct AcmeIssuer {
            acme::AcmeConfig cfg;
            std::string ca_file;
            rulefile::ExclusiveFileLock writer;
            std::string dns01_resolver;
            std::uint32_t dns01_propagation_timeout_ms = 0;
            std::uint32_t dns01_poll_interval_ms = 2000;
            acme::EcAccountKey account_key;
            Dns01ProviderRuntime dns01_provider;
            acme::CertificateStore store;
            logging::Runtime* logs = nullptr;

            // Live challenge state (must outlive io_context coroutine frames).
            std::uint16_t http01_port = 0;
            std::uint16_t alpn01_port = 0;
            std::mutex ch_mu;
            containers::FlatHashMap<std::string, std::string, containers::FlatStringHash, std::equal_to<>> http01_tokens;
            containers::FlatHashMap<std::string, std::string, containers::FlatStringHash, std::equal_to<>> dns01_records;
            Alpn01CertRegistry alpn01_certs;

            std::atomic_bool stopping{false};
            static constexpr std::size_t kMaxChallengeConns = 64;
            std::atomic<std::size_t> active_challenge_conns{0};
            corosio::io_context io;
            corosio::tcp_acceptor http01_acc{io};
            corosio::tcp_acceptor alpn01_acc{io};
            std::jthread io_thread;
            AcmeIssuer(acme::AcmeConfig c, std::string ca, rulefile::ExclusiveFileLock lock,
                acme::EcAccountKey k, Dns01ProviderRuntime dp, logging::Runtime* l)
                : cfg(std::move(c)), ca_file(std::move(ca)), writer(std::move(lock)),
                  account_key(std::move(k)), dns01_provider(std::move(dp)), logs(l) {}

            ~AcmeIssuer() { stop(); }

            auto close_on_io() noexcept -> void {
                http01_acc.close();
                alpn01_acc.close();
            }

            auto stop() noexcept -> void {
                if (stopping.exchange(true, std::memory_order_acq_rel)) return;
                if (io_thread.joinable()) {
                    try {
                        capy::post_work(io.get_executor(), [this]() noexcept { close_on_io(); io.stop(); });
                    } catch (...) { io.stop(); }
                    io_thread.join();
                }
                close_on_io();
            }

            auto serve_http01(corosio::tcp_socket sock) -> capy::task<> {
                struct SlotGuard {
                    std::atomic<std::size_t>& cnt;
                    ~SlotGuard() { cnt.fetch_sub(1, std::memory_order_release); }
                } slot_guard{active_challenge_conns};
                std::string req_buf;
                req_buf.reserve(512);
                std::array<char, 2048> buf{};
                auto dl = Clock::now() + 3s;
                auto hdr = http::inspect_header(req_buf);
                while (req_buf.size() < 4096) {
                    auto [ec, n] = co_await corosio::timeout(sock.read_some(capy::mutable_buffer(buf.data(), buf.size())), dl);
                    if (ec || n == 0) break;
                    auto take = std::min<std::size_t>(n, 4096 - req_buf.size());
                    req_buf.append(buf.data(), take);
                    hdr = http::inspect_header(req_buf);
                    if (hdr.status != http::HeaderStatus::incomplete) break;
                }
                if (req_buf.empty()) co_return;
                std::string reply = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                constexpr std::string_view kPrefix = "GET /.well-known/acme-challenge/";
                if (hdr.status == http::HeaderStatus::complete && hdr.first.starts_with(kPrefix)) {
                    auto rest = hdr.first.substr(kPrefix.size());
                    auto sp = rest.find(' ');
                    if (sp != std::string_view::npos) {
                        auto token = std::string(rest.substr(0, sp));
                        std::lock_guard lk(ch_mu);
                        if (auto it = http01_tokens.find(token); it != http01_tokens.end()) {
                            reply = std::format(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                it->second.size(), it->second);
                        }
                    }
                }
                (void)co_await corosio::timeout(capy::write(sock, capy::const_buffer(reply.data(), reply.size())), dl);
            }

            auto serve_alpn01(corosio::tcp_socket sock) -> capy::task<> {
                struct SlotGuard {
                    std::atomic<std::size_t>& cnt;
                    ~SlotGuard() { cnt.fetch_sub(1, std::memory_order_release); }
                } slot_guard{active_challenge_conns};
                auto peek = co_await peek_client_hello_sni(sock, Clock::now() + 3s);
                if (!peek) co_return;
                auto cred = alpn01_certs.clone_for_sni(peek->sni);
                if (!cred) co_return;
                auto hs = tls::make_server_handshake(*cred, now_ms(), now_ms() + 3000, {}, "acme-tls/1");
                if (!hs) co_return;
                (void)co_await tls::detail::server_handshake(sock, *hs, {}, peek->raw_bytes);
            }

            auto accept_loop(corosio::tcp_acceptor& acc, bool is_http01) -> capy::task<> {
                while (!stopping.load(std::memory_order_acquire)) {
                    auto [ec, s] = co_await acc.accept();
                    if (ec) break;
                    if (active_challenge_conns.fetch_add(1, std::memory_order_acq_rel) >= kMaxChallengeConns) {
                        active_challenge_conns.fetch_sub(1, std::memory_order_release);
                        s.close();
                        continue;
                    }
                    try {
                        if (is_http01) capy::run_async(io.get_executor())(serve_http01(std::move(s)));
                        else capy::run_async(io.get_executor())(serve_alpn01(std::move(s)));
                    } catch (...) {
                        active_challenge_conns.fetch_sub(1, std::memory_order_release);
                        throw;
                    }
                }
            }

            auto run_renewal_once(std::stop_token st, std::optional<DnsChallengePublisher> publisher)
                -> std::expected<void, std::string> {
                { std::lock_guard lk(ch_mu); dns01_records.clear(); }
                bool const allow_plain_lo = cfg.directory_url.starts_with("http://");
                auto http_fn = [this, st, allow_plain_lo](acme::HttpRequest const& req) -> std::expected<acme::HttpResponse, std::string> {
                    if (stopping.load(std::memory_order_acquire)) return std::unexpected("acme HTTP canceled");
                    return run_acme_http_sync(req, ca_file, 6s, st, "acme HTTP", allow_plain_lo);
                };
                std::vector<acme::Dns01RecordHandle> active_dns_handles;
                auto pub_http = [this](std::string_view tok, std::string_view ka) -> bool {
                    std::lock_guard lk(ch_mu);
                    http01_tokens[std::string(tok)] = std::string(ka);
                    return true;
                };
                auto pub_alpn = [this](std::string_view dom, std::string_view cp, std::string_view kp) -> bool {
                    return alpn01_certs.put_pem(dom, cp, kp);
                };
                auto wait_dns = [this, st](std::string_view dom, std::string_view txt) -> bool {
                    std::uint32_t timeout_ms = dns01_propagation_timeout_ms;
                    if (timeout_ms == 0 && dns01_provider.has_remote()) timeout_ms = 120000;
                    else if (timeout_ms == 0 && !dns01_resolver.empty()) timeout_ms = 15000;
                    if (timeout_ms == 0) return true;
                    return wait_dns01_txt_propagation(dom, txt, dns01_resolver, timeout_ms, dns01_poll_interval_ms, st);
                };
                auto pub_dns = [this, &http_fn, &active_dns_handles, publisher](std::string_view dom, std::string_view txt) -> bool {
                    if (publisher) return (*publisher)(dom, txt);
                    if (dns01_provider.has_remote()) {
                        auto rec = dns01_provider.publish(dom, txt, http_fn);
                        if (!rec) {
                            if (logs) logs->emit(logging::Level::warn, logging::Domain::core, 108, {},
                                "acme DNS-01 publish failed for {}: {}", dom, rec.error());
                            return false;
                        }
                        active_dns_handles.push_back(std::move(*rec));
                        return true;
                    }
                    std::string body;
                    {
                        std::lock_guard lk(ch_mu);
                        dns01_records[std::string(dom)] = std::string(txt);
                        for (auto const& [k, v] : dns01_records) body += std::format("_acme-challenge.{} TXT {}\n", k, v);
                    }
                    return rulefile::replace_file((cfg.state_dir / "dns01_challenges.txt").string(), body).has_value();
                };
                auto clean = [this, &active_dns_handles]() {
                    if (!active_dns_handles.empty()) {
                        // Cancellation of the order must not cancel removal of already-published TXT records.
                        auto deadline = Clock::now() + 10s;
                        auto remove = [this, deadline](acme::HttpRequest const& req) -> std::expected<acme::HttpResponse, std::string> {
                            auto left = std::chrono::ceil<std::chrono::seconds>(deadline - Clock::now());
                            if (left <= 0s) return std::unexpected("ACME DNS cleanup timed out");
                            return run_acme_http_sync(req, ca_file, left, {}, "ACME DNS cleanup", false);
                        };
                        dns01_provider.cleanup(active_dns_handles, remove);
                        active_dns_handles.clear();
                    }
                    std::lock_guard lk(ch_mu);
                    http01_tokens.clear();
                    alpn01_certs.clear();
                };
                auto pub_cert = [this](acme::CertificateBundle const& bundle) -> std::expected<void, std::string> {
                    if (!acme::CertificateStore::valid_for(bundle, now_epoch(), 0, cfg.domains))
                        return std::unexpected("issued credential has invalid dates or missing domains");
                    return cert_provider_detail::validate_credential_pem(bundle.cert_pem, bundle.key_pem);
                };
                acme::ChallengeHooks ch_hooks{
                    .publish_http01 = pub_http,
                    .publish_alpn01 = pub_alpn,
                    .publish_dns01 = pub_dns,
                    .wait_dns01_propagation = wait_dns,
                    .publish_certificate = pub_cert,
                    .cleanup = clean,
                };
                auto res = acme::ensure_certificate(cfg, store, account_key, http_fn, ch_hooks, now_epoch(), st);
                if (!res) return std::unexpected(std::move(res.error()));
                return {};
            }
        };
    }

    auto init_acme_service(config::AcmeServiceConfig const& cfg, logging::Runtime& logs)
        -> std::expected<ServiceHandle, std::string> {
        if (cfg.directory_url.empty() || cfg.domains.empty() || cfg.state_dir.empty())
            return std::unexpected("acme: directory_url, domains, and state_dir are required");
        auto eab = load_acme_eab(cfg);
        if (!eab) return std::unexpected(eab.error());
        auto dns_prov = Dns01ProviderRuntime::load(cfg);
        if (!dns_prov) return std::unexpected(dns_prov.error());

        if (auto ok = platform::ensure_private_directory(cfg.state_dir); !ok)
            return std::unexpected("acme: cannot create state_dir: " + ok.error());

        auto lock = rulefile::try_acquire_exclusive_file_lock((std::filesystem::path(cfg.state_dir) / "issuer.lock").string());
        if (!lock) return std::unexpected(lock.error());
        if (!*lock) return std::unexpected("another issuer owns this ACME state directory");

        acme::KeyType const key_type = cfg.key_type == "p384" ? acme::KeyType::p384 : acme::KeyType::p256;
        auto key_path = (std::filesystem::path(cfg.state_dir) / "account.key").string();
        std::optional<acme::EcAccountKey> acct_key;
        if (auto existing = rulefile::read_private_file(key_path); existing) {
            auto parsed = acme::EcAccountKey::from_pem({existing->bytes().data(), existing->bytes().size()});
            if (!parsed) return std::unexpected("acme: invalid account.key");
            acct_key.emplace(std::move(*parsed));
        } else if (platform::stat_file(key_path, false).exists) {
            return std::unexpected("acme: cannot read account.key: " + existing.error());
        }
        if (!acct_key) {
            auto gen = acme::EcAccountKey::generate(key_type);
            if (!gen) return std::unexpected("acme: account key generation failed: " + gen.error());
            if (auto saved = rulefile::replace_file(key_path, gen->to_pem()); !saved)
                return std::unexpected("acme: cannot persist account key: " + saved.error());
            acct_key.emplace(std::move(*gen));
        }

        acme::ChallengeType ct = acme::ChallengeType::http01;
        if (cfg.challenge == "tls-alpn-01") ct = acme::ChallengeType::tls_alpn01;
        else if (cfg.challenge == "dns-01") ct = acme::ChallengeType::dns01;

        acme::AcmeConfig ac{
            .directory_url = cfg.directory_url,
            .domains = cfg.domains,
            .email = cfg.email,
            .challenge = ct,
            .state_dir = cfg.state_dir,
            .renew_before_seconds = cfg.renew_before_seconds,
            .key_type = key_type,
            .eab = std::move(*eab),
        };
        auto st = std::make_unique<AcmeIssuer>(std::move(ac), cfg.ca_file, std::move(**lock),
            std::move(*acct_key), std::move(*dns_prov), &logs);
        st->dns01_resolver = cfg.dns01_resolver;
        st->dns01_propagation_timeout_ms = cfg.dns01_propagation_timeout_ms;
        st->dns01_poll_interval_ms = cfg.dns01_poll_interval_ms;

        if (auto loaded = acme::CertificateStore::load_from_dir(cfg.state_dir);
            loaded && loaded->not_before_epoch <= now_epoch() &&
            cert_provider_detail::validate_credential_pem(loaded->cert_pem, loaded->key_pem)) {
            st->store.install(std::move(*loaded));
            if (!st->store.needs_renewal(now_epoch(), cfg.renew_before_seconds, cfg.domains))
                return ServiceHandle::create(std::move(st));
        }

        auto bind_acc = [](corosio::tcp_acceptor& acc, std::string_view host, std::uint16_t port, std::string_view tag)
            -> std::expected<std::uint16_t, std::string> {
            auto ep = svc_detail::parse_ip_ep(host, port, "acme: invalid listen IP: ");
            if (!ep) return std::unexpected(ep.error());
            if (auto ec = acc.open(ep->address().family()); ec) return std::unexpected(std::format("acme {} open: {}", tag, ec.message()));
            if (auto ec = corosio::set_listener_address_reuse(acc); ec) return std::unexpected(std::format("acme {} reuse: {}", tag, ec.message()));
            if (auto ec = acc.bind(*ep); ec) return std::unexpected(std::format("acme {} bind: {}", tag, ec.message()));
            if (auto ec = acc.listen(); ec) return std::unexpected(std::format("acme {} listen: {}", tag, ec.message()));
            return acc.local_endpoint().port();
        };
        bool need_io = false;
        if (ct == acme::ChallengeType::http01) {
            auto bp = bind_acc(st->http01_acc, cfg.http_listen_host, cfg.http_listen_port, "http-01");
            if (!bp) return std::unexpected(bp.error());
            st->http01_port = *bp;
            capy::run_async(st->io.get_executor())(st->accept_loop(st->http01_acc, true));
            need_io = true;
        } else if (ct == acme::ChallengeType::tls_alpn01) {
            auto bp = bind_acc(st->alpn01_acc, cfg.tls_alpn_listen_host, cfg.tls_alpn_listen_port, "alpn-01");
            if (!bp) return std::unexpected(bp.error());
            st->alpn01_port = *bp;
            capy::run_async(st->io.get_executor())(st->accept_loop(st->alpn01_acc, false));
            need_io = true;
        }
        if (need_io) st->io_thread = std::jthread([ptr = st.get()] { ptr->io.run(); });

        logs.emit(logging::Level::info, logging::Domain::core, 101, {},
            "acme service started (challenge={}, provider={}, http01_port={}, alpn01_port={})",
            cfg.challenge, cfg.dns01_provider.empty() ? "file" : cfg.dns01_provider, st->http01_port, st->alpn01_port);
        return ServiceHandle::create(std::move(st));
    }

    auto renew_acme_service(ServiceHandle& handle, std::stop_token stop, std::optional<DnsChallengePublisher> publisher)
        -> std::expected<void, std::string> {
        if (!handle.state) return std::unexpected("acme issuer is empty");
        return static_cast<AcmeIssuer*>(handle.state.get())->run_renewal_once(stop, publisher);
    }

    auto acme_http01_port(ServiceHandle const& h) noexcept -> std::uint16_t {
        return h.state ? static_cast<AcmeIssuer const*>(h.state.get())->http01_port : 0;
    }
    auto acme_alpn01_port(ServiceHandle const& h) noexcept -> std::uint16_t {
        return h.state ? static_cast<AcmeIssuer const*>(h.state.get())->alpn01_port : 0;
    }
    auto acme_dns01_record(ServiceHandle const& h, std::string_view domain) -> std::optional<std::string> {
        if (!h.state) return std::nullopt;
        auto* st = static_cast<AcmeIssuer*>(h.state.get());
        std::lock_guard lk(st->ch_mu);
        auto it = st->dns01_records.find(std::string(domain));
        return it == st->dns01_records.end() ? std::nullopt : std::optional<std::string>(it->second);
    }

}
#endif
