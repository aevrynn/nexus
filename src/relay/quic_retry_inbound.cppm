// Shared QUIC Retry-admitted HTTP/3 inbound factory and UDP socket driver bootstrap.
module relay:quic_retry_inbound;
import std;
import capy;
import corosio;
import net.datagram_driver;
import ngtcp2;
import platform.socket_fast_io;
import platform.socket_options;
import platform.udp_batch;
import quic.cid_registry;
import quic.retry_admission;
import quic.retry_token;
import tls.server_credential;
import :types;

namespace relay::quic_inbound_detail {
    template<class Listener, class NativeSession, class BundleStorage, class Transport, std::size_t Capacity>
    struct RetrySessionFactory {
        using Session = NativeSession;
        using ControlFailure = quic::RetryFailure;
        using Endpoint = corosio::endpoint;

        static constexpr bool kDynamic = (Capacity == 0);
        using SessionStorage = std::conditional_t<kDynamic, std::vector<BundleStorage>, std::array<BundleStorage, Capacity ? Capacity : 1>>;

        Listener& listener;
        quic::RetryAdmission<64> retry;
        std::optional<quic::RetryClaims> permit;
        std::optional<ControlFailure> failure;
        SessionStorage sessions{};

        auto admit(ngtcp2::ngtcp2_pkt_hd const& initial, Endpoint const& peer, Clock::time_point now,
                   std::size_t bytes) noexcept -> bool {
            if (listener.is_draining()) return false;
            auto result = retry.inspect(initial, peer, now, bytes);
            if (!result) {
                failure = result.error();
                return false;
            }
            permit = *result;
            return permit.has_value();
        }
        auto control_failure() const noexcept { return failure; }
        auto control_output(std::span<std::uint8_t> bytes, Clock::time_point now) noexcept
            -> std::expected<std::optional<net::DatagramOutput>, ControlFailure> {
            if (failure) return std::unexpected(*failure);
            return retry.output(bytes, now);
        }
        auto control_transmitted(std::uint64_t token, Clock::time_point now) noexcept {
            return retry.transmitted(token, now);
        }
        auto control_next_expiry() const noexcept { return retry.next_expiry(); }
        auto control_expire(Clock::time_point now) noexcept { return retry.expire(now); }
        auto control_request_stop() noexcept -> void { retry.request_stop(); }
        auto control_stop() noexcept -> void { permit.reset(); retry.stop(); }
        auto control_drained() const noexcept -> bool { return retry.drained(); }

        template<class Registry>
        auto create(quic::SessionHandle id, Registry& reg, std::span<std::uint8_t const> source,
                    ngtcp2::ngtcp2_pkt_hd const& initial, Endpoint const& peer, Clock::time_point now) noexcept
            -> std::expected<Session*, int> {
            namespace q = ::ngtcp2;
            auto verified = std::exchange(permit, {});
            if constexpr (kDynamic) {
                if (id.slot >= sessions.size()) {
                    try { sessions.resize(id.slot + 1); }
                    catch (...) { return std::unexpected(q::err_nomem); }
                }
            }
            auto& entry = sessions[id.slot];
            if (entry || !verified ||
                !std::ranges::equal(verified->retry.bytes(), std::span(initial.dcid.data).first(initial.dcid.datalen)))
                return std::unexpected(q::err_invalid_argument);
            auto lease = listener.acquire_session();
            if (!lease) return std::unexpected(q::err_callback_failure);
            auto settings = Transport::settings(listener.transport_options());
            auto params = Transport::parameters(listener.transport_options());
            if (!settings || !params) return std::unexpected(q::err_invalid_argument);
            q::ngtcp2_cid_init(&params->original_dcid, verified->original.data.data(), verified->original.size);
            params->original_dcid_present = 1;
            params->retry_scid_present = 1;
            params->retry_scid = initial.dcid;
            settings->token = initial.token;
            settings->tokenlen = initial.tokenlen;
            settings->token_type = q::NGTCP2_TOKEN_TYPE_RETRY;
            q::ngtcp2_cid cid{};
            q::ngtcp2_cid_init(&cid, source.data(), source.size());
            try {
                auto cred = listener.clone_inbound_credential();
                if (!cred) return std::unexpected(q::err_callback_failure);
                listener.emplace_bundle(entry, reg, id, peer, std::move(*lease), std::move(*cred));
                auto result = entry->session.start(true, initial.scid, cid, peer, *settings, *params,
                    entry->memory.transport(), now);
                if (result) {
                    entry.reset();
                    return std::unexpected(result);
                }
                listener.on_session_started(id, *entry);
                return &entry->session;
            } catch (...) {
                entry.reset();
                return std::unexpected(q::err_callback_failure);
            }
        }

        auto application_drained(quic::SessionHandle id, Session const&) const noexcept -> bool {
            return id.slot < sessions.size() && sessions[id.slot] && !sessions[id.slot]->working;
        }
        auto failed(quic::SessionHandle id, int) noexcept -> void {
            if (id.slot < sessions.size()) if (auto& slot = sessions[id.slot]) slot->stop();
        }
        auto destroy(quic::SessionHandle id, Session&) noexcept -> void {
            if (id.slot < sessions.size()) sessions[id.slot].reset();
        }
    };

    template<class Retry, class Driver, class Failure, class StopFn>
    auto start_udp_retry_driver(Retry& retry, corosio::udp_socket& socket, corosio::io_context& context,
                                Driver& driver, corosio::endpoint& local, bool& running, bool const& stopped,
                                StopFn&& stop_fn, corosio::endpoint ep, Failure failure)
        -> std::expected<corosio::endpoint, std::error_code> {
        (void)retry.configure_rate_limit(quic::RetryRateLimit{0, 0, true});
        if (!retry.initialize()) return std::unexpected(std::make_error_code(std::errc::io_error));
        if (auto ec = socket.open(ep.address().family())) return std::unexpected(ec);
        platform::disable_udp_connreset(platform::to_socket_handle(socket.native_handle()));
        if (ep.is_v6()) {
            if (auto ec = socket.set_option(corosio::socket_option::v6_only(true))) return std::unexpected(ec);
        }
        if (auto ec = socket.bind(ep)) return std::unexpected(ec);
        platform::tune_udp_buffers_native(platform::to_socket_handle(socket.native_handle()));
        local = socket.local_endpoint();
        running = true;
        try {
            auto finished = [&running, &stopped, stop_cb = stop_fn, report = std::move(failure)]() mutable {
                running = false;
                if (!stopped) report();
                stop_cb();
            };
            capy::run_async(context.get_executor(),
                [f = std::move(finished)](auto) mutable { f(); },
                [&running, stop_cb = std::forward<StopFn>(stop_fn)](std::exception_ptr) noexcept {
                    running = false;
                    stop_cb();
                })(driver.run());
        } catch (...) {
            running = false;
            stop_fn();
            throw;
        }
        return local;
    }
}
