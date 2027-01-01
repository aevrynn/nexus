export module tls.corosio_server_handshake;
export import memory.budget;
export import tls.mtls;
import std;
import tls.server_handshake_io;
import capy;
import corosio;
export namespace tls::detail {
    enum class ServerAsyncError { transport, protocol, authentication, timeout, budget_exceeded, crypto };
    struct ServerAsyncResult {
        ApplicationRecords records;
        std::optional<memory::Budget::Reservation> unread_reservation;
        crypto::Bytes unread;
        std::optional<VerifiedPeerCertificate> peer_certificate;
        ServerAsyncResult(ApplicationRecords&& records_, std::optional<memory::Budget::Reservation>&& reservation_, crypto::Bytes&& unread_, std::optional<VerifiedPeerCertificate>&& peer_certificate_ = std::nullopt) noexcept
            : records(std::move(records_)), unread_reservation(std::move(reservation_)), unread(std::move(unread_)), peer_certificate(std::move(peer_certificate_)) {}
        ServerAsyncResult(ServerAsyncResult&&) noexcept = default;
        auto operator=(ServerAsyncResult&& other) noexcept -> ServerAsyncResult& {
            if (this!=&other) {
                crypto::Bytes{}.swap(unread);
                unread_reservation=std::move(other.unread_reservation);
                unread=std::move(other.unread);
                records=std::move(other.records);
                peer_certificate=std::move(other.peer_certificate);
            }
            return *this;
        }
        // Release after the unread allocation has been destroyed or transferred
        // to an independently charged owner. Keep this result alive until then.
        auto release_unread_reservation() noexcept -> bool {
            if (unread.capacity()!=0) return false;
            unread_reservation.reset(); return true;
        }
    };
    // Socket, handshake and initial bytes must outlive this operation; cancel
    // the socket and drain completion before destruction.
    // The deadline uses the steady-clock millisecond epoch. Returned unread bytes belong to the application reader.
    template<class Socket>
    auto server_handshake(Socket& socket, ServerHandshakeIo& handshake, std::shared_ptr<memory::Budget> budget = {},
                          std::span<std::uint8_t const> initial = {}) -> capy::task<std::expected<ServerAsyncResult,ServerAsyncError>> {
        try {
        auto handshake_budget=handshake.budget();
        if (handshake_budget && budget && handshake_budget!=budget) { (void)handshake.cancel(); co_return std::unexpected(ServerAsyncError::protocol); }
        if (!budget) budget=std::move(handshake_budget);
        auto io_error=[](ServerHandshakeIoError error) {
            return error==ServerHandshakeIoError::crypto_error ? ServerAsyncError::crypto : error==ServerHandshakeIoError::timeout ? ServerAsyncError::timeout :
                   error==ServerHandshakeIoError::authentication_failed ? ServerAsyncError::authentication :
                   error==ServerHandshakeIoError::budget_exceeded ? ServerAsyncError::budget_exceeded : ServerAsyncError::protocol;
        };
        auto now=[] { return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count()); };
        auto maximum=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::duration::max()).count();
        if (handshake.deadline()>static_cast<std::uint64_t>(maximum)) { (void)handshake.cancel(); co_return std::unexpected(ServerAsyncError::protocol); }
        auto deadline=std::chrono::steady_clock::time_point(std::chrono::milliseconds(handshake.deadline()));
        std::optional<memory::Budget::Reservation> read_reservation;
        if (budget) {
            read_reservation=memory::Budget::reserve(budget,4096);
            if (!read_reservation) { (void)handshake.cancel(); co_return std::unexpected(ServerAsyncError::budget_exceeded); }
        }
        std::array<std::uint8_t,4096> buffer{}; std::size_t begin=0,end=0;
        while (!handshake.complete()) {
            auto tick=handshake.tick(now());
            if (!tick) co_return std::unexpected(io_error(tick.error()));
            if (!handshake.pending_output().empty()) {
                auto pending=handshake.pending_output();
                std::optional<memory::Budget::Reservation> write_reservation;
                if (budget) {
                    write_reservation=memory::Budget::reserve(budget,pending.size());
                    if (!write_reservation) { (void)handshake.cancel(); co_return std::unexpected(ServerAsyncError::budget_exceeded); }
                }
                crypto::Bytes owned(pending.begin(),pending.end());
                auto [error,n]=co_await corosio::timeout(socket.write_some(capy::const_buffer(owned.data(),owned.size())),deadline);
                if (error || !n || n>owned.size()) {
                    if (capy::is_timeout(error)) { (void)handshake.cancel(); co_return std::unexpected(ServerAsyncError::timeout); }
                    auto tick=handshake.tick(now());
                    if (!tick) co_return std::unexpected(io_error(tick.error()));
                    (void)handshake.cancel(); co_return std::unexpected(ServerAsyncError::transport);
                }
                auto written=handshake.written(n,now());
                if (!written) co_return std::unexpected(io_error(written.error()));
                continue;
            }
            if (initial.empty() && begin==end) {
                auto [error,n]=co_await corosio::timeout(socket.read_some(capy::mutable_buffer(buffer.data(),buffer.size())),deadline);
                if (error || !n || n>buffer.size()) {
                    if (capy::is_timeout(error)) { (void)handshake.cancel(); co_return std::unexpected(ServerAsyncError::timeout); }
                    auto tick=handshake.tick(now());
                    if (!tick) co_return std::unexpected(io_error(tick.error()));
                    (void)handshake.finish_input(now()); co_return std::unexpected(ServerAsyncError::transport);
                }
                begin=0; end=n;
            }
            auto result=handshake.feed(initial.empty() ? std::span<std::uint8_t const>{buffer}.subspan(begin,end-begin) : initial,now());
            if (!result) {
                if (auto alert=handshake.take_fatal_alert(); alert && !alert->empty()) {
                    std::span<std::uint8_t const> rest=*alert;
                    while (!rest.empty()) {
                        auto [we,wn]=co_await corosio::timeout(socket.write_some(capy::const_buffer(rest.data(),rest.size())),deadline);
                        if (we || !wn || wn>rest.size()) break;
                        rest=rest.subspan(wn);
                    }
                }
                co_return std::unexpected(io_error(result.error()));
            }
            if (!result->consumed) { (void)handshake.cancel(); co_return std::unexpected(ServerAsyncError::protocol); }
            if (initial.empty()) begin+=result->consumed;
            else initial=initial.subspan(result->consumed);
        }
        auto peer_cert=handshake.take_peer_certificate();
        auto app=handshake.take_application_records(); if (!app) co_return std::unexpected(ServerAsyncError::protocol);
        std::optional<memory::Budget::Reservation> unread_reservation;
        auto unread_size=initial.size()+end-begin;
        if (budget && unread_size) {
            unread_reservation=memory::Budget::reserve(budget,unread_size);
            if (!unread_reservation) co_return std::unexpected(ServerAsyncError::budget_exceeded);
        }
        crypto::Bytes unread; unread.reserve(unread_size); unread.insert(unread.end(),initial.begin(),initial.end());
        unread.insert(unread.end(),buffer.begin()+static_cast<std::ptrdiff_t>(begin),buffer.begin()+static_cast<std::ptrdiff_t>(end));
        co_return ServerAsyncResult{std::move(*app),std::move(unread_reservation),std::move(unread),std::move(peer_cert)};
        } catch (...) { (void)handshake.cancel(); throw; }
    }
}
