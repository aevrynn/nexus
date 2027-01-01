module cli.dns_transports;
import std;
import capy;
import corosio;
import config;
import dns.corosio_query;
import dns.input_budget;
import dns.message;

namespace cli {
    namespace {
        constexpr std::uint8_t kStatusOk = 0;
        constexpr std::uint8_t kStatusNoNetwork = 1;
        constexpr std::uint8_t kStatusTimeout = 2;
        constexpr std::uint8_t kStatusDnsError = 3;
        constexpr std::size_t kMinWireBytes = 12;
        constexpr std::size_t kMaxWireBytes = 4096;

        auto put_be16(std::uint8_t* p, std::uint16_t v) noexcept -> void {
            p[0] = static_cast<std::uint8_t>(v >> 8);
            p[1] = static_cast<std::uint8_t>(v & 0xffu);
        }

        auto put_be32(std::uint8_t* p, std::uint32_t v) noexcept -> void {
            p[0] = static_cast<std::uint8_t>((v >> 24) & 0xffu);
            p[1] = static_cast<std::uint8_t>((v >> 16) & 0xffu);
            p[2] = static_cast<std::uint8_t>((v >> 8) & 0xffu);
            p[3] = static_cast<std::uint8_t>(v & 0xffu);
        }

        auto get_be16(std::uint8_t const* p) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((std::uint16_t{p[0]} << 8) | p[1]);
        }

        auto get_be32(std::uint8_t const* p) noexcept -> std::uint32_t {
            return (std::uint32_t{p[0]} << 24) | (std::uint32_t{p[1]} << 16) |
                   (std::uint32_t{p[2]} << 8) | std::uint32_t{p[3]};
        }
    }

    auto prepare_local_bridge_dns_transport(config::DnsServer const& server)
        -> std::expected<dns::detail::ProtectedQuery, std::string> {
        if (server.bridge_socket.empty())
            return std::unexpected("DNS local bridge transport requires bridge-socket path");
        auto [ep_ec, ep] = corosio::make_local_endpoint(server.bridge_socket);
        if (ep_ec)
            return std::unexpected("invalid DNS local bridge-socket path: " + ep_ec.message());

        auto next_req_id = std::make_shared<std::atomic<std::uint32_t>>(1);
        return dns::detail::ProtectedQuery{
            [ep = std::move(ep), next_req_id = std::move(next_req_id)](
                corosio::io_context& context, corosio::endpoint,
                dns::QueryMessage const& query, std::uint16_t id,
                std::chrono::steady_clock::time_point deadline,
                dns::InputBudget& budget, std::stop_token stop)
                -> capy::task<std::expected<dns::Response, dns::detail::UdpError>> {
                using Error = dns::detail::UdpError;
                using Clock = std::chrono::steady_clock;
                if (stop.stop_requested()) co_return std::unexpected(Error::canceled);
                auto const now = Clock::now();
                if (now >= deadline) co_return std::unexpected(Error::timeout);

                dns::QueryMessage outbound = query;
                outbound.id = id;
                auto encoded = dns::encode_query(outbound);
                if (!encoded || encoded->size() < kMinWireBytes || encoded->size() > kMaxWireBytes)
                    co_return std::unexpected(Error::protocol);

                auto const rem_ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
                auto const timeout_ms = static_cast<std::uint32_t>(std::clamp<long long>(rem_ms, 200LL, 15000LL));
                std::uint32_t const req_id = next_req_id->fetch_add(1, std::memory_order_relaxed);

                dns::Bytes frame(10 + encoded->size());
                put_be32(frame.data(), req_id);
                put_be32(frame.data() + 4, timeout_ms);
                put_be16(frame.data() + 8, static_cast<std::uint16_t>(encoded->size()));
                std::ranges::copy(*encoded, frame.begin() + 10);

                corosio::local_stream_socket sock(context);
                sock.open();
                std::stop_callback cancellation(stop, [&sock]() noexcept { sock.cancel(); });

                auto map_io_err = [&](std::error_code ec) noexcept -> Error {
                    if (stop.stop_requested()) return Error::canceled;
                    if (ec == std::errc::timed_out || Clock::now() >= deadline) return Error::timeout;
                    return Error::transport;
                };

                {
                    auto [ec] = co_await corosio::timeout(sock.connect(ep), deadline);
                    if (ec) co_return std::unexpected(map_io_err(ec));
                }
                {
                    auto [ec, written] = co_await corosio::timeout(
                        capy::write(sock, capy::const_buffer(frame.data(), frame.size())), deadline);
                    if (ec || written != frame.size()) co_return std::unexpected(map_io_err(ec));
                }
                std::array<std::uint8_t, 11> hdr{};
                {
                    auto [ec, got] = co_await corosio::timeout(
                        capy::read(sock, capy::mutable_buffer(hdr.data(), hdr.size())), deadline);
                    if (ec || got != hdr.size()) co_return std::unexpected(map_io_err(ec));
                }

                std::uint32_t const resp_id = get_be32(hdr.data());
                std::uint8_t const status = hdr[4];
                // hdr[5..8] is big-endian errorCode from Android DnsResolver.
                std::uint16_t const answer_len = get_be16(hdr.data() + 9);
                if (resp_id != req_id || answer_len > kMaxWireBytes)
                    co_return std::unexpected(Error::protocol);

                if (status != kStatusOk) {
                    if (status == kStatusTimeout) co_return std::unexpected(Error::timeout);
                    if (status == kStatusNoNetwork || status == kStatusDnsError)
                        co_return std::unexpected(Error::transport);
                    co_return std::unexpected(Error::protocol);
                }
                if (answer_len < kMinWireBytes) co_return std::unexpected(Error::protocol);

                auto reservation = budget.acquire(answer_len);
                if (!reservation) co_return std::unexpected(Error::budget_exhausted);
                dns::Bytes wire(answer_len);
                {
                    auto [ec, got] = co_await corosio::timeout(
                        capy::read(sock, capy::mutable_buffer(wire.data(), wire.size())), deadline);
                    if (ec || got != wire.size()) co_return std::unexpected(map_io_err(ec));
                }
                sock.close();

                auto parsed = dns::parse_owned_response(std::move(wire), id, query.question);
                if (!parsed) co_return std::unexpected(Error::protocol);
                co_return std::move(*parsed);
            }
        };
    }
}
