module;
#include "../../../../include/nexus/protocol_control.h"
module cli.proxy_services;
import std;
import capy;
import corosio;
import net.operation_token;
import net.tcp_connect;
import platform.ip_address;
import platform.socket_options;
import relay.plugin;

namespace cli {
    namespace {
        using Clock = std::chrono::steady_clock;

        struct ControlBinding {
            relay::plugin::Handle profile;
            nx_control_v1 const* api;
            std::stop_token stopping;
        };

        auto bind_control(std::span<ServiceHandle const> handles, std::string_view name, ServiceAction action)
            -> std::expected<ControlBinding, std::string> {
            svc_detail::PluginServiceState const* service = nullptr;
            for (auto const& handle : handles) {
                auto state = handle.get_if<svc_detail::PluginServiceState>();
                if (!state || state->name != name) continue;
                if (service) return std::unexpected("ambiguous control service name");
                service = state;
            }
            if (!service || !service->active) return std::unexpected("control service not active");
            auto flag = std::to_underlying(action);
            if (!service->control || !std::has_single_bit(flag) || !(service->control->actions & flag))
                return std::unexpected("unsupported service control action");
            return ControlBinding{service->profile, service->control, service->stopping.get_token()};
        }

        auto exchange_control(corosio::io_context& io, std::expected<ControlBinding, std::string> binding,
                              ServiceCommand command) -> capy::task<std::expected<ServiceStatus, std::string>> {
            // The service closes admission first. Keep the profile alive until
            // cancellation drains the last I/O and the module closes its session.
            if (!binding) co_return std::unexpected(std::move(binding.error()));
            auto const& control = *binding->api;
            std::stop_source cancel;
            std::stop_callback shutdown{binding->stopping, [&cancel]() noexcept { cancel.request_stop(); }};
            auto parent = co_await capy::this_coro::stop_token;
            if (cancel.stop_requested() || parent.stop_requested())
                co_return std::unexpected("control request canceled");

            nx_control_stream stream{};
            nx_option_text key{command.key.data(), command.key.size()};
            if (auto error = control.open(binding->profile->configuration, std::to_underlying(command.action), key, &stream))
                co_return std::unexpected(error);
            std::unique_ptr<void, decltype(control.close)> session{stream.session, control.close};
            if (!session || !stream.port || !stream.host.data || !stream.host.size)
                co_return std::unexpected("invalid control stream");
            std::string_view host{stream.host.data, stream.host.size};
            auto deadline = Clock::now() + std::chrono::seconds(2);
            auto timed = [&](auto&& operation) {
                return net::OperationToken(corosio::timeout(std::forward<decltype(operation)>(operation), deadline),
                                           cancel);
            };
            auto failure = [&](std::string_view operation, std::error_code error) -> std::unexpected<std::string> {
                if (cancel.stop_requested() || error == capy::cond::canceled)
                    return std::unexpected(std::string{"control request canceled"});
                if (Clock::now() >= deadline || capy::is_timeout(error))
                    return std::unexpected(std::format("control {} timed out", operation));
                return std::unexpected(std::format("control {} failed", operation));
            };

            corosio::endpoint literal;
            std::vector<corosio::endpoint> resolved;
            std::span<corosio::endpoint const> candidates;
            if (auto ip = platform::parse_ip_address(host)) {
                if (ip->size == 4) {
                    corosio::ipv4_address::bytes_type bytes{};
                    std::copy_n(ip->bytes.begin(), bytes.size(), bytes.begin());
                    literal = corosio::endpoint(corosio::ipv4_address(bytes), stream.port);
                } else literal = corosio::endpoint(corosio::ipv6_address(ip->bytes), stream.port);
                candidates = {&literal, 1};
            } else {
                corosio::resolver resolver(io);
                auto [ec, list] = co_await timed(resolver.resolve(std::string{host}, std::to_string(stream.port)));
                if (ec || list.empty()) co_return failure("resolve", ec);
                for (auto const& endpoint : list) resolved.push_back(endpoint);
                candidates = resolved;
            }

            corosio::tcp_socket socket(io);
            platform::TcpSocketOptions options;
            bool preparation_failed = false;
            auto [error, peer] = co_await timed(
                net::connect_tcp_endpoints(socket, candidates, options, preparation_failed, deadline));
            (void)peer;
            if (error) co_return failure(preparation_failed ? "socket preparation" : "connect", error);

            // Most replies fit in the first read. Grow only when the plugin
            // asks to retain a full prefix, up to its advertised wire limit.
            std::array<char, 1024> local;
            std::unique_ptr<char[]> storage;
            std::span<char> prefix = std::span{local}.first(std::min<std::size_t>(local.size(), control.max_reply));
            std::size_t received = 0;
            bool eof = false;
            std::error_code read_error;
            for (;;) {
                nx_control_result result{};
                auto next = control.step(session.get(), {prefix.data(), received}, eof, &result);
                if (cancel.stop_requested() || Clock::now() >= deadline) co_return failure("exchange", {});
                if (next == NX_READY) {
                    ServiceStatus status{.code = result.code};
                    if (result.flags & NX_CONTROL_PROGRESS) {
                        if (result.progress > 100) co_return std::unexpected("invalid control progress");
                        status.progress = result.progress;
                    }
                    co_return status;
                }
                if (next < 0) {
                    auto message = result.error ? result.error : "control request failed";
                    if (result.code) co_return std::unexpected(std::format("{} ({})", message, result.code));
                    co_return std::unexpected(message);
                }
                if (read_error || eof) co_return failure("read", read_error);
                if (next == NX_WRITE) {
                    if (!result.output.data || !result.output.size)
                        co_return std::unexpected("invalid control write");
                    auto [ec, sent] = co_await timed(
                        capy::write(socket, capy::const_buffer(result.output.data, result.output.size)));
                    if (ec || sent != result.output.size) co_return failure("write", ec);
                    received = 0;
                } else if (next == NX_READ_PREFIX && received < control.max_reply) {
                    if (received == prefix.size()) {
                        auto capacity = received + std::min(received, control.max_reply - received);
                        auto larger = std::make_unique_for_overwrite<char[]>(capacity);
                        std::ranges::copy(prefix, larger.get());
                        storage = std::move(larger);
                        prefix = {storage.get(), capacity};
                    }
                    auto room = prefix.size() - received;
                    auto [ec, count] = co_await timed(
                        socket.read_some(capy::mutable_buffer(prefix.data() + received, room)));
                    if (count > room) co_return std::unexpected("invalid control read length");
                    received += count;
                    eof = capy::is_eof(ec) || (!ec && !count);
                    if (ec && !eof) {
                        if (!count) co_return failure("read", ec);
                        read_error = ec; // Deliver a committed prefix once, even on error.
                    }
                } else co_return std::unexpected("invalid control operation");
            }
        }
    }

    auto OptionalServicesRuntime::control_service(corosio::io_context& io, std::string_view name,
                                                  ServiceCommand command) const
        -> capy::task<std::expected<ServiceStatus, std::string>> {
        // Resolve synchronously, before the task can suspend or a reload can
        // invalidate its handle. The coroutine owns only an operation lease.
        auto binding = bind_control(services_, name, command.action);
        return exchange_control(io, std::move(binding), std::move(command));
    }
}
