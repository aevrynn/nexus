#pragma once

namespace quic_test {
    struct Echo {
        corosio::io_context& context;
        corosio::tcp_acceptor listener;
        corosio::udp_socket socket;
        nx_destination tcp_peer{}, udp_peer{};

        static auto echo(corosio::tcp_socket client) -> capy::task<> {
            std::array<std::uint8_t,4096> bytes{};
            for (;;) {
                auto [error,n] = co_await client.read_some(capy::mutable_buffer(bytes.data(),bytes.size()));
                if (n) {
                    auto [failed,written] = co_await capy::write(client,capy::const_buffer(bytes.data(),n));
                    if (failed || written != n) co_return;
                }
                if (error || !n) co_return;
            }
        }
        auto accept() -> capy::task<> {
            for (;;) {
                corosio::tcp_socket client(context);
                auto [error] = co_await listener.accept(client);
                if (error) co_return;
                capy::run_async(context.get_executor())(echo(std::move(client)));
            }
        }
        auto receive() -> capy::task<> {
            std::array<std::uint8_t,65535> bytes;
            for (;;) {
                corosio::endpoint source;
                auto [error,n] = co_await socket.recv_from(capy::mutable_buffer(bytes.data(),bytes.size()),source);
                if (error) co_return;
                auto [failed,written] = co_await socket.send_to(capy::const_buffer(bytes.data(),n),source);
                if (failed || written != n) co_return;
            }
        }
        explicit Echo(corosio::io_context& ctx) : context(ctx), listener(ctx), socket(ctx) {
            corosio::endpoint local{corosio::ipv4_address::loopback(),0};
            if (listener.open(corosio::family::v4) || listener.bind(local) || listener.listen() ||
                socket.open(corosio::family::v4) || socket.bind(local)) throw std::runtime_error("cannot bind echo service");
            tcp_peer = loopback(listener.local_endpoint().port());
            udp_peer = loopback(socket.local_endpoint().port());
            capy::run_async(ctx.get_executor())(accept());
            capy::run_async(ctx.get_executor())(receive());
        }
        auto stop() noexcept -> void { listener.close(); socket.close(); }
        struct Stop {
            Echo& owner;
            ~Stop() { owner.stop(); }
        };
    };

    inline auto open_when_writable(qa::Client& client,nx_destination dst,Time deadline)
        -> capy::task<std::expected<std::unique_ptr<qa::TcpChannel>,int>> {
        auto& event = client.driver().changed();
        while (qa::Clock::now() < deadline && client.application().available()) {
            auto stream = tcp(client,dst,deadline);
            if (stream || stream.error() != NX_QUIC_BLOCKED) co_return std::move(stream);
            event.clear();
            auto [error] = co_await corosio::timeout(event.wait(),deadline);
            if (error) break;
        }
        co_return std::unexpected(NX_QUIC_ERROR);
    }
}
