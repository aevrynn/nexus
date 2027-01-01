// Included by the socket binding fixture inside its anonymous namespace.
    // Fail in open() so the permission fallback needs neither real
    // interfaces nor a privileged network namespace.
    struct DeniedSocket {
        using endpoint_type = io::endpoint;
        struct Counts { unsigned bound, opens=0; };
        Counts* calls;
        explicit DeniedSocket(Counts& state) : calls(&state) {}
        auto context() -> Counts& { return *calls; }
        auto is_open() const -> bool { return false; }
        auto close() -> void {}
        auto native_handle() const -> int { return -1; }
        auto open(io::family) -> std::error_code {
            return std::make_error_code(++calls->opens <= calls->bound
                ? std::errc::operation_not_permitted : std::errc::connection_refused);
        }
        auto assign(int) -> std::error_code { std::terminate(); }
        auto bind(io::endpoint) -> std::error_code { std::terminate(); }
        auto connect(io::endpoint) -> capy::task<capy::results<>> { std::terminate(); }
    };

    auto test_attempt_dispatch() -> bool {
        auto ctx = io::make_io_context(false);
        bool passed = false;
        auto exercise = [&]() -> capy::task<> {
            io::tcp_socket socket(ctx);
            auto ep = io::endpoint(io::ipv4_address::loopback(), 443);
            std::array<io::endpoint, 65> candidates;
            candidates.fill(ep);
            platform::TcpSocketOptions invalid;
            invalid.keepalive_idle_seconds = 0; // Fail preparation before opening a socket.
            for (unsigned count : {2u, 8u, 9u, 33u, 64u, 65u}) for (unsigned limit : {1u, count}) {
                bool prep_failed = false;
                unsigned admitted = 0;
                auto condition = [&](std::error_code const&, io::endpoint const&) { return ++admitted <= limit; };
                std::uint32_t selected = 42;
                auto operation = net::connect_tcp_endpoints(socket, std::span(candidates).first(count),
                    invalid, prep_failed, platform::SocketDeadline::max(), &selected, condition);
                if (admitted || selected) co_return;
                auto [ec, endpoint] = co_await std::move(operation);
                if (ec != std::errc::invalid_argument || !prep_failed || admitted != count || selected || socket.is_open())
                    co_return;
            }
            platform::TcpSocketOptions dynamic;
            dynamic.binding.network = std::make_shared<platform::network::InterfaceSelection>(
                [](bool) noexcept {
                    platform::network::InterfaceCandidates result{};
                    result.indices.push_back(1);
                    result.parallel_fallback = true;
                    return result;
                });
            for (unsigned count : {1u, 2u, 8u, 9u, 17u, 65u}) {
                DeniedSocket::Counts calls{count};
                DeniedSocket denied(calls);
                unsigned admitted = 0;
                bool prep_failed = false;
                auto accept = [&](std::error_code const&, io::endpoint const&) { ++admitted; return true; };
                auto [ec, endpoint] = co_await net::detail::connect_prepared(denied,
                    std::span(candidates).first(count), accept, dynamic, prep_failed,
                    platform::SocketDeadline::max(), nullptr);
                if (ec != std::errc::connection_refused || prep_failed ||
                    admitted != count || calls.opens != 2 * count) co_return;
            }
            // No valid candidate. The stream remains alive but should no
            // longer own the selection policy after the dial has drained.
            std::weak_ptr<platform::network::InterfaceSelection const> policy = dynamic.binding.network;
            // The one-address path owns its endpoint and selection policy
            // until the operation drains, including cancellation before I/O.
            for (bool cancel : {false, true}) {
                net::FastOpenStream fixed(ctx, io::endpoint{}, platform::SocketDeadline::max(), dynamic);
                if (policy.use_count() != 2) co_return;
                if (cancel) {
                    fixed.cancel();
                    if (policy.use_count() != 1) co_return;
                }
                if (co_await fixed.close_output() || policy.use_count() != 1 || fixed.remote_endpoint().port()) co_return;
            }
            net::FastOpenStream stream(ctx, std::vector<io::endpoint>(65),
                platform::SocketDeadline::max(), std::move(dynamic));
            if (co_await stream.close_output() || !policy.expired() || stream.remote_endpoint().port()) co_return;
            passed = true;
        };
        capy::run_async(ctx.get_executor(), [] {}, [](std::exception_ptr) noexcept {})(exercise());
        (void)ctx.run();
        return passed;
    }
