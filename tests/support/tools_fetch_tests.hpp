// Included in the Linux control CLI fixture.
#pragma once

    auto test_tools_fetch_parser_and_loopback() -> void {
        using namespace cli::fetch;
        // A failed task must propagate its error even when the executor
        // stops during the request and needs another turn to finish.
        {
            corosio::io_context io;
            auto fail = [&]() -> capy::task<> {
                io.stop();
                co_await capy::yield_to_executor();
                throw std::runtime_error("diagnostic failed");
            };
            try {
                cli::run_diagnostic(io, nullptr, fail);
                require(false);
            } catch (std::runtime_error const& error) {
                require(std::string_view(error.what()) == "diagnostic failed");
            }
        }
        auto u1 = parse_fetch_url("https://example.com/path?a=1");
        require(u1 && u1->https && u1->destination.port == 443 && u1->target == "/path?a=1");
        auto u2 = parse_fetch_url("http://127.0.0.1:8080");
        require(u2 && !u2->https && u2->destination.port == 8080 && u2->target == "/");
        auto u3 = parse_fetch_url("https://[::1]:8443/v1");
        require(u3 && u3->https && u3->destination.port == 8443);
        require(!parse_fetch_url("ftp://example.com/file").has_value());

        auto h1 = parse_header_line("X-Custom: hello world");
        require(h1 && h1->name == "X-Custom" && h1->value == "hello world");
        require(!parse_header_line("InvalidHeader").has_value());

        std::array<char const*, 9> argv_ok{"fetch", "http://127.0.0.1/test", "-X", "post", "-d", "abc", "-H", "X-A: 1", "--json"};
        auto parsed = parse_fetch_args(static_cast<int>(argv_ok.size()), const_cast<char**>(argv_ok.data()));
        require(parsed && parsed->method == "POST" && parsed->body == "abc" && parsed->headers.size() == 1 && parsed->json);

        std::array<char const*, 4> argv_bad{"fetch", "http://127.0.0.1/", "--outbound", "proxy"};
        require(!parse_fetch_args(static_cast<int>(argv_bad.size()), const_cast<char**>(argv_bad.data())).has_value());

        // Live loopback HTTP/1.1 server for GET, HEAD, and POST.
        platform::UniqueFd lfd(::socket(AF_INET, SOCK_STREAM, 0));
        require(lfd.valid());
        int one = 1;
        (void)::setsockopt(lfd.get(), SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in sin{};
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = 0;
        require(::bind(lfd.get(), reinterpret_cast<sockaddr*>(&sin), sizeof(sin)) == 0);
        require(::listen(lfd.get(), 8) == 0);
        socklen_t slen = sizeof(sin);
        require(::getsockname(lfd.get(), reinterpret_cast<sockaddr*>(&sin), &slen) == 0);
        auto port = ntohs(sin.sin_port);

        std::thread server_thr([fd = lfd.get()] {
            for (int i = 0; i < 3; ++i) {
                platform::UniqueFd cfd(::accept(fd, nullptr, nullptr));
                if (!cfd.valid()) break;
                std::string req;
                char buf[2048];
                while (!req.contains("\r\n\r\n")) {
                    auto n = ::recv(cfd.get(), buf, sizeof(buf), 0);
                    if (n <= 0) break;
                    req.append(buf, static_cast<std::size_t>(n));
                }
                bool is_head = req.starts_with("HEAD ");
                bool is_post = req.starts_with("POST ");
                std::string body = is_post ? "post-ok" : "hello-nexus-fetch";
                std::string resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Echo-Method: ";
                resp += is_head ? "HEAD" : is_post ? "POST" : "GET";
                resp += "\r\nContent-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n";
                if (!is_head) resp += body;
                (void)::send(cfd.get(), resp.data(), resp.size(), 0);
            }
        });

        FetchOptions get_opts{};
        get_opts.url = std::format("http://127.0.0.1:{}/hello?x=1", port);
        get_opts.headers.push_back({"X-Probe", "control-cli"});
        auto get_res = run_fetch(get_opts);
        require(get_res && get_res->status == 200 && get_res->protocol == "http/1.1");
        require(get_res->resolved_ip == "127.0.0.1" && get_res->body_bytes == 17 && get_res->body_preview == "hello-nexus-fetch");
        auto j = format_fetch_json(*get_res);
        require(j.contains("\"protocol\":\"http/1.1\"") && j.contains("\"status\":200"));

        FetchOptions head_opts = get_opts;
        head_opts.method = "HEAD";
        auto head_res = run_fetch(head_opts);
        require(head_res && head_res->status == 200 && head_res->body_bytes == 0);

        FetchOptions post_opts = get_opts;
        post_opts.method = "POST";
        post_opts.body = "payload=1";
        auto post_res = run_fetch(post_opts);
        require(post_res && post_res->status == 200 && post_res->body_preview == "post-ok");

        server_thr.join();
    }
