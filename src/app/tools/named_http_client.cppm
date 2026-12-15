export module http.named_client;
import std;
import functional;
import config;
import cli.dns_transports;
import cli.rule_fetch_h2;
import cli.rule_fetch_h3;
import http.connect;
import http.header;
import http.named_http1_pool;
import relay;
import tls.profiles;
import capy;
import corosio;

export namespace http {
    using HttpDeadline=std::chrono::steady_clock::time_point;
    using HttpBodyConsumer=functional::function_ref<capy::task<bool>(std::string_view,HttpDeadline)>;
    using HttpHeaderConsumer=functional::function_ref<void(std::string_view,std::string_view)>;

    struct NamedHttpRequest {
        std::string_view target;
        std::span<HeaderField const> headers;
        HttpDeadline deadline;
        std::optional<std::uint16_t> alternative_port;
        std::optional<HttpDeadline> started;
        bool allow_not_modified=false;
        bool allow_redirect=false;
        bool strip_sensitive_headers=false;
    };

    // Runs on its executor. The caller joins requests before destroying the
    // client. Request views and the consumers remain valid through completion.
    // The body is provisional until the result confirms a complete response.
    class NamedHttpClient {
        config::Config config_;
        std::size_t index_;
        ConnectRequest destination_;
        std::string authority_;
        tls::ShapedClientProfile tls_;
        std::vector<cli::DnsProtection> dns_transports_;
        std::optional<corosio::io_context> direct_;
        std::unique_ptr<relay::Server> server_;
        std::size_t active_=0;
        cli::rule_fetch::Http2Pool h2_;
        cli::rule_fetch::Http3Pool h3_;
        detail::Http1Pool h1_;

        NamedHttpClient(config::Config value,std::size_t selected,ConnectRequest target,std::string host,
            tls::ShapedClientProfile profile,std::vector<cli::DnsProtection> transports);
    public:
        ~NamedHttpClient();
        NamedHttpClient(NamedHttpClient const&)=delete;
        auto operator=(NamedHttpClient const&) -> NamedHttpClient& = delete;

        [[nodiscard]] static auto create(config::Config config,std::string_view name,std::string_view authority)
            -> std::expected<std::unique_ptr<NamedHttpClient>,std::string>;

        [[nodiscard]] auto executor() noexcept -> corosio::io_context&;
        [[nodiscard]] auto settings() const noexcept -> config::NamedHttpClient const&;
        [[nodiscard]] auto allows_http3_alternative() const noexcept -> bool;

        auto get(NamedHttpRequest request,HttpBodyConsumer body,std::optional<HttpHeaderConsumer> headers={})
            -> capy::task<std::expected<unsigned,std::string>>;
    };
}
