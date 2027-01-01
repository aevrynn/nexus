export module cli.rule_fetch_redirect;
import std;
import functional;
import config;
import http.header;
import http.named_client;
import cli.rule_fetch_response;
import cli.rule_fetch_url;
import cli.rule_fetch_alternative;
import cli.rule_fetch_cache;
import cli.rule_watch_client;
import capy;
import corosio;

export namespace cli::rule_fetch_detail {
    // Both the standalone watcher and background updates drive their
    // client's executor until the operation releases its borrowed views.
    inline auto fetch_response(http::NamedHttpClient& client, http::NamedHttpRequest request,
        std::optional<http::HttpHeaderConsumer> observe, std::stop_token token) -> cli::rule_fetch::Result {
        auto& context = client.executor();
        std::string body;
        auto consume = [&](std::string_view bytes, Clock::time_point) -> capy::task<bool> {
            body.append(bytes);
            co_return true;
        };
        std::optional<cli::rule_fetch::Result> result;
        bool done = false;
        context.restart();
        capy::run_async(context.get_executor(), token, [&](auto value) noexcept {
            if (value) result.emplace(cli::rule_fetch::Response{*value, std::move(body)});
            else result.emplace(std::unexpected(std::move(value.error())));
            done = true;
            context.stop();
        }, [&](std::exception_ptr) noexcept { done = true; context.stop(); })(client.get(request, consume, observe));
        while (!done) {
            if (context.stopped()) context.restart();
            if (!context.run() && !context.stopped()) break;
        }
        if (!result) return std::unexpected("HTTPS operation did not complete");
        return std::move(*result);
    }

    struct ManagedRedirectResult {
        cli::rule_fetch::Result response;
        EntityTag validator;
        Url final_url;
        bool conditional = false;
    };

    inline auto fetch_managed_with_redirects(
        void* client_pool, config::Config const& config, std::string_view client_name,
        Url initial_url, std::string_view clean_tag, std::stop_token external_stop,
        std::string_view label, functional::function_ref<void(std::string_view, std::string_view)> extra_header)
        -> ManagedRedirectResult {
        using Clock = std::chrono::steady_clock;
        Url current = initial_url;
        std::vector<std::string> visited{canonical_redirect_key(current)};
        auto const started = Clock::now();
        Clock::time_point deadline{};
        bool cross_origin = false;
        bool initial_conditional = false;
        unsigned max_redirects = 0;

        for (unsigned hop = 0;; ++hop) {
            auto created = acquire_pooled_client(client_pool, config, client_name, current.authority);
            if (!created) {
                return {std::unexpected(created.error()), {}, std::move(current), initial_conditional};
            }
            auto& client = *created->client;
            auto const& selected = client.settings();
            if (hop == 0) {
                deadline = started + std::chrono::milliseconds(selected.timeout_ms);
                max_redirects = selected.max_redirects;
            }
            bool const conditional = hop == 0 && !clean_tag.empty() &&
                std::ranges::none_of(selected.headers, [](auto const& f) {
                    return f.first == "if-none-match" || f.first == "if-modified-since" || f.first == "if-match";
                });
            if (hop == 0) initial_conditional = conditional;
            std::vector<http::HeaderField> req_headers;
            if (conditional) req_headers.push_back({"if-none-match", clean_tag});
            EntityTag validator;
            Location location;
            bool const allow_redirect = max_redirects > 0;
            auto on_header = [&](std::string_view name, std::string_view value) {
                std::string lname(name);
                for (auto& ch : lname) if (ch >= 'A' && ch <= 'Z') ch = static_cast<char>(ch - 'A' + 'a');
                validator.add(lname, value);
                if (allow_redirect) location.add(lname, value);
                extra_header(lname, value);
            };
            auto result = fetch_response(client,
                {current.target, req_headers, deadline, {}, started, conditional, allow_redirect, cross_origin},
                http::HttpHeaderConsumer(on_header), external_stop);
            if (external_stop.stop_requested()) {
                return {std::unexpected(std::string("HTTPS ") + std::string(label) + " fetch canceled"), {}, std::move(current), initial_conditional};
            }
            if (!result) {
                return {std::move(result), std::move(validator), std::move(current), initial_conditional};
            }
            release_pooled_client(client_pool, client_name, current.authority,
                std::move(created->deps), std::move(created->config_sig), std::move(created->client));
            if (!http::redirect_status(result->status)) {
                return {std::move(result), std::move(validator), std::move(current), initial_conditional};
            }
            if (hop >= max_redirects || Clock::now() >= deadline) {
                return {std::unexpected(std::string("HTTPS ") + std::string(label) + " redirect limit or deadline exceeded"),
                        {}, std::move(current), initial_conditional};
            }
            auto next = location.follow_url(current);
            if (!next) {
                return {std::unexpected(std::string("HTTPS ") + std::string(label) + " redirect has an invalid or non-HTTPS target"),
                        {}, std::move(current), initial_conditional};
            }
            auto canon = canonical_redirect_key(*next);
            if (std::ranges::find(visited, canon) != visited.end()) {
                return {std::unexpected(std::string("HTTPS ") + std::string(label) + " redirect loop detected"),
                        {}, std::move(current), initial_conditional};
            }
            if (!same_origin(initial_url, *next)) cross_origin = true;
            current = std::move(*next);
            visited.push_back(std::move(canon));
        }
    }
}
