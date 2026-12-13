export module tailscale.control_application;
import std;
import tailscale.control;
import tailscale.control_messages;
import tailscale.map_session;
import tailscale.snapshot;
import http2.client_channel;
import memory.budget;
import capy;

export namespace tailscale::control_application {
    namespace cm = control_messages;
    using Clock = std::chrono::steady_clock;
    enum class Error { allocation, register_encoding, register_denied, needs_login, endpoint_update, map_request,
                       map_stream, map_policy, timeout, ended };

    struct Options {
        std::string_view authority;
        cm::RegisterRequest registration;
        std::span<const cm::Endpoint> endpoints;
        std::uint64_t connection_generation;
        std::chrono::seconds map_idle = std::chrono::seconds(90);
        bool* registered = nullptr;
        std::optional<cm::DiscoKey> disco;
        void(*on_registration)(void*, cm::RegistrationState, std::string_view auth_url, std::string_view error) = nullptr;
        void* on_registration_ctx = nullptr;
    };

    namespace detail {
        using Bytes = std::span<const std::uint8_t>;
        using Body = std::vector<std::uint8_t>;
        using capy_result = std::expected<void, Error>;

        struct NeverStopping {
            constexpr auto operator()() const noexcept -> bool { return false; }
        };

        template<class S>
        constexpr auto is_stopping(S const& s) noexcept -> bool {
            if constexpr (std::same_as<std::remove_cvref_t<S>, std::stop_token>)
                return s.stop_requested();
            else
                return static_cast<bool>(s());
        }

        inline auto fields(std::string_view authority, std::string_view path, std::string_view length)
            -> std::array<http2::FieldView,6> {
            return {{{":method", "POST"}, {":scheme", "https"}, {":authority", authority},
                     {":path", path}, {"content-type", "application/json"}, {"content-length", length}}};
        }

        template<class Channel>
        auto submit(Channel& channel, std::string_view authority, std::string_view path, Bytes body) {
            auto length = std::to_string(body.size());
            return channel.submit(fields(authority, path, length), {body, true});
        }

        template<class Channel> struct Borrow {
            Channel& channel;
            http2::StreamTicket ticket;
            bool released = false;
            ~Borrow() {
                if (!released) {
                    auto done = channel.release(ticket);
                    if (!done || !*done) channel.cancel();
                }
            }
        };

        template<class Channel>
        auto finish_borrow(Channel& channel, http2::StreamTicket ticket, Borrow<Channel>& borrow,
                           Clock::time_point deadline) -> capy::task<void> {
            if (borrow.released) co_return;
            auto limit = std::min(deadline, Clock::now() + std::chrono::milliseconds(250));
            for (;;) {
                auto done = channel.release(ticket);
                if (done && *done) {
                    borrow.released = true;
                    co_return;
                }
                if (!done || channel.drained() || channel.failure() || Clock::now() >= limit) break;
                if (!co_await channel.wait_change(limit)) break;
            }
            channel.cancel();
            borrow.released = true;
        }

        struct Response {
            unsigned status = 0;
            Body body;
        };

        template<class Channel, class Stopping = NeverStopping>
        auto collect(Channel& channel, http2::StreamTicket ticket, Clock::time_point deadline,
                     Stopping const& stopping = {})
            -> capy::task<std::optional<Response>> {
            constexpr std::size_t max_reply = 16384;
            Response result;
            while (Clock::now() < deadline && !is_stopping(stopping)) {
                auto response = channel.response(ticket);
                auto data = channel.peek(ticket);
                if (!response || !data || response->failure) co_return std::nullopt;
                result.status = response->status;
                if (!data->empty()) {
                    if (data->size() > max_reply - result.body.size()) co_return std::nullopt;
                    result.body.append_range(*data);
                    if (!channel.consume(ticket, data->size())) co_return std::nullopt;
                    continue;
                }
                if (response->remote_end && response->closed) {
                    auto released = channel.release(ticket);
                    if (!released) co_return std::nullopt;
                    if (*released) co_return result;
                }
                if (!co_await channel.wait_change(deadline)) break;
            }
            co_return std::nullopt;
        }

        inline auto bytes(std::string_view value) noexcept -> Bytes {
            return {reinterpret_cast<const std::uint8_t*>(value.data()), value.size()};
        }

        template<class Channel, class Stopping = NeverStopping>
        auto update_endpoints(Channel& channel, Options const& options, Clock::time_point deadline,
                              Stopping const& stopping = {})
            -> capy::task<capy_result> {
            if (is_stopping(stopping)) co_return std::unexpected(Error::ended);
            auto update = cm::encode_map_request(options.registration.node, cm::MapRequestMode::endpoints,
                options.endpoints, options.disco, options.registration.advertise_routes);
            if (!update) co_return std::unexpected(Error::endpoint_update);
            auto ticket = submit(channel, options.authority, "/machine/map", bytes(*update));
            if (!ticket) co_return std::unexpected(is_stopping(stopping) ? Error::ended : Error::endpoint_update);
            Borrow update_body{channel, *ticket};
            auto updated = co_await collect(channel, *ticket, deadline, stopping);
            if (updated) update_body.released = true;
            else if (is_stopping(stopping)) { channel.cancel(); update_body.released = true; }
            else co_await finish_borrow(channel, *ticket, update_body, deadline);
            if (is_stopping(stopping)) co_return std::unexpected(Error::ended);
            if (!updated || updated->status != 200 || !updated->body.empty())
                co_return std::unexpected(Error::endpoint_update);
            co_return capy_result{};
        }

        template<class Channel, class Stopping = NeverStopping>
        auto register_and_update(Channel& channel, Options const& options, Clock::time_point deadline,
                                 Stopping const& stopping = {})
            -> capy::task<capy_result> {
            if (is_stopping(stopping)) co_return std::unexpected(Error::ended);
            if (!options.registered || !*options.registered) {
                std::array<std::uint8_t, 16384> storage{};
                auto wire = cm::encode_register(storage, options.registration);
                if (!wire) co_return std::unexpected(Error::register_encoding);
                auto registration = submit(channel, options.authority, "/machine/register", wire->bytes());
                if (!registration) { wire->clear(); co_return std::unexpected(is_stopping(stopping) ? Error::ended : Error::register_denied); }
                Borrow registration_body{channel, *registration};
                auto reply = co_await collect(channel, *registration, deadline, stopping);
                if (reply) registration_body.released = true;
                else if (is_stopping(stopping)) { channel.cancel(); registration_body.released = true; }
                else co_await finish_borrow(channel, *registration, registration_body, deadline);
                wire->clear();
                if (is_stopping(stopping)) co_return std::unexpected(Error::ended);
                if (!reply) co_return std::unexpected(Error::register_denied);
                auto decision = cm::parse_register(reply->status, reply->body);
                if (!decision) co_return std::unexpected(Error::register_denied);
                if (options.on_registration) {
                    auto unquote = [](cm::JsonField const& f) -> std::string {
                        if (f.presence != cm::Presence::value || f.json.size() < 2 ||
                            f.json.front() != '"' || f.json.back() != '"') return {};
                        auto s = f.json.substr(1, f.json.size() - 2);
                        std::string out;
                        out.reserve(s.size());
                        for (std::size_t i = 0; i < s.size(); ++i) {
                            if (s[i] == '\\' && i + 1 < s.size()) {
                                char c = s[++i];
                                if (c == '"' || c == '\\' || c == '/') out.push_back(c);
                                else if (c == 'n') out.push_back('\n');
                                else if (c == 'r') out.push_back('\r');
                                else if (c == 't') out.push_back('\t');
                                else if (c == 'u' && i + 4 < s.size()) {
                                    unsigned v = 0;
                                    auto [e, ec] = std::from_chars(s.data() + i + 1, s.data() + i + 5, v, 16);
                                    if (ec == std::errc{} && e == s.data() + i + 5 && v >= 0x20 && v < 0x7f) {
                                        out.push_back(static_cast<char>(v));
                                        i += 4;
                                    }
                                }
                            } else out.push_back(s[i]);
                        }
                        return out;
                    };
                    auto url = unquote(decision->auth_url);
                    auto err = unquote(decision->error);
                    options.on_registration(options.on_registration_ctx, decision->state, url, err);
                }
                if (decision->state == cm::RegistrationState::pending || decision->state == cm::RegistrationState::expired)
                    co_return std::unexpected(Error::needs_login);
                if (decision->state != cm::RegistrationState::authorized)
                    co_return std::unexpected(Error::register_denied);
                if (options.registered) *options.registered = true;
            }

            co_return co_await update_endpoints(channel, options, deadline, stopping);
        }
    }

    template<class Channel, class Stopping = detail::NeverStopping>
    auto update_endpoints(Channel& channel, std::string_view authority, control::NodePublic node,
                          std::span<cm::Endpoint const> endpoints, std::optional<cm::DiscoKey> disco,
                          Clock::time_point deadline, Stopping stopping = {}) -> capy::task<std::expected<void, Error>> {
        Options options{authority,{node},endpoints,0};
        options.disco=disco;
        co_return co_await detail::update_endpoints(channel, options, deadline, stopping);
    }

    // Run alongside the authenticated connection's single H2 driver and join
    // both tasks before destroying it. Sink installs a view synchronously. It
    // must stop forwarding on revoke and must never retain borrowed Map data.
    template<class Channel, class Sink, class Stopping = detail::NeverStopping>
    auto run(Channel& channel, Options const& options, Sink& sink,
             std::shared_ptr<memory::Budget> const& budget, Clock::time_point deadline,
             Stopping stopping = {})
        -> capy::task<detail::capy_result> {
        struct Drain {
            Channel& channel;
            Sink& sink;
            ~Drain() { sink.revoke(); channel.cancel(); }
        } drain{channel, sink};
        using State = map_session::State;
        using Scratch = snapshot::Scratch;
        auto charge = memory::Budget::reserve(budget, cm::max_json_bytes + sizeof(State) +
                                               sizeof(cm::MapCandidate) + sizeof(Scratch) + 65536);
        if (!charge) co_return std::unexpected(Error::allocation);
        if (!options.connection_generation || options.map_idle <= std::chrono::seconds(0))
            co_return std::unexpected(Error::map_request);
        if (detail::is_stopping(stopping)) co_return std::unexpected(Error::ended);
        auto registered = co_await detail::register_and_update(channel, options, deadline, stopping);
        if (!registered) co_return std::unexpected(detail::is_stopping(stopping) ? Error::ended : registered.error());
        if (detail::is_stopping(stopping)) co_return std::unexpected(Error::ended);

        auto frame = std::make_unique<std::uint8_t[]>(cm::max_json_bytes);
        auto candidate = std::make_unique<cm::MapCandidate>();
        auto state = std::make_unique<State>();
        auto scratch = std::make_unique<Scratch>();
        struct RevokeBeforeStateDestruction {
            Sink& sink;
            ~RevokeBeforeStateDestruction() { sink.revoke(); }
        } revoke{sink};
        auto request = cm::encode_map_request(options.registration.node, cm::MapRequestMode::stream, {},
            options.disco, options.registration.advertise_routes);
        if (!request) co_return std::unexpected(Error::map_request);
        auto ticket = detail::submit(channel, options.authority, "/machine/map", detail::bytes(*request));
        if (!ticket) co_return std::unexpected(detail::is_stopping(stopping) ? Error::ended : Error::map_request);
        detail::Borrow map_body{channel, *ticket};
        map_session::Session map({options.registration.node, options.connection_generation, ticket->generation},
                                 std::span(frame.get(), cm::max_json_bytes), *candidate, *state, *scratch);
        auto err = Error::timeout;
        if (!map.active()) {
            err = Error::map_stream;
        } else {
            auto expires = deadline;
            std::uint64_t revision = 0;
            while (Clock::now() < expires) {
                if (detail::is_stopping(stopping)) { err = Error::ended; break; }
                auto response = channel.response(*ticket);
                auto data = channel.peek(*ticket);
                if (!response || !data || response->failure || (response->status && response->status != 200)) {
                    err = detail::is_stopping(stopping) ? Error::ended : Error::map_stream;
                    break;
                }
                if (!data->empty()) {
                    if (response->status != 200) { err = Error::map_stream; break; }
                    if (detail::is_stopping(stopping)) { err = Error::ended; break; }
                    auto ordinal = map.ordinal();
                    auto result = map.feed(*data);
                    if (result.error || result.consumed != data->size()) {
                        err = detail::is_stopping(stopping) ? Error::ended : Error::map_policy;
                        break;
                    }
                    if (auto next = state->revision(); next && next != revision) {
                        if (detail::is_stopping(stopping)) { err = Error::ended; break; }
                        if (!sink.install(*state)) {
                            err = detail::is_stopping(stopping) ? Error::ended : Error::map_policy;
                            break;
                        }
                        revision = next;
                    }
                    if (!channel.consume(*ticket, result.consumed)) {
                        err = detail::is_stopping(stopping) ? Error::ended : Error::map_stream;
                        break;
                    }
                    if (state->ready() && map.ordinal() != ordinal) expires = Clock::now() + options.map_idle;
                    continue;
                }
                if (response->remote_end && response->closed) {
                    err = map.eof() ? Error::ended : Error::map_stream;
                    break;
                }
                if (!co_await channel.wait_change(expires)) {
                    if (detail::is_stopping(stopping)) err = Error::ended;
                    break;
                }
            }
        }
        if (detail::is_stopping(stopping)) { channel.cancel(); map_body.released = true; }
        else co_await detail::finish_borrow(channel, *ticket, map_body, Clock::now() + std::chrono::milliseconds(250));
        co_return std::unexpected(err);
    }
}
