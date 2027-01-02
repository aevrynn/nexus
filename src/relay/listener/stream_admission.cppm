// A single authenticated request reader for TLS, upgraded streams and RPCs.
// A rejected prefix is available only to a configured plain-TLS fallback.
module relay:stream_admission;
import std;
import net.unified_stream;
import net.stream_transform;
import functional;
import net.packet_ports;
import config;
import capy;
import corosio;
import rules;
import relay.plugin;
import httpupgrade;
import tls.byte_stream;
import tls.server_credential;
import tls.server_handshake_io;
import tls.corosio_server_handshake;
import tls.profiles;
import memory.budget;
import tls.ech_server;
import tls.corosio_application;
import utility;
import :types;
import :session_interface;
import :traffic_interface;
import :transport_helpers;
import :http_tunnel_profile;
import :mux_transport;
import :tls_auth_server;

namespace relay::admission {
    struct Profile {
        std::optional<tls::ServerCredential> credential;
        std::shared_ptr<tls::AtomicServerCredential> atomic_credential;
        std::shared_ptr<tls::EchServerKeys const> ech_keys;
        plugin::Admission policy;
        std::vector<std::string> names;
        std::optional<httpupgrade::Profile> transport;
        std::optional<http_tunnel::Profile> http_tunnel;
        std::optional<mux_transport::Inbound> multiplex;
        std::optional<config::FallbackTarget> fallback;
        std::vector<config::FallbackTarget> overrides;
        TrafficProtocol tcp, udp;
        std::optional<TlsAuthServerProfile> authentication;
        net::StreamTransformProfile transform;
        std::unique_ptr<net::channel::ServerDirect::Handover> handover;
    };

    auto load_security(Profile&, config::StreamInbound const&, InboundTlsRuntime const&, bool preflight)
        -> std::expected<void, std::string>;

    auto establish(Session& session, corosio::io_context& context, net::UnifiedStreamSocket& socket, Profile const& profile,
                   Clock::time_point deadline, std::string& alpn)
        -> capy::task<std::optional<tls::detail::ServerAsyncResult>> {
        auto millis = [](Clock::time_point value) {
            return std::chrono::duration_cast<std::chrono::milliseconds>(value.time_since_epoch()).count();
        };
        auto start = millis(session.started), end = millis(deadline);
        if (start < 0 || end <= start) co_return std::nullopt;
        auto budget = std::make_shared<memory::Budget>(8u * 1024 * 1024);
        if (profile.authentication)
            co_return co_await tls_auth_server::establish(session, context, *profile.authentication, budget, start, end,
                                                      profile.policy.required);
        std::optional<tls::ServerCredential> snapshot;
        if (profile.atomic_credential) {
            auto current = profile.atomic_credential->clone_current();
            if (!current) co_return std::nullopt;
            snapshot.emplace(std::move(*current));
        }
        auto const& credential = snapshot ? snapshot : profile.credential;
        if (!credential) co_return std::nullopt;
        auto const& protocols = profile.policy.preferences;
        auto handshake = protocols.empty()
            ? tls::make_server_handshake(*credential, start, end, budget, profile.policy.required, profile.ech_keys)
            : tls::make_server_handshake(*credential, start, end, budget, protocols, true, profile.ech_keys);
        if (!handshake) co_return std::nullopt;
        auto result = co_await tls::detail::server_handshake(socket, *handshake, budget);
        if (!result || session.closed) co_return std::nullopt;
        auto selected = handshake->negotiated_alpn();
        if (!selected.empty()) alpn.assign(reinterpret_cast<char const*>(selected.data()), selected.size());
        co_return std::move(*result);
    }

    class Incoming {
        using Deadline = tls::detail::ApplicationDeadline;
        using Error = tls::detail::ByteStreamError;
        using Read = capy::task<std::expected<std::size_t, Error>>;
        using Bytes = plugin::Bytes;
        using Input = plugin::Input;
        struct Operations {
            Read (*read)(void*, Bytes, Deadline, bool sniff);
            capy::task<bool> (*write)(void*, Input, Deadline);
            capy::task<bool> (*finish)(void*);
            void (*cancel)(void*) noexcept;
        };
        void* stream_;
        Operations const* ops_;
        Profile const& profile_;
        static constexpr std::size_t local_capacity = 4096;
        plugin::ControlBuffer<local_capacity> prefix_;
        std::size_t begin_ = 0, end_ = 0;
        bool started_ = false;

        auto clear() noexcept -> void {
            if (end_ > begin_) utility::secure_zero(prefix_.get() + begin_, end_ - begin_);
            begin_ = end_ = 0;
        }
        static auto reject_empty() -> Read { co_return std::unexpected(Error::state); }
        auto read_prefix(Bytes output) -> Read {
            auto n = std::min(output.size(), end_ - begin_);
            std::copy_n(prefix_.get() + begin_, n, output.data());
            utility::secure_zero(prefix_.get() + begin_, n);
            begin_ += n;
            if (begin_ == end_) begin_ = end_ = 0;
            co_return n;
        }
        auto next(Bytes out, Deadline deadline, bool sniff) -> Read {
            if (out.empty()) return reject_empty();
            if (begin_ < end_) return read_prefix(out);
            return ops_->read(stream_, out, deadline, sniff);
        }

    public:
        template<class Stream>
        Incoming(Stream& stream, Profile const& p)
            : stream_(&stream), profile_(p), prefix_(p.policy.api->max_header) {
            static constexpr Operations ops{
                [](void* ptr, Bytes bytes, Deadline d, bool sniff) -> Read {
                    auto& raw = *static_cast<Stream*>(ptr);
                    using enum tls::detail::ReadTimeoutPolicy;
                    if constexpr (requires { raw.read(bytes, d, preserve_connection); })
                        if (sniff) return raw.read(bytes, d, preserve_connection);
                    return raw.read(bytes, d);
                },
                [](void* ptr, Input bytes, Deadline d) { return static_cast<Stream*>(ptr)->send(bytes, d); },
                [](void* ptr) { return static_cast<Stream*>(ptr)->close_output(); },
                [](void* ptr) noexcept { static_cast<Stream*>(ptr)->cancel(); }
            };
            ops_ = &ops;
        }
        Incoming(Incoming const&) = delete;
        ~Incoming() { clear(); }
        auto buffered_prefix() noexcept -> Input { return {prefix_.get() + begin_, end_ - begin_}; }
        auto discard_prefix() noexcept -> void { clear(); }
        auto read_request(Deadline deadline, std::string_view alpn = {}) -> capy::task<std::optional<plugin::AdmissionResult>>;
        auto read(Bytes b, Deadline d = {}) -> Read { return next(b, d, false); }
        auto read_sniff(Bytes b, Deadline d) -> Read { return next(b, d, true); }
        auto send(Input b, Deadline d = {}) -> capy::task<bool> { return ops_->write(stream_, b, d); }
        auto close_output() -> capy::task<bool> { return ops_->finish(stream_); }
        auto cancel() noexcept -> void { ops_->cancel(stream_); }
    };

    auto serve_stream(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        Profile const& profile, Incoming& incoming, Clock::time_point deadline, plugin::AdmissionResult const& accepted)
        -> capy::task<>;
    using EndsOnDownload = std::optional<functional::function_ref<bool() noexcept>>;
    auto serve_filter(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        Profile const& profile, plugin::StreamIo carrier, Clock::time_point deadline,
        EndsOnDownload ends_on_download = {}) -> capy::task<>;
    auto serve_multiplex(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        Profile const& profile, plugin::StreamIo carrier, Clock::time_point deadline) -> capy::task<>;
    auto serve_http_tunnel(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        Profile const& profile, tls::detail::ApplicationConnection<net::UnifiedStreamSocket>& connection)
        -> capy::task<>;
}
