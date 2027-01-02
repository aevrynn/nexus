module relay;
import std;
import functional;
import capy;
import corosio;
import rules;
import socks5;
import sniff.tcp;
import sniff.tcp_io;
import sniff.route_tcp;
import config;
import proxy.v5;
import net.connect_stage;
import relay.tun_tcp_resets;
#ifdef NEXUS_ENABLE_FAKEIP
import dns.fakeip_shared;
#endif
import net.socket_stream;
import net.datagram_frame;
import relay.plugin;
import relay.stream_relay;
import :types;
import :route_interface;
import :session_interface;
import :traffic_interface;
import :internal_decls;
#ifdef MCPP_FEATURE_KEYED_LISTENER
import relay.keyed_listener;
#endif
#ifdef MCPP_FEATURE_MUX_INBOUND
import :mux_transport;
import :mux_inbound;
#endif
#ifdef MCPP_FEATURE_STREAM_ADMISSION
import :stream_admission;
#endif
#ifdef MCPP_FEATURE_PACKET_ROUTING
import :packet_routing;
#endif
#ifdef MCPP_FEATURE_STREAM_DATAGRAMS
import uot;
import :stream_datagrams;
#endif

namespace relay {
    // Open borrows the current immutable directory. Rebuild on changes only,
    // with no credential ownership or directory lock held across socket I/O.
    struct KeyedDirectory {
#ifdef MCPP_FEATURE_PACKET_ROUTING
        std::unique_ptr<packet_routing::Handover> handover;
#endif
#ifdef MCPP_FEATURE_KEYED_LISTENER
        std::mutex publishing;
        std::atomic<std::uint64_t> revision{0};
        std::size_t width;
        std::optional<mux_transport::Inbound> multiplex;

        auto synchronize(plugin::Profile const& profile, ListenerUserDirectory const* users) -> bool {
            if (!width) return true;
            if (!users) return !revision.load(std::memory_order_acquire);
            if (revision.load(std::memory_order_acquire) == users->credential_revision()) return true;
            std::lock_guard lock(publishing);
            if (revision.load(std::memory_order_relaxed) == users->credential_revision()) return true;
            auto snapshot = users->credentials(width);
            if (!plugin::publish_users(profile, snapshot->users)) return false;
            revision.store(snapshot->revision, std::memory_order_release);
            return true;
        }
#endif
        explicit KeyedDirectory(plugin::Profile const& profile) {
#ifdef MCPP_FEATURE_PACKET_ROUTING
            if (profile.packets) handover = std::make_unique<packet_routing::Handover>();
#endif
#ifdef MCPP_FEATURE_KEYED_LISTENER
            width = profile.listener ? profile.listener->key_bytes(profile.configuration) : 0;
#endif
            (void)profile;
        }
    };

    auto make_listener_directory(plugin::Profile const& profile) -> std::shared_ptr<KeyedDirectory> {
        return std::make_shared<KeyedDirectory>(profile);
    }

    namespace {
        using RawStream = net::SocketByteStream<corosio::tcp_socket>;

        auto sniff_plugin(void* opaque, sniff::TcpSniffer& sniffer, Clock::time_point deadline)
            -> capy::task<sniff::TcpReadResult> {
            auto& in = *static_cast<plugin::Stream*>(opaque);
            std::array<std::uint8_t, 4096> bytes;
            for (;;) {
                auto state = sniffer.limit();
                if (state.status != sniff::TcpStatus::need_more) co_return {sniff::TcpReadStop::classified, state, {}};
                if (Clock::now() >= deadline) co_return {sniff::TcpReadStop::deadline, state, {}};
                auto buffer = std::span(bytes).first(std::min(bytes.size(), sniffer.remaining()));
                auto n = co_await in.read(buffer, deadline, true);
                if (!n) {
                    if (n.error() == plugin::read_timeout) co_return {sniff::TcpReadStop::deadline, sniffer.current(), {}};
                    co_return {sniff::TcpReadStop::io_error, sniffer.current(), std::make_error_code(std::errc::io_error)};
                }
                if (!*n) co_return {sniff::TcpReadStop::eof, sniffer.finish(), {}};
                if (*n > buffer.size() || sniffer.feed(buffer.first(*n)).consumed != *n)
                    co_return {sniff::TcpReadStop::io_error, sniffer.current(), std::make_error_code(std::errc::protocol_error)};
            }
        }

        auto connect_plugin(Session& session, corosio::io_context& context,
            socks5::Request const& target, plugin::Stream& incoming) -> capy::task<capy::results<bool>> {
            auto ok = co_await route_ordered_stream_tcp(session, context, target, &incoming, &sniff_plugin);
            // Wake the sibling error watcher even on a successful connection.
            co_return capy::results<bool>{std::make_error_code(std::errc::operation_canceled), ok};
        }

        struct ListenerOptions {
            TrafficProtocol tcp = TrafficProtocol::plugin;
            TrafficProtocol udp = TrafficProtocol::plugin_udp;
            KeyedDirectory* directory = nullptr;
            std::optional<plugin::StreamIo> carrier;
            std::optional<functional::function_ref<bool() noexcept>> ends_on_download;
#ifdef MCPP_FEATURE_MUX_INBOUND
            mux_transport::Inbound const* multiplex = nullptr;
#endif
#ifdef MCPP_FEATURE_PACKET_ROUTING
            packet_routing::Handover* handover = nullptr;
#endif
        };

        // A protocol waiting for a connect acknowledgement cannot provide
        // additional sniff bytes. Keep the entire early payload until the
        // dialer confirms that it sent it, even when the sniffer only saw part.
        struct DialResult {
            std::uint8_t code = 1;
            bool drop = false;
        };

        auto dial_reusable(Session& session, corosio::io_context& context,
            rules::RouteProgram const& policy, socks5::Request const& target,
            plugin::Stream& stream, Clock::time_point deadline) -> capy::task<DialResult> {
            using namespace std::chrono_literals;
            session.handshake_deadline = std::max(session.handshake_deadline, deadline + 3s);
            if (!session.ordered_tcp) co_return DialResult{co_await dial(session, context, policy, target, deadline)};
            OrderedTcpRequest route;
            if (!route.prepare(session, target)) co_return DialResult{};
            auto const& ordered = *session.ordered_tcp;
            sniff::TcpSniffer sniffer(ordered.sniff_max_bytes);
            rules::ProgramCursor cursor;
            auto early = stream.early_payload();
            if (!early.empty()) (void)sniffer.feed(early.first(std::min(early.size(), sniffer.remaining())));
            auto no_read = +[](void*, sniff::TcpSniffer& sn, Clock::time_point) -> capy::task<sniff::TcpReadResult> {
                co_return {sniff::TcpReadStop::eof, sn.finish(), {}};
            };
            auto result = co_await execute_ordered_tcp(session, context, ordered.program, cursor, route.input,
                sniffer, route.candidates, route.endpoints, ordered.fallback,
                std::min(deadline, Clock::now() + ordered.sniff_timeout), deadline, ordered.unknown_policy,
                nullptr, no_read, early);
            if (session.closed || result.stop != sniff::RouteTcpStop::terminal || result.code)
                co_return DialResult{result.code ? result.code : std::uint8_t{1}, result.reject_drop};
            if (result.first_sent) stream.discard_early();
            co_return DialResult{0};
        }

        auto reply_error(Session& session, plugin::Stream& stream, std::uint8_t code) -> capy::task<> {
            using namespace std::chrono_literals;
            auto deadline = Clock::now() + 2s;
            session.handshake_deadline = std::max(session.handshake_deadline, deadline + 300ms);
            if (!co_await stream.reply_error(code, deadline) || session.closed) co_return;
            (void)session.client.shutdown(corosio::shutdown_send);
            deadline = std::min(session.handshake_deadline, Clock::now() + 200ms);
            std::array<std::uint8_t, 2048> bytes;
            for (std::size_t left = 16384; left && !session.closed && Clock::now() < deadline;) {
                auto size = std::min(left, bytes.size());
                auto [ec, n] = co_await corosio::timeout(
                    session.client.read_some(capy::mutable_buffer(bytes.data(), size)), deadline);
                if (ec || !n || n > size) break;
                left -= n;
            }
        }

#ifdef MCPP_FEATURE_STREAM_DATAGRAMS
        auto plugin_datagrams(Session& session, corosio::io_context& context,
            rules::RouteProgram const& policy, plugin::Stream& incoming, ListenerOptions options,
            plugin::Profile const& profile, plugin::Destination const& peer) -> capy::task<> {
            if (session.ordered_tcp && !session.ordered_tcp->udp) co_return;
            auto transport = profile.packet_transport(incoming.state());
            if (transport.kind == net::PacketTransportKind::none || (transport.framing.connected && !peer)) co_return;
#ifndef MCPP_FEATURE_PACKET_ROUTING
            if (profile.packets) co_return;
#endif
            if (!co_await incoming.reply(true, session.handshake_deadline) || session.closed) co_return;
            session.relaying = true;
            session.touched = Clock::now();
#ifdef MCPP_FEATURE_PACKET_ROUTING
            if (profile.packets) {
                session.begin_traffic(options.udp, peer ? peer->port : 0);
                session.select_traffic_path(ConnectPath::datagrams);
                auto* handover = options.directory ? options.directory->handover.get() : options.handover;
                auto identity = session.auth_user.value_or(std::string_view{});
#ifdef MCPP_FEATURE_KEYED_LISTENER
                // Valid principal names cannot contain a NUL. Keep a rotated
                // credential out of the previous token's detached socket cache.
                std::array<char, 1 + sizeof(std::uint64_t)> credential{};
                if (auto const& account = session.user_accounting) {
                    std::memcpy(credential.data() + 1, &account->token, sizeof(account->token));
                    identity = std::string_view(credential.data(), credential.size());
                }
#endif
                co_await packet_routing::serve(session, context, policy, incoming, transport, handover, identity,
                                               peer, options.udp);
                co_return;
            }
#else
            (void)peer;
#endif
            auto framing = transport.framing;
            net::ProxyAddress destination;
            std::span<std::uint8_t const> initial;
            std::array<std::uint8_t, 260> bytes;
            if (transport.needs_uot_request) {
                uot::RequestDecoder decoder;
                for (;;) {
                    auto n = co_await incoming.read(bytes, Clock::now() + std::chrono::seconds(300));
                    if (!n || !*n || *n > bytes.size() || session.closed) co_return;
                    auto received = std::span(bytes).first(*n);
                    auto fed = decoder.feed(received);
                    if (fed.status == uot::Status::incomplete) continue;
                    auto request = decoder.request();
                    if (fed.status != uot::Status::accepted || !request || fed.consumed > *n) co_return;
                    framing = {net::AddressWire::uot, request->connected, false};
                    destination = request->destination;
                    initial = received.subspan(fed.consumed);
                    break;
                }
            }
            session.begin_traffic(options.udp, framing.connected ? destination.port : 0);
            session.select_traffic_path(ConnectPath::datagrams);
            co_await serve_framed_datagrams(session, context, policy, incoming, framing, destination, initial);
        }
#endif

        struct Admission {
            Session& session;
            // A plugin principal is borrowed until the next callback. Children
            // and subsequent requests share this stable, already admitted name.
            std::string principal;
#ifdef MCPP_FEATURE_KEYED_LISTENER
            std::uint64_t token = 0;
#endif
            ~Admission() {
                if (!session.closed) session.close();
                session.done = true;
                session.auth_user.reset();
#ifdef MCPP_FEATURE_KEYED_LISTENER
                if (token) session.user_accounting->usage->tcp_sessions.fetch_sub(1, std::memory_order_relaxed);
#endif
            }

            auto admit(plugin::Stream& stream, bool repeated, ListenerOptions const& options) -> bool {
#ifdef MCPP_FEATURE_KEYED_LISTENER
                auto current = options.directory ? stream.token() : std::uint64_t{};
#endif
                auto user = stream.principal();
                if (!user) return false;
                if (repeated) {
#ifdef MCPP_FEATURE_KEYED_LISTENER
                    if (current != token || (token && !session.user_accounting->admits())) return false;
#endif
                    return *user == session.auth_user.value_or(std::string_view{});
                }
#ifdef MCPP_FEATURE_KEYED_LISTENER
                if (current) {
                    auto const& users = session.listener_users;
                    auto entry = users ? users->account(*user, current) : nullptr;
                    if (!entry) {
                        (void)session.client.set_option(corosio::socket_option::linger(true, 0));
                        return false;
                    }
                    session.user_accounting = std::move(entry);
                    session.user_accounting->usage->tcp_sessions.fetch_add(1, std::memory_order_relaxed);
                    token = current;
                    return session.admit_principal(session.user_accounting->username);
                }
#else
                (void)options;
#endif
                if (user->empty()) return true;
                principal.assign(*user);
                return session.admit_principal(principal);
            }
        };

        auto serve_requests(Session& session, corosio::io_context& context,
            rules::RouteProgram const& policy, plugin::Profile const& profile, ListenerOptions options)
            -> capy::task<> {
            Admission admission{session, {}};
#ifdef MCPP_FEATURE_KEYED_LISTENER
            if (options.directory && !options.directory->synchronize(profile, session.listener_users.get())) {
                (void)session.client.set_option(corosio::socket_option::linger(true, 0));
                co_return;
            }
#endif
            RawStream raw(session.client);
            auto carrier = options.carrier.value_or(plugin::StreamIo(raw));
            plugin::Stream incoming(profile, carrier);
            std::stop_callback stop(session.stop.get_token(), [&]() noexcept {
                // Child streams and split uploads can be blocked on an event
                // unrelated to the listener's physical socket.
                if (options.carrier) incoming.cancel();
                else incoming.cancel_wait();
            });
            auto deadline = session.handshake_deadline;
            for (bool repeated = false;; repeated = true) {
                plugin::Destination peer;
                auto accepted = co_await incoming.accept(deadline, session.stop.get_token(), &peer);
                if (session.closed || incoming.served_locally()) co_return;
                if (!accepted) {
#ifdef MCPP_FEATURE_KEYED_LISTENER
                    if (options.directory && incoming.rejected())
                        (void)session.client.set_option(corosio::socket_option::linger(true, 0));
#endif
                    co_return;
                }
                if (repeated) {
                    session.started = Clock::now();
                    session.handshake_deadline = session.started + std::chrono::seconds(10);
                    session.relaying = false;
                    deadline = session.handshake_deadline;
                }
                if (!admission.admit(incoming, repeated, options)) {
                    (void)co_await incoming.reply(false, deadline);
                    co_return;
                }
                if (!repeated && !session.transport_owner && !session.datagram_source && session.needs_source_owner(policy))
                    co_await session.inspect_source_owner(context, policy);
                if (session.closed) co_return;
                if (!*accepted) {
#ifdef MCPP_FEATURE_STREAM_DATAGRAMS
                    co_await plugin_datagrams(session, context, policy, incoming, options, profile, peer);
#endif
                    co_return;
                }

                auto const& address = **accepted;
#ifdef MCPP_FEATURE_MUX_INBOUND
                auto destination = mux_transport::target(address);
                if (options.multiplex && options.multiplex->transport.table->match(&destination)) {
                    if (co_await incoming.reply(true, deadline) && !session.closed) {
                        mux_in::PluginCarrier carrier{incoming};
                        co_await serve_mux_session(session, context, policy, plugin::StreamIo(carrier),
                                                   *options.multiplex, {options.tcp, options.udp});
                    }
                    co_return;
                }
#endif
                socks5::Request target;
                target.status = socks5::Status::accepted;
                target.command = 1;
                target.address_type = address.family == net::ProxyAddressFamily::ipv4 ? 1
                                    : address.family == net::ProxyAddressFamily::ipv6 ? 4 : 3;
                target.address_length = address.length;
                target.port = address.port;
                std::copy_n(address.bytes.begin(), address.length, target.address.begin());
                session.begin_traffic(options.tcp, target.port);
                bool ok = false;
                if (profile.pool) {
                    auto result = co_await dial_reusable(session, context, policy, target, incoming, deadline);
                    if (session.closed || result.drop) co_return;
                    if (result.code) {
                        if (options.carrier) (void)co_await incoming.reply_error(result.code, deadline);
                        else co_await reply_error(session, incoming, result.code);
                        co_return;
                    }
                    ok = true;
                } else if (session.ordered_tcp) {
                    if (session.transport_owner || options.ends_on_download) {
                        ok = co_await route_ordered_stream_tcp(session, context, target, &incoming, &sniff_plugin);
                    } else {
                        auto [signal, connected, watch] = co_await capy::when_all(
                            connect_plugin(session, context, target, incoming), watch_client_error(session));
                        (void)signal; (void)watch;
                        ok = connected;
                    }
                } else if (session.datagram_source) {
                    ok = !(co_await dial_destination(session, context, policy, target, *session.datagram_source, deadline));
                } else if (session.transport_owner || options.ends_on_download) {
                    ok = !(co_await dial_destination(session, context, policy, target, deadline));
                } else {
                    ok = !(co_await dial(session, context, policy, target, deadline));
                }
                if (session.closed || !co_await incoming.reply(ok, deadline) || !ok) co_return;
                session.relaying = true;
                session.touched = Clock::now();
                // A split upload may have no FIN. Its final shape can become
                // known only after the paired download has already opened.
                auto finish_download = [&]() -> capy::task<capy::results<>> {
                    auto sent = co_await stream_relay::download(session, incoming);
                    if (sent && !(*options.ends_on_download)()) co_return capy::results<>{};
                    session.close();
                    co_return capy::results<>{std::make_error_code(std::errc::operation_canceled)};
                };
                auto download = options.ends_on_download ? finish_download() :
                    stream_relay::direction(session, stream_relay::download(session, incoming));
                (void)co_await capy::when_all(stream_relay::direction(session, stream_relay::upload(session, incoming)),
                                              std::move(download));
                if (session.closed || !profile.pool) co_return;
                session.end_traffic();
                if (!incoming.park()) co_return;
                session.target.close();
                session.tunnel = {};
#ifdef NEXUS_ENABLE_FAKEIP
                if (session.fakeip_target && !session.fakeip_target->release()) co_return;
                session.fakeip_target.reset();
#endif
                // The physical connection retains its identity and quota. A
                // subsequent target gets fresh route, shaping and EOF state.
                if (session.extras && session.extras->direct_shaping.configured())
                    session.ensure_mutable_extras().direct_shaping = {};
                session.group_tag = {};
                session.half_closed = false;
                session.connect_stage = net::ConnectStage::other;
                session.tcp_failure = TcpResetReason::route;
                session.touched = Clock::now();
                deadline = session.touched + std::chrono::milliseconds(profile.cache.idle_ms);
            }
        }
    }

    auto serve_plugin(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        plugin::Profile const& profile, TrafficProtocol tcp, TrafficProtocol udp, KeyedDirectory* directory)
        -> capy::task<> {
        if (profile.exchange) return serve_exchange(session, context, profile);
        ListenerOptions options{tcp, udp, directory};
#ifdef MCPP_FEATURE_KEYED_LISTENER
        if (directory && directory->multiplex) options.multiplex = &*directory->multiplex;
#endif
        return serve_requests(session, context, policy, profile, std::move(options));
    }

#ifdef MCPP_FEATURE_STREAM_ADMISSION
    auto admission::serve_filter(Session& session, corosio::io_context& context, rules::RouteProgram const& policy,
        Profile const& profile, plugin::StreamIo carrier, Clock::time_point deadline,
        EndsOnDownload ends_on_download) -> capy::task<> {
        session.handshake_deadline = deadline;
        ListenerOptions options{.tcp = profile.tcp, .udp = profile.udp, .carrier = carrier,
                                .ends_on_download = ends_on_download,
                                .multiplex = profile.multiplex ? &*profile.multiplex : nullptr,
                                .handover = profile.handover.get()};
        return serve_requests(session, context, policy, *profile.policy.filter, std::move(options));
    }
#endif

    auto Server::prepare_keyed_inbound(config::PluginSpec const& spec, config::KeyedInbound const& settings,
        TrafficProtocol tcp, TrafficProtocol udp) -> std::expected<std::unique_ptr<ListenerKeys>, std::string> {
#ifdef MCPP_FEATURE_KEYED_LISTENER
        if (running || (listener && listener->is_open()) || !sessions.empty() || !workers.empty() || inbound_plugin)
            return std::unexpected("credential listener is already configured or running");
        auto prepared = plugin::prepare_listener(spec, settings);
        if (!prepared) return std::unexpected(std::move(prepared.error()));
        auto directory = make_listener_directory(*prepared->profile);
        if (settings.multiplex && settings.multiplex->enabled) {
            auto mux = mux_transport::Inbound::load(*settings.multiplex);
            if (!mux) return std::unexpected(std::move(mux.error()));
            directory->multiplex.emplace(std::move(*mux));
        }
        keyed_directory = std::move(directory);
        inbound_plugin = std::move(prepared->profile);
        plugin_tcp = tcp;
        plugin_udp = udp;
        return std::move(prepared->keys);
#else
        (void)spec; (void)settings; (void)tcp; (void)udp;
        return std::unexpected("credential listeners are unavailable in this build");
#endif
    }

    auto validate_keyed_listener(config::PluginSpec const& spec, config::KeyedInbound const& settings)
        -> std::expected<void, std::string> {
#ifdef MCPP_FEATURE_KEYED_LISTENER
        auto prepared = plugin::prepare_listener(spec, settings);
        if (!prepared) return std::unexpected(std::move(prepared.error()));
        if (settings.multiplex && settings.multiplex->enabled) {
            auto mux = mux_transport::Inbound::load(*settings.multiplex);
            if (!mux) return std::unexpected(std::move(mux.error()));
        }
        if (spec.native_datagrams) {
            auto binding = plugin::ListenerBinding::load(spec);
            if (!binding) return std::unexpected(std::move(binding.error()));
            auto packets = binding->prepare(prepared->keys->primary, prepared->keys->users, true);
            if (!packets) return std::unexpected(std::move(packets.error()));
        }
        return {};
#else
        (void)spec; (void)settings;
        return std::unexpected("credential listeners are unavailable in this build");
#endif
    }
}
