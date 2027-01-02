module;
#include "../../../include/nexus/protocol_plugin.h"
module relay;
import std;
import config;
import relay.plugin;
import relay.module_loader;
import :relay_pool;
import net.datagram_frame;
import crypto;
import containers.flat_hash_map;
import proxy.v5;
import http.connect;
import http.header;
import http2.client_channel;
import net.socket_stream;
import net.datagram_driver;
import net.udp_connect;
import quic.http3_client_profile;
import quic.h3_datagram_session;
import quic.cid_registry;
import quic.datagram_port;
import quic.datagram_session;
import quic.native_memory;
import quic.transport_options;
import http2.headers;
import net.tcp_connect;
import platform.ip_address;
import tls.byte_stream;
import tls.corosio_application;
import tls.connector;
import tls.fingerprint;
import tls.profiles;
import http.channel.client;
import http.channel.config;
import http.channel.wire;
import capy;
import corosio;
import :http_channel_http1;
import :http_channel_http1_dial;
import :http_channel_carrier;
import :http_channel_pool;
import :http_channel_stream_client;

namespace relay {
    namespace http_channel {
        template<class Stream>
        class Tunnel {
            Session& session_;
            Profile const& profile_;
            bool relay_local_;
            Stream stream_;
            plugin::Stream codec_;
            std::stop_source stop_;
            bool started_ = false, ready_ = false;

            auto start(corosio::endpoint target, std::string_view name, bool packets, Clock::time_point until,
                       net::ProxyAddress const* first = nullptr) -> capy::task<TunnelConnectResult> {
                if (std::exchange(started_, true) || session_.closed || stop_.stop_requested() ||
                    (packets && !profile_.udp)) co_return TunnelConnectResult::failed;
                if (Clock::now() >= until) co_return TunnelConnectResult::timeout;
                if (co_await stream_.start(until) && !session_.closed && !stop_.stop_requested() &&
                    co_await codec_.connect(target, name, packets, until, stop_.get_token(), first, profile_.timeout) &&
                    !session_.closed && !stop_.stop_requested()) {
                    ready_ = true;
                    co_return TunnelConnectResult::connected;
                }
                cancel();
                co_return Clock::now() >= until ? TunnelConnectResult::timeout : TunnelConnectResult::failed;
            }
        public:
            template<class... Args>
            Tunnel(Session& session, corosio::io_context& context, Profile const& profile, bool local,
                   TcpSocketOptions const& options, Args&&... args)
                : session_(session), profile_(profile), relay_local_(local),
                  stream_(session, context, profile, options, std::forward<Args>(args)...),
                  codec_(*profile.filter, stream_) {}
            auto connect_until(corosio::endpoint target, Clock::time_point until) {
                return start(target, {}, false, until);
            }
            auto connect_domain(std::string_view name, std::uint16_t port, Clock::time_point until) {
                return start(corosio::endpoint(corosio::ipv4_address{}, port), name, false, until);
            }
            auto packet_transport() const noexcept -> net::PacketTransport {
                return profile_.udp ? profile_.filter->packet_transport() : net::PacketTransport{};
            }
            auto connect_packets(Clock::time_point until) { return start({}, {}, true, until); }
            auto connect_packets(net::ProxyAddress const& peer, Clock::time_point until) {
                return start({}, {}, true, until, &peer);
            }
            auto send(std::span<std::uint8_t const> data) -> capy::task<bool> {
                if (!ready_ || stop_.stop_requested() || !co_await codec_.send(data)) co_return false;
                session_.touched = Clock::now();
                co_return true;
            }
            auto read(std::span<std::uint8_t> data) -> capy::task<std::expected<std::size_t, std::string>> {
                if (!ready_ || stop_.stop_requested()) co_return std::unexpected("HTTP channel closed");
                auto result = co_await codec_.read(data);
                if (result && *result) session_.touched = Clock::now();
                if (!result) {
                    auto status = stream_.last_http_status();
                    if (status && status != 200) co_return std::unexpected(std::format("HTTP channel rejected with {}", status));
                }
                co_return result;
            }
            auto close_output() -> capy::task<bool> {
                co_return ready_ && !stop_.stop_requested() && co_await codec_.close_output();
            }
            auto upload() -> capy::task<bool> {
                if (!ready_) return Session::unavailable_transfer();
                return session_.upload_stream(codec_, relay_local_);
            }
            auto download() -> capy::task<bool> {
                if (!ready_) return Session::unavailable_transfer();
                return session_.download_stream(codec_, relay_local_);
            }
            auto cancel() noexcept -> void {
                if (!stop_.request_stop()) return;
                codec_.cancel_wait();
                stream_.cancel();
                if (ready_ && relay_local_) session_.client.cancel();
            }
        };

        auto dispatch(std::unique_ptr<Profile> profile) -> TunnelFactory {
            using Worker = HttpWorker<HttpCarrier>;
            using Stream = HttpStream<HttpCarrier>;
            auto timeout = profile->timeout;
            auto options = profile->options;
            auto upload = profile->up.endpoint.version;
            auto download = profile->down ? profile->down->endpoint.version : upload;
            struct Workers {
                WorkerEpoch workers_epoch{};
                std::mutex mutex;
                containers::FlatHashMap<corosio::io_context*, std::shared_ptr<Worker>> contexts;
                auto get(corosio::io_context& context) noexcept -> std::shared_ptr<Worker> {
                    return cached_worker_weak<Worker>(workers_epoch, mutex, &context, 0, [&]() {
                        auto it = contexts.find(&context);
                        return std::pair{it == contexts.end() ? std::shared_ptr<Worker>{} : it->second, workers_epoch.load_locked()};
                    }, [](Worker const&) noexcept { return true; });
                }
            };
            auto workers = std::make_shared<Workers>();
            auto limits = profile->transport.connections;
            auto handle = profile->filter;
            bool udp = profile->udp;
            TunnelFactory factory{[profile = std::move(profile), workers](Session& session, corosio::io_context& context, bool local,
                TcpSocketOptions const* inherited) -> pro::proxy<TunnelFacade> {
                auto const& settings = inherited ? *inherited : profile->options;
                auto worker = workers->get(context);
                if (!worker) return {};
                return pro::make_proxy<TunnelFacade, Tunnel<Stream>>(session, context, *profile, local, settings, std::move(worker));
            }, timeout, {}, std::nullopt, options.configured()};
            factory.pinned_egress = PinnedEgress::from(options.binding);
            factory.start_context = [workers, limits, upload, download](OutboundContext const& env, TunnelFactory const*, bool) {
                auto worker = std::make_shared<Worker>(env.context, limits, upload, download);
                std::lock_guard lock(workers->mutex);
                if (!workers->contexts.emplace(&env.context, worker).second) return false;
                workers->workers_epoch.bump();
                worker->start();
                return true;
            };
            factory.stop_context = [workers](corosio::io_context& context) noexcept {
                std::shared_ptr<Worker> worker;
                {
                    std::lock_guard lock(workers->mutex);
                    if (auto it = workers->contexts.find(&context); it != workers->contexts.end()) {
                        worker = it->second;
                        workers->workers_epoch.bump();
                    }
                }
                if (worker) worker->stop();
            };
            factory.reap_context = [workers](corosio::io_context& context, ReclaimReason reason) noexcept {
                if (auto worker = workers->get(context)) worker->invalidate(reason == ReclaimReason::network);
            };
            factory.quiesced_context = [workers](corosio::io_context& context) noexcept {
                auto worker = workers->get(context);
                return !worker || worker->drained();
            };
            factory.finish_context = [workers](corosio::io_context& context) noexcept {
                std::lock_guard lock(workers->mutex);
                workers->contexts.erase(&context);
                workers->workers_epoch.bump();
            };
            factory.plugin_profile = std::move(handle);
            if (udp) {
                auto mode = factory.plugin_profile->packet_transport();
                factory.packet_fixed_peer = mode.framing.connected;
                factory.packet_dual_family = mode.kind == net::PacketTransportKind::framed && !mode.framing.connected;
            }
            return factory;
        }
    }

    auto make_http_channel_factory(plugin::Handle filter, config::TcpProxyOutbound const& cfg, bool dns_available)
        -> std::expected<TunnelFactory, std::string> {
        using namespace http_channel;
        if (!cfg.http_channel || !filter) return std::unexpected("missing HTTP channel configuration");
        auto const& transport = *cfg.http_channel;
        auto carrier = plugin_descriptor(transport.library, {}, NX_TRANSPORT);
        if (!carrier) return std::unexpected(std::move(carrier.error()));
        auto* api = http::channel::wire(*carrier);
        if (!api) return std::unexpected("missing HTTP channel extension");
        auto const& options = cfg.tcp_options;
        if (!cfg.connect_timeout_ms || cfg.connect_timeout_ms > 3600000 || !options.valid())
            return std::unexpected("invalid HTTP channel limits");
        if (cfg.finalmask || cfg.http_tunnel || cfg.transport || cfg.detour)
            return std::unexpected("HTTP channel requires a direct HTTP carrier");
        if (transport.endpoint.version == http::channel::HttpVersion::http3 &&
            (!cfg.tls || options.tcp_configured() || cfg.tls->record_size_limit))
            return std::unexpected("HTTP/3 requires TLS and UDP socket options");
        auto channel = http_channel::prepare(*api, transport, false, cfg.tls && cfg.tls->authentication);
        if (!channel) return std::unexpected(std::move(channel.error()));
        auto up = make_peer(cfg.host, cfg.port, transport.endpoint, cfg.tls ? &*cfg.tls : nullptr, dns_available);
        if (!up) return std::unexpected(std::move(up.error()));
        std::optional<Peer> down;
        if (auto const& download = transport.download) {
            if (download->endpoint.version == http::channel::HttpVersion::http3 &&
                (download->server_name.empty() || options.tcp_configured()))
                return std::unexpected("HTTP/3 download requires TLS and UDP socket options");
            config::TcpProxyTls tls;
            tls.server_name = download->server_name;
            tls.ca_file = download->ca_file;
            if (cfg.tls) {
                tls.key_exchange = cfg.tls->key_exchange;
                tls.fingerprint = cfg.tls->fingerprint;
                if (download->endpoint.version != http::channel::HttpVersion::http3)
                    tls.record_size_limit = cfg.tls->record_size_limit;
            }
            auto peer = make_peer(download->host, download->port, download->endpoint,
                                  tls.server_name.empty() ? nullptr : &tls, dns_available);
            if (!peer) return std::unexpected(std::move(peer.error()));
            down.emplace(std::move(*peer));
        }
        return dispatch(std::make_unique<Profile>(std::move(*up), std::move(down), std::move(*channel),
            std::move(filter), api, cfg.udp, cfg.bootstrap_index, cfg.connect_timeout_ms, options));
    }
}
