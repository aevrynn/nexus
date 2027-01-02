module;
#include "../../../../include/nexus/protocol_mesh.h"
#include "../../../../include/nexus/protocol_websocket.h"
#include "../../../../include/nexus/protocol_websocket_upgrade.h"
export module cli.mesh_channels;
import std;
import capy;
import corosio;
import config.endpoint_types;
import cli.mesh_bootstrap;
import cli.mesh_device;
import cli.mesh_endpoint;
import cli.mesh_prepare;
import cli.mesh_registry;
import net.udp_socket;
import net.udp_connect;
import net.tcp_connect;
import net.tcp_fast_open_stream;
import net.socket_stream;
import net.unified_stream;
import platform.socket_options;
import relay;
import relay.module_loader;
import tls.byte_stream;
import tls.connector;
import tls.profiles;
import httpupgrade;
import websocket.stream;

export namespace cli::mesh_endpoint::driver {
    class Channel {
        using Connector=bootstrap_detail::Connector;
        using Stream=tls::detail::ByteStream<Connector::Socket>;
        DeviceHost& host_;
        io::io_context& context_;
        Prepared& prepared_;
        relay::Server* routing_;
        std::size_t detour_{};
        std::size_t slot_;
        capy::async_event& wake_;
        std::uint64_t generation_{};
        std::optional<tls::ClientProfile> profile_;
        std::optional<Connector> connector_;
        std::optional<Stream> stream_;
        std::unique_ptr<websocket::TlsByteStream<Connector::Socket>> websocket_;
        io::udp_socket* datagram_{};
        net::UnifiedStreamSocket* raw_{};
        bootstrap_detail::DynamicResolver* lookup_{};
        bool cancelled_=false;
        std::unique_ptr<std::uint8_t[]> output_;
        std::unique_ptr<std::uint8_t[]> input_;
        std::size_t capacity_{};
        std::size_t input_capacity_{};
        std::size_t message_limit_{};

        auto event(std::uint32_t kind) const noexcept -> nx_mesh_event {
            return {.slot=slot_,.generation=generation_,.now_ns=now(),.kind=kind};
        }
        auto submit(nx_mesh_event& e) -> int {
            return host_.binding.mesh->event(host_.worker,&e);
        }
        auto active() const noexcept -> bool { return !host_.stopped && !host_.failed && !cancelled_; }
        auto resolver(nx_mesh_channel const& plan) -> bootstrap_detail::DynamicResolver {
            auto const& cfg=*prepared_.config;
            bootstrap_detail::DynamicResolver r;
            r.context=&context_;
            r.host=view(plan.host);
            r.port=plan.port;
            r.bootstrap_server=cfg.bootstrap_server;
            r.bootstrap_transport=cfg.bootstrap_transport.get();
            r.protect_path=cfg.tcp_options.binding.protect_path;
            r.custom_lookup=cfg.bootstrap_dns;
            r.disable_ipv4=plan.flags&NX_MESH_DISABLE_IPV4;
            r.disable_ipv6=plan.flags&NX_MESH_DISABLE_IPV6;
            if (plan.first.ip.family) r.static_ep=bootstrap_detail::to_corosio_endpoint(endpoint(plan.first));
            if (plan.alternate.ip.family) r.alternate_ep=bootstrap_detail::to_corosio_endpoint(endpoint(plan.alternate));
            if (detour_<2) r.on_resolved=[this](std::vector<io::endpoint>& eps,Time deadline) {
                return host_.protect(slot_,eps,deadline);
            };
            return r;
        }

        auto read(auto& stream) -> Task {
            for (;active();) {
                std::optional<std::size_t> size;
                if constexpr (requires { stream.read_message(std::span<std::uint8_t>{}); }) {
                    auto result=co_await stream.read_message({input_.get(),message_limit_});
                    if (!result) break;
                    size=*result;
                } else {
                    auto result=co_await stream.read({input_.get(),16384});
                    if (!result) break;
                    if (*result) size=*result;
                }
                if (!active()) break;
                auto e=event(size ? NX_MESH_INPUT : NX_MESH_EOF);
                e.input=input_.get();
                e.length=size.value_or(0);
                if (submit(e)!=NX_MESH_IDLE || !size) break;
            }
            cancel();
            co_return capy::results<>{};
        }

        auto write(auto& stream) -> Task {
            for (;active();) {
                wake_.clear();
                auto e=event(NX_MESH_WRITE);
                e.output=output_.get();
                e.capacity=message_limit_ ? message_limit_ : capacity_;
                auto step=submit(e);
                if (step==NX_MESH_IDLE) {
                    if (!e.deadline_ns) break;
                    auto [error]=co_await io::timeout(wake_.wait(),time_point(e.deadline_ns));
                    if (error && !capy::is_timeout(error)) break;
                    continue;
                }
                if (step!=NX_MESH_TRANSFER || !e.written || e.written>e.capacity) break;
                auto deadline=Clock::now()+std::chrono::seconds(5);
                if (e.deadline_ns) deadline=std::min(deadline,time_point(e.deadline_ns));
                auto bytes=std::span(output_.get(),e.written);
                bool sent_ok;
                if constexpr (requires { stream.send_message(bytes,deadline); })
                    sent_ok=co_await stream.send_message(bytes,deadline);
                else sent_ok=co_await stream.send(bytes,deadline);
                if (!sent_ok || !active()) break;
                auto sent=event(NX_MESH_SENT);
                sent.length=e.written;
                if (submit(sent)!=NX_MESH_IDLE) break;
            }
            cancel();
            co_return capy::results<>{};
        }

        auto connect(nx_mesh_channel plan) -> capy::task<int> {
            auto const& cfg=*prepared_.config;
            auto deadline=time_point(plan.deadline_ns);
            auto require_h2=bool(plan.flags&NX_MESH_TLS_H2);
            auto use_websocket=bool(plan.flags&NX_MESH_WEBSOCKET);
            std::optional<httpupgrade::Profile> upgrade;
            if (use_websocket) {
                auto loaded = relay::plugin_descriptor("module:websocket", {}, NX_TRANSPORT);
                if (!loaded || plan.output_capacity > 65535) co_return NX_TASK_FAILED;
                nx_http_upgrade_options options{
                    .authority = {plan.authority.data, plan.authority.size},
                    .path = {plan.path.data, plan.path.size}, .client = 1,
                };
                auto requested = httpupgrade::Profile::bind_websocket(nx_protocol_websocket(*loaded),
                    nx_protocol_websocket_upgrade(*loaded), options);
                if (!requested) co_return NX_TASK_FAILED;
                upgrade.emplace(std::move(*requested));
            }
            tls::ClientProfile const* profile{};
            if (plan.profile==std::size_t(-1)) {
                // Reuse the prepared trust store across relay failovers.
                // No filesystem access or CA parsing occurs on this executor.
                auto result=prepared_.profiles.front();
                result.server_name=view(plan.server_name);
                if (plan.cert_sha256) {
                    std::array<std::uint8_t,32> pin{};
                    std::copy_n(plan.cert_sha256,pin.size(),pin.begin());
                    result.certificate_pins.push_back(pin);
                }
                profile_.emplace(std::move(result));
                profile=&*profile_;
            } else if (plan.profile<prepared_.profiles.size()) profile=&prepared_.profiles[plan.profile];
            if (!profile) co_return NX_TASK_FAILED;
            if (require_h2 || use_websocket) {
                if (!profile_) profile_.emplace(*profile);
                profile_->alpn.assign(1,require_h2 ? "h2" : "http/1.1");
                profile=&*profile_;
            }
            if (profile_ && !profile_->validate()) co_return NX_TASK_FAILED;
            if (detour_>=2) connector_.emplace(context_,*profile,std::in_place,*routing_,detour_,resolver(plan));
            else connector_.emplace(cfg.tcp_options.tcp_fast_open.value_or(false) ?
                tls::detail::TransportMode::fast_open : tls::detail::TransportMode::physical,
                context_,resolver(plan),*profile,cfg.tcp_options);
            auto status=co_await connector_->start(deadline);
            if (!active()) co_return NX_TASK_CANCELLED;
            if (status!=tls::detail::ConnectResult::connected || !connector_->application())
                co_return status==tls::detail::ConnectResult::timeout ? NX_TASK_TIMEOUT : NX_TASK_FAILED;
            if (require_h2) {
                auto* negotiated=connector_->negotiated();
                constexpr std::array<std::uint8_t,2> h2{'h','2'};
                if (!negotiated || !negotiated->alpn || !std::ranges::equal(*negotiated->alpn,h2))
                    co_return NX_TASK_FAILED;
            }
            if (upgrade) {
                auto* negotiated=connector_->negotiated();
                constexpr std::string_view http1="http/1.1";
                if (negotiated && negotiated->alpn && !std::ranges::equal(*negotiated->alpn,http1))
                    co_return NX_TASK_FAILED;
                websocket_=std::make_unique<websocket::TlsByteStream<Connector::Socket>>(*connector_->application());
                if (!co_await websocket_->activate_websocket(*upgrade,deadline) || !active())
                    co_return NX_TASK_FAILED;
                co_return co_await exchange(*websocket_,plan.output_capacity);
            }
            stream_.emplace(*connector_->application());
            co_return co_await exchange(*stream_,plan.output_capacity);
        }

        auto exchange(auto& stream,std::size_t output_capacity) -> capy::task<int> {
            auto connected=event(NX_MESH_CONNECTED);
            if (submit(connected)!=NX_MESH_IDLE) co_return NX_TASK_FAILED;
            message_limit_=0;
            if constexpr (requires { stream.read_message(std::span<std::uint8_t>{}); }) message_limit_=output_capacity;
            auto input_capacity=message_limit_ ? message_limit_ : 16384;
            if (input_capacity>input_capacity_) {
                input_=std::make_unique_for_overwrite<std::uint8_t[]>(input_capacity);
                input_capacity_=input_capacity;
            }
            if (output_capacity>capacity_) {
                capacity_=output_capacity;
                output_=std::make_unique_for_overwrite<std::uint8_t[]>(capacity_);
            }
            (void)co_await capy::when_all(write(stream),read(stream));
            co_return NX_TASK_OK;
        }

        // Only an explicit cleartext carrier requests a plain stream.
        // The same resolver, device protection, outbound and deadlines apply.
        auto plain(nx_mesh_channel plan) -> capy::task<int> {
            auto until=time_point(plan.deadline_ns);
            auto const& cfg=*prepared_.config;
            net::UnifiedStreamSocket socket;
            raw_=&socket;
            struct Retire {
                Channel& source;
                ~Retire() { source.raw_=nullptr; source.lookup_=nullptr; }
            } retire{*this};
            std::optional<bootstrap_detail::DetourLower> lower;
            std::optional<io::tcp_socket> tcp;
            std::optional<net::FastOpenStream> fast;
            if (detour_>=2) {
                lower.emplace(*routing_,detour_,resolver(plan));
                socket.bind(*lower);
                bootstrap_detail::DetourLower::Candidates candidates;
                auto status=co_await lower->connect(until,candidates);
                if (!active()) co_return NX_TASK_CANCELLED;
                if (status!=tls::detail::ConnectResult::connected)
                    co_return status==tls::detail::ConnectResult::timeout ? NX_TASK_TIMEOUT : NX_TASK_FAILED;
            } else {
                auto lookup=resolver(plan);
                lookup_=&lookup;
                auto candidates=co_await lookup(until);
                lookup_=nullptr;
                if (!active()) co_return NX_TASK_CANCELLED;
                if (!candidates || candidates->empty()) co_return NX_TASK_FAILED;
                if (cfg.tcp_options.tcp_fast_open.value_or(false)) {
                    fast.emplace(context_,std::move(*candidates),until,cfg.tcp_options);
                    socket.bind(*fast);
                } else {
                    tcp.emplace(context_);
                    socket.bind(*tcp);
                    bool prepare_failed=false;
                    auto [ec,peer]=co_await io::timeout(net::connect_tcp_endpoints(*tcp,*candidates,cfg.tcp_options,
                        prepare_failed,until),until);
                    if (!active()) co_return NX_TASK_CANCELLED;
                    if (ec) co_return capy::is_timeout(ec) ? NX_TASK_TIMEOUT : NX_TASK_FAILED;
                }
            }
            net::SocketByteStream stream(socket);
            co_return co_await exchange(stream,plan.output_capacity);
        }

        auto probe(nx_mesh_channel plan) -> capy::task<int> {
            auto deadline=time_point(plan.deadline_ns);
            auto lookup=resolver(plan);
            lookup_=&lookup;
            auto candidates=co_await lookup(deadline);
            lookup_=nullptr;
            if (!active() || !candidates || candidates->empty()) co_return NX_TASK_FAILED;
            auto peer=candidates->front();
            if (plan.flags&NX_MESH_RESOLVE) {
                auto resolved=event(NX_MESH_CONNECTED);
                resolved.peer=address(bootstrap_detail::from_corosio_endpoint(peer));
                co_return submit(resolved)==NX_MESH_IDLE ? NX_TASK_OK : NX_TASK_FAILED;
            }
            io::udp_socket socket(context_);
            auto binding=prepared_.config->tcp_options.binding;
            binding.udp_bind_port.reset();
            auto error_code=binding.protect_path.empty() ? net::prepare_udp_socket(socket,peer,&binding,deadline) :
                co_await net::prepare_protected_udp(socket,peer,binding,deadline);
            if (!active() || error_code) co_return NX_TASK_FAILED;
            datagram_=&socket;
            struct Clear {
                Channel& owner;
                ~Clear() { owner.datagram_=nullptr; }
            } clear{*this};
            auto connected=event(NX_MESH_CONNECTED);
            if (submit(connected)!=NX_MESH_IDLE) co_return NX_TASK_FAILED;
            std::array<std::uint8_t,512> scratch;
            auto write=event(NX_MESH_WRITE);
            write.output=scratch.data();
            write.capacity=scratch.size();
            if (submit(write)!=NX_MESH_TRANSFER || write.written>scratch.size()) co_return NX_TASK_FAILED;
            auto [sent,n]=co_await io::timeout(socket.send_to(capy::const_buffer(scratch.data(),write.written),peer),deadline);
            if (!active() || sent || n!=write.written) co_return NX_TASK_FAILED;
            auto done=event(NX_MESH_SENT);
            if (submit(done)!=NX_MESH_IDLE) co_return NX_TASK_FAILED;
            io::endpoint from;
            auto [error,length]=co_await io::timeout(socket.recv_from(capy::mutable_buffer(scratch.data(),scratch.size()),from),deadline);
            if (!active() || error || from!=peer) co_return NX_TASK_FAILED;
            auto input=event(NX_MESH_INPUT);
            input.input=scratch.data();
            input.length=length;
            (void)submit(input);
            co_return NX_TASK_OK;
        }

    public:
        Channel(DeviceHost& host,io::io_context& ctx,Prepared& prepared,relay::Server* detour,std::size_t slot)
            : host_(host),context_(ctx),prepared_(prepared),routing_(detour),slot_(slot),wake_(host.wakes[slot]->event()) {}
        Channel(Channel const&)=delete;
        auto operator=(Channel const&) -> Channel& = delete;
        auto cancel() noexcept -> void {
            if (std::exchange(cancelled_,true)) return;
            if (lookup_) lookup_->cancel();
            if (raw_) raw_->cancel();
            if (stream_) stream_->cancel();
            if (websocket_) websocket_->cancel();
            if (connector_) connector_->cancel();
            if (datagram_) datagram_->close();
            wake_.set();
        }
        auto run() -> Task {
            while (!host_.stopped && !host_.failed) {
                wake_.clear();
                cancelled_=false;
                nx_mesh_channel plan{};
                auto rc=host_.binding.mesh->channel(host_.worker,slot_,now(),&plan);
                if (rc<0) { host_.failed=true; host_.waiter.notify(); break; }
                if (!rc) {
                    auto until=time_point(plan.deadline_ns);
                    if (until==Time::max()) (void)co_await wake_.wait();
                    else (void)co_await io::timeout(wake_.wait(),until);
                    continue;
                }
                generation_=plan.generation;
                int status=NX_TASK_FAILED;
                auto carrier=plan.flags&~(NX_MESH_DISABLE_IPV4|NX_MESH_DISABLE_IPV6);
                detour_=prepared_.config->detour_index.value_or(0);
                if (plan.dial_role.data && plan.dial_role.size &&
                    carrier!=NX_MESH_PROBE && carrier!=NX_MESH_RESOLVE) {
                    auto const& overrides=prepared_.config->channel_detours;
                    auto role=std::ranges::find(overrides, view(plan.dial_role), [](auto const& item) -> std::string_view {
                        return item.role;
                    });
                    if (role!=overrides.end()) detour_=role->index.value_or(0);
                }
                if (carrier==NX_MESH_PROBE || carrier==NX_MESH_RESOLVE) status=co_await probe(plan);
                else if (plan.output_capacity && plan.output_capacity<=1u<<20) {
                    if (carrier==NX_MESH_TLS || carrier==(NX_MESH_TLS|NX_MESH_TLS_H2) ||
                        carrier==(NX_MESH_TLS|NX_MESH_WEBSOCKET)) status=co_await connect(plan);
                    else if (carrier==NX_MESH_STREAM) status=co_await plain(plan);
                }
                cancel();
                websocket_.reset();
                stream_.reset();
                connector_.reset();
                profile_.reset();
                auto released=event(NX_MESH_RELEASED);
                released.status=status;
                (void)submit(released);
            }
            co_return capy::results<>{};
        }
    };
}
