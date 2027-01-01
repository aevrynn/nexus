module;
#include "../../../../include/nexus/protocol_mesh.h"
export module cli.tailscale_device;
import std;
import capy;
import corosio;
import cli.tailscale_bootstrap;
import cli.tailscale_endpoint;
import cli.tailscale_http;
import cli.tailscale_mesh_link;
import cli.tailscale_pkt_wait;
import cli.tailscale_prepare;
import cli.tailscale_registry;
import cli.tailscale_tun;
import net.udp_socket;
import packet.endpoint_tun;
import platform.ip_address;

export namespace cli::tailscale_endpoint::driver {
    namespace io=::corosio;
    using Clock=std::chrono::steady_clock;
    using Time=Clock::time_point;
    using Wake=capy::BoundWake<io::io_context>;
    using Task=capy::task<capy::results<>>;
    using Prepared=prepare_detail::PreparedEndpoint;
    inline auto stamp(auto time) noexcept -> std::uint64_t {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(time.time_since_epoch()).count();
    }
    inline auto now() noexcept -> std::uint64_t { return stamp(Clock::now()); }
    inline auto time_point(std::uint64_t ns) noexcept -> Time {
        if (ns>std::uint64_t(std::numeric_limits<std::int64_t>::max())) return Time::max();
        return Time(std::chrono::duration_cast<Clock::duration>(std::chrono::nanoseconds(ns)));
    }
    inline auto address(net::UdpEndpoint const& ep) noexcept -> nx_socket_address {
        nx_socket_address result{.ip={.family=ep.family},.port=ep.port};
        std::ranges::copy(ep.address,result.ip.bytes);
        return result;
    }
    inline auto endpoint(nx_socket_address const& ep) noexcept -> net::UdpEndpoint {
        return {ep.ip.family,std::to_array(ep.ip.bytes),ep.port};
    }
    inline auto again(std::error_code ec) noexcept -> bool {
        return ec==std::errc::operation_would_block || ec==std::errc::resource_unavailable_try_again ||
            ec==std::errc::no_buffer_space || ec==std::errc::not_enough_memory || ec==std::errc::interrupted;
    }

    class DeviceHost {
        std::uint64_t generation;
        Prepared& prepared_;
        EndpointServices& services_;
        UserspaceLink* userspace_;
        NetlinkWorker& tun_;
        std::uint64_t revision_{},version_{};
        bool tun_ready_{},published_{},udp_paused_{},ready_logged_{};
        std::string login_url_;
        auto report_ready(std::string_view device) -> void {
            if (std::exchange(ready_logged_,true)) return;
            std::cerr << std::format("Mesh endpoint {} ready on {} port {}\n",
                services_.tag(),device,prepared_.bound.port);
        }
        auto login(std::string_view url) -> void {
            if (url==login_url_ || std::ranges::any_of(url,[](unsigned char c){return c<32 || c==127;})) return;
            login_url_=url;
            if (!url.empty()) std::cerr << std::format("Mesh endpoint {} requires login at {}\n",services_.tag(),url);
        }
        std::unique_ptr<std::uint8_t[]> storage_;
        std::size_t pending_size_{};
        std::vector<std::string> optional_,lan_;
        std::optional<packet::EndpointTunConfig> applied_;
        std::optional<packet::TunRoutePlan> routes_;
        std::optional<std::vector<packet::TunCidr>> excludes_;
        Time applying_until_=Time::max();
        std::vector<std::shared_ptr<Wake>> route_wakes_;
        std::atomic_uint waiters_{};
        nx_mesh_host_v1 mesh_{};
        nx_extension extension_{};
        nx_ip_host_v1 host_{};

        static auto self(void* p) noexcept -> DeviceHost& { return *static_cast<DeviceHost*>(p); }
        static auto cidr(nx_ip_prefix const& address) -> std::optional<std::string> {
            auto width=address.address.family==4 ? 4u : address.address.family==6 ? 16u : 0u;
            if (!width || address.prefix>8*width) return {};
            auto text=platform::format_ip_address(std::span(address.address.bytes).first(width));
            if (!text) return {};
            return *text+"/"+std::to_string(address.prefix);
        }
        static auto list(std::span<nx_ip_prefix const> input,std::vector<std::string>& out) -> bool {
            out.clear();
            out.reserve(input.size());
            for (auto const& item:input) {
                auto value=cidr(item);
                if (!value) return false;
                out.push_back(std::move(*value));
            }
            return true;
        }
        static auto routes(std::span<nx_ip_route const> input,std::vector<std::string>& out) -> bool {
            out.reserve(input.size());
            for (auto const& item:input) {
                if (item.protocol || item.end.family) return false;
                auto value=cidr(item.start);
                if (!value) return false;
                out.push_back(std::move(*value));
            }
            return true;
        }
        auto publish(nx_ip_network const& network) -> int {
            if (network.revision<=revision_) return -1;
            revision_=network.revision;
            published_=!(network.flags&NX_IP_WITHDRAWN);
            pending_size_=0;
            if (!published_) ready_logged_=false;
            if (userspace_) {
                if (!userspace_->publish(network)) return -1;
                if (published_) report_ready("userspace");
                return 0;
            }
            if (network.flags&NX_IP_WITHDRAWN) {
                tun_ready_=false;
                version_=0;
                routes_.reset();
                applied_.reset();
                excludes_.reset();
                applying_until_=Time::max();
                tun_.request_revoke();
                services_.set_system_tun_state(false,{},{},{});
                return 0;
            }
            packet::EndpointTunConfig cfg{.interface_name=prepared_.config->interface,.mtu=network.mtu,
                .optional_exclude_routes=std::move(optional_),.lan_bypass_routes=std::move(lan_)};
            if (!list({network.addresses,network.address_count},cfg.addresses) ||
                !routes({network.include,network.include_count},cfg.include_routes) ||
                !routes({network.exclude,network.exclude_count},cfg.exclude_routes)) return -1;
            if (applied_==cfg && tun_ready_ && !tun_.pending() && !tun_.needs_reconfigure_when_unchanged()) return 0;
            services_.set_system_tun_state(false,{},{},{});
            tun_ready_=false;
            applying_until_=Clock::now()+std::chrono::seconds(2);
            return tun_.request_apply(std::move(cfg)) ? 0 : -1;
        }
        auto emit(std::uint64_t revision,std::span<nx_ip_packet const> packets) -> int {
            if (revision!=revision_) return 0;
            if (userspace_) return userspace_->receive(revision,packets);
            if (!tun_ready_) return 0;
            int sent=0;
            for (auto const& packet:packets) {
                auto result=tun_.write_packet({packet.data,packet.length});
                if (!result) {
                    if (again(result.error())) return sent;
                    return -1;
                }
                ++sent;
            }
            return sent;
        }
        auto pump(std::uint64_t current) -> int {
            if (userspace_) return userspace_->pump(binding,worker,current);
            if (!tun_ready_) return 0;
            int count=0;
            for (;count<32;++count) {
                if (!pending_size_) {
                    auto read=tun_.read_packet({storage_.get(),65536});
                    if (!read) { if (again(read.error())) break; return -1; }
                    if (!*read || !**read) break;
                    pending_size_=**read;
                }
                nx_ip_packet packet{storage_.get(),pending_size_,static_cast<std::uint8_t>(storage_[0]>>4)};
                int result=binding.ip->send_ip(worker,revision_,&packet,1,current);
                if (result<0) return -1;
                if (!result) break;
                pending_size_=0;
            }
            if (!pending_size_) tun_.resume_waiter();
            return count;
        }
        auto sync() -> bool {
            if (userspace_) return true;
            auto status=tun_.sync(version_);
            if (status.failed || (!status.ready && (tun_ready_ || Clock::now()>=applying_until_))) {
                services_.set_system_tun_state(false,{},{},{});
                return false;
            }
            if (!status.ready || !status.changed) return true;
            if (!status.config) return false;
            auto plan=packet::build_endpoint_tun_route_plan(*status.config);
            if (!plan) return false;
            auto name=tun_.device_name();
            if (name.empty()) return false;
            version_=status.version;
            applied_=std::move(status.config);
            routes_=std::move(*plan);
            excludes_=tun_.applied_excludes();
            auto active=excludes_.value_or(routes_->excludes);
            if (!excludes_) active.insert(active.end(),routes_->optional_excludes.begin(),routes_->optional_excludes.end());
            report_ready(name);
            services_.set_system_tun_state(true,std::move(name),routes_->routes,std::move(active));
            tun_ready_=true;
            applying_until_=Time::max();
            tun_.resume_waiter();
            return true;
        }
        auto initialize_host() -> void {
            mesh_={
                .version=NX_MESH_HOST_ABI,.size=sizeof(nx_mesh_host_v1),.local=address(prepared_.bound),
                .http=&http_client::api,
                .send_udp=[](void* c,nx_ip_datagram const* packet) -> int {
                    auto result=self(c).prepared_.socket.send(endpoint(packet->peer),{packet->data,packet->length});
                    return result ? 1 : again(result.error()) ? 0 : -1;
                },
                .receive_udp=[](void* c,nx_socket_address* ep,std::uint8_t* data,std::size_t n,std::size_t* size) -> int {
                    auto result=self(c).prepared_.socket.receive({data,n});
                    if (!result) return again(result.error()) ? 0 : -1;
                    if (!*result) return 0;
                    *ep=address((*result)->source);
                    *size=(*result)->valid ? (*result)->size : n+1;
                    return 1;
                },
                .reachable=[](void* c,nx_ip_address const* ip) -> int {
                    auto result=self(c).tun_.cached_underlay_reachable(ip->family,std::to_array(ip->bytes));
                    return result ? static_cast<int>(*result) : -1;
                },
                .underlay_revision=[](void* c) { return self(c).tun_.underlay_version(); },
                .extra_routes=[](void* c,nx_ip_prefix const* optional,std::size_t n,nx_ip_prefix const* lan,std::size_t m) -> int {
                    return list({optional,n},self(c).optional_) && list({lan,m},self(c).lan_) ? 0 : -1;
                },
                .signal=[](void* c,std::size_t index) {
                    auto& wakes=self(c).wakes;
                    if (index<wakes.size()) (void)wakes[index]->notify();
                },
                .metadata_changed=[](void*) {
                    registry_epoch_detail::bump_metadata_epoch_only();
                    registry_epoch_detail::notify_metadata_change();
                },
                .pause_udp=[](void* c,int paused) { self(c).udp_paused_=paused!=0; },
                .login=[](void* c,nx_option_text url) { self(c).login(view(url)); }
            };
            extension_={NX_MESH_HOST_EXTENSION,&mesh_};
            host_={.version=NX_IP_HOST_ABI,.size=sizeof(nx_ip_host_v1),.flags=binding.flags,.context=this,
                .deadline_ms=std::numeric_limits<std::uint64_t>::max(),
                .publish=[](void* c,std::uint64_t g,nx_ip_network const* net) -> int {
                    return g==self(c).generation && net ? self(c).publish(*net) : -1;
                },
                .emit_ip=[](void* c,std::uint64_t g,std::uint64_t revision,nx_ip_packet const* b,std::size_t n) -> int {
                    return g==self(c).generation ? self(c).emit(revision,{b,n}) : -1;
                },
                .wake=[](void* c,std::uint64_t g){ if (g==self(c).generation) self(c).waiter.notify(); },
                .fail=[](void* c,std::uint64_t g){
                    if (g==self(c).generation) { self(c).failed=true; self(c).waiter.notify(); }
                },
                .mtu=prepared_.config->mtu,.extensions=&extension_,.extension_count=1};
        }
    public:
        Binding& binding;
        void* worker{};
        bool failed=false,stopped=false;
        PktWaiter waiter;
        std::vector<std::shared_ptr<Wake>> wakes;
        DeviceHost(Prepared& prepared,EndpointServices& svc,UserspaceLink* link,NetlinkWorker& tun,std::uint64_t gen)
            : generation(gen),prepared_(prepared),services_(svc),userspace_(link),tun_(tun),binding(*prepared.binding) {}
        ~DeviceHost() {
            if (userspace_) userspace_->set_wake(nullptr,nullptr);
            tun_.set_notify_cb(nullptr,nullptr);
            if (worker) {
                if (!stopped) binding.ip->stop(worker);
                binding.ip->destroy(worker);
            }
            for (auto& wake:wakes) wake->close();
            for (auto& wake:route_wakes_) wake->close();
            waiter.close();
        }
        auto start(io::io_context& context) -> bool {
            waiter.init(context);
            for (std::size_t i=0;i<binding.mesh->channel_count;++i) {
                if (!userspace_) route_wakes_.emplace_back(std::make_shared<Wake>())->attach(context);
                auto& wake=wakes.emplace_back(std::make_shared<Wake>());
                wake->attach(context);
            }
            initialize_host();
            worker=binding.ip->create(binding.configuration,&host_,generation);
            if (!worker) return false;
            services_.bind(prepared_.binding);
            if (userspace_) userspace_->set_wake([](void* p) noexcept {self(p).waiter.notify();},this);
            else {
                storage_=std::make_unique_for_overwrite<std::uint8_t[]>(65536);
                tun_.set_notify_cb([](void* p) noexcept {
                    auto& d=self(p);
                    d.waiter.notify();
                    if (d.waiters_.load(std::memory_order_acquire))
                        for (auto& wake:d.route_wakes_) (void)wake->notify();
                },this);
            }
            return true;
        }
        auto stop() noexcept -> void {
            if (std::exchange(stopped,true)) return;
            if (worker) binding.ip->stop(worker);
            waiter.cancel();
            for (auto& wake:wakes) (void)wake->notify();
            for (auto& wake:route_wakes_) (void)wake->notify();
        }
        auto protect(std::size_t slot,std::vector<io::endpoint>& eps,Time deadline) -> capy::task<bool> {
            if (stopped || failed) co_return false;
            std::vector<nx_socket_address> addresses;
            addresses.reserve(eps.size());
            for (auto const& ep:eps) addresses.push_back(address(bootstrap_detail::from_corosio_endpoint(ep)));
            if (binding.mesh->protect(worker,addresses.data(),addresses.size())) co_return false;
            if (userspace_) co_return !eps.empty();
            struct Guard {
                std::atomic_uint& waiting;
                ~Guard() { waiting.fetch_sub(1,std::memory_order_release); }
            } guard{waiters_};
            waiters_.fetch_add(1,std::memory_order_release);
            auto& wake=route_wakes_[slot]->event();
            auto until=std::min(deadline,Clock::now()+std::chrono::seconds(2));
            for (;;) {
                wake.clear();
                if (stopped || failed || !sync()) co_return false;
                if (!tun_.pending()) break;
                auto [ec]=co_await io::timeout(wake.wait(),until);
                if (ec) co_return false;
            }
            if (!routes_ || !tun_ready_) co_return !eps.empty();
            auto const& ex=excludes_ ? *excludes_ : routes_->excludes;
            std::erase_if(eps,[&](io::endpoint const& ep) {
                auto a=bootstrap_detail::from_corosio_endpoint(ep);
                packet::TunCidr host{a.family,a.address,static_cast<std::uint8_t>(a.family==6 ? 128 : 32)};
                auto covers=[&](auto const& r){return packet::tun_cidr_covers(r,host);};
                return std::ranges::any_of(routes_->routes,covers) && std::ranges::none_of(ex,covers);
            });
            co_return !eps.empty();
        }
        auto packets(io::io_context& context) -> Task {
            unsigned turns=0;
            while (!stopped && !failed) {
                std::uint64_t next{};
                auto current=now();
                if (!sync()) { failed=true; break; }
                if (published_ && !userspace_ && !tun_ready_) {
                    if (!co_await waiter.wait(context,{-1,-1},applying_until_,0)) break;
                    continue;
                }
                if (binding.ip->poll(worker,current,stamp(std::chrono::system_clock::now()),&next)) {
                    failed=true;
                    break;
                }
                auto sent=pump(current);
                if (sent<0) { failed=true; break; }
                if (sent || next<=current) {
                    if (++turns==32) { turns=0; co_await capy::yield_to_executor(); }
                    continue;
                }
                turns=0;
                auto [fd,tun_generation]=tun_.native_fd_with_gen();
                if (!tun_ready_ || pending_size_) fd=-1;
                auto socket=published_ && !udp_paused_ ? prepared_.socket.native_handle() : -1;
                if (!co_await waiter.wait(context,{socket,fd},std::min(time_point(next),applying_until_),tun_generation)) break;
            }
            co_return capy::results<>{};
        }
    };
}
