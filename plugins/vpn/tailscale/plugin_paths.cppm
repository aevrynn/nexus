module;
#include <nexus/protocol_mesh.h>
export module plugin.tailscale.paths;
import std;
import plugin.tailscale.config;
import plugin.tailscale.control_messages;
import plugin.tailscale.derp;
import plugin.tailscale.derp_selector;
import plugin.tailscale.device;
import plugin.tailscale.http;
import plugin.tailscale.map_session;
import plugin.tailscale.relay;
import plugin.tailscale.services;
import plugin.tailscale.snapshot;
import plugin.tailscale.wireguard_routes;

export namespace tailscale {
    namespace ds=derp_selector;
    class Paths {
        Config& config_;
        Device& device_;
        Channel relay_,probe_;
        ds::DerpMapSelector selector_{ds::SelectorOptions{
            .home_hysteresis_ratio=0.85,.home_hysteresis_min_delta=std::chrono::milliseconds(5),
            .home_min_dwell=std::chrono::seconds(15),.rtt_ewma_alpha=0.35}};
        std::vector<RelayPin> pins_;
        std::size_t home_=std::size_t(-1),selected_=std::size_t(-1);
        std::optional<ds::DerpTarget> target_;
        std::optional<Key> cert_pin_;
        std::uint16_t exit_region_{};
        std::optional<RelayConnection> connection_;
        std::uint64_t started_{},retry_at_{},probe_at_{},probe_until_{},probe_start_{};
        std::vector<ds::StunProbeTarget> probes_;
        std::size_t round_{},index_{};
        nexus::stun::Transaction transaction_{};
        bool probing_{},probed_{},resolving_{},installed_{};
        std::uint64_t resolve_at_{};
        RelayRetry retry_{};

        auto static_home(map_session::State const& state) -> void {
            auto token=[](std::string const& name) { return JsonText{name.data(),name.size()}; };
            pins_.clear();
            pins_.reserve(config_.relays.size());
            for (auto const& entry:config_.relays) {
                auto const& ep=entry.server;
                pins_.push_back({token(entry.server_name),ep ? ep->address.data() : nullptr,entry.region,
                                 entry.port,ep ? ep->family : std::uint8_t{},0});
            }
            std::vector<RelayServer> servers;
            if (auto* map=state.derp_map(); map && !config_.fixed) {
                auto parse=[](std::string_view value,auto& dst) -> std::uint8_t {
                    if (value.empty()) return 0;
                    auto ip=ParseScope::parse_ip(value);
                    if (!ip || ip->size!=std::size(dst)) return 1;
                    std::copy_n(ip->bytes.begin(),std::size(dst),dst);
                    return 2;
                };
                for (auto const& [region,group]:map->regions) {
                    if (std::ranges::none_of(pins_, [region](auto const& pin) { return pin.region == region; })) continue;
                    for (auto const& node:group.nodes) {
                        auto& server=servers.emplace_back();
                        server.host=token(node.host_name);
                        server.cert=token(node.cert_name);
                        server.region=region;
                        server.port=node.derp_port;
                        server.stun_only=node.stun_only;
                        server.insecure=node.insecure_for_tests;
                        server.v4=parse(node.ipv4,server.ipv4);
                        server.v6=parse(node.ipv6,server.ipv6);
                    }
                }
            }
            inplace_vector<std::uint16_t,control_messages::max_peers> homes;
            auto now=Wall::now();
            for (auto const& peer:state.peers()) if (peer.home_derp && wireguard_routes::usable(peer,now))
                homes.push_back(static_cast<std::uint16_t>(peer.home_derp));
            home_=wire::static_home(pins_.data(),pins_.size(),servers.data(),servers.size(),
                static_cast<std::uint16_t>(state.self()->home_derp),homes.data(),homes.size(),config_.fixed);
        }

        auto choose() -> bool {
            std::uint16_t region{};
            if (!config_.relays.empty()) {
                auto slot=wire::static_pin(pins_.data(),pins_.size(),home_,exit_region_);
                if (selected_==slot) return false;
                selected_=slot;
                if (slot<config_.relays.size()) region=config_.relays[slot].region;
            } else {
                auto next=exit_region_ ? selector_.select_for_region(exit_region_) : std::optional<ds::DerpTarget>{};
                if (!next) next=selector_.select_home();
                if (target_ && next) {
                    auto const& a=*target_;
                    auto const& b=*next;
                    if (a.region_id==b.region_id && a.node_name==b.node_name && a.host_name==b.host_name &&
                        a.port==b.port && a.ipv4==b.ipv4 && a.ipv6==b.ipv6 &&
                        a.ipv4_disabled==b.ipv4_disabled && a.ipv6_disabled==b.ipv6_disabled &&
                        a.tls_server_name==b.tls_server_name && a.tls_cert_sha256==b.tls_cert_sha256) return false;
                } else if (!target_ && !next) return false;
                target_=std::move(next);
                if (target_) region=target_->region_id;
            }
            relay_.cancel();
            device_.relay_ready(false);
            device_.select_relay(region);
            config_.region=region;
            retry_at_=0;
            relay_.wake();
            return true;
        }

        static auto set_addresses(Plan& plan,auto const& target) -> void {
            if (target.ipv4_disabled) plan.flags|=NX_MESH_DISABLE_IPV4;
            if (target.ipv6_disabled) plan.flags|=NX_MESH_DISABLE_IPV6;
            if (target.ipv4 && !target.ipv4_disabled)
                if (auto ip=address(*target.ipv4,plan.port)) plan.first=to_socket(*ip);
            if (target.ipv6 && !target.ipv6_disabled)
                if (auto ip=address(*target.ipv6,plan.port)) (plan.first.ip.family ? plan.alternate : plan.first)=to_socket(*ip);
        }
        auto probe_plan(std::uint64_t now,Plan& plan) -> int {
            if (!installed_ || (config_.flags&NX_IP_DETOUR)) return 0;
            if (!config_.stun_host.empty()) {
                if (now>=resolve_at_) {
                    resolving_=true;
                    probe_.start(now+2*second);
                    auto family=probe_.host.local.ip.family;
                    plan={.generation=probe_.generation,.deadline_ns=probe_.deadline,.flags=NX_MESH_RESOLVE,
                          .host=text(config_.stun_host),.port=config_.stun_port};
                    if (family==4) plan.flags|=NX_MESH_DISABLE_IPV6;
                    if (family==6) plan.flags|=NX_MESH_DISABLE_IPV4;
                    return 1;
                }
                plan.deadline_ns=resolve_at_;
            }
            if (!config_.relays.empty() || selector_.empty()) return 0;
            if (now<probe_at_) { plan.deadline_ns=std::min(plan.deadline_ns,probe_at_); return 0; }
            if (index_>=probes_.size() || now>=probe_until_) {
                if (!probes_.empty()) (void)choose();
                probes_.clear();
                index_=0;
                if (probe_until_) {
                    probe_until_=0;
                    probe_at_=now+60*second;
                    plan.deadline_ns=std::min(plan.deadline_ns,probe_at_);
                    return 0;
                }
                probes_=selector_.probe_targets(round_++);
                if (probes_.size()<2) {
                    probes_.clear();
                    probe_at_=now+60*second;
                    plan.deadline_ns=std::min(plan.deadline_ns,probe_at_);
                    return 0;
                }
                probe_until_=now+2*second;
            }
            auto const& target=probes_[index_];
            probe_.start(std::min(probe_until_,now+350'000'000));
            probing_=probed_=false;
            plan={.generation=probe_.generation,.deadline_ns=probe_.deadline,.flags=NX_MESH_PROBE,
                  .host=text(target.host_name),.port=target.stun_port};
            set_addresses(plan,target);
            return 1;
        }
        auto probe_event(Event& event) -> int {
            if (event.kind==NX_MESH_RELEASED) {
                if (std::exchange(resolving_,false)) {
                    if (probe_.active) resolve_at_=event.now_ns+(event.status==NX_TASK_OK ? 60 : 5)*second;
                } else if (probe_.active) ++index_;
                probe_.active=false;
                return NX_MESH_IDLE;
            }
            if (!probe_.active || event.now_ns>=probe_.deadline) return NX_MESH_CLOSE;
            event.deadline_ns=probe_.deadline;
            if (resolving_) {
                auto peer=from_socket(event.peer);
                if (event.kind!=NX_MESH_CONNECTED || peer.port!=config_.stun_port ||
                    (peer.family!=4 && peer.family!=6)) return NX_MESH_CLOSE;
                device_.set_stun(peer);
                return NX_MESH_IDLE;
            }
            if (event.kind==NX_MESH_CONNECTED || event.kind==NX_MESH_SENT) return NX_MESH_IDLE;
            if (event.kind==NX_MESH_WRITE) {
                if (probing_) return NX_MESH_IDLE;
                if (!crypto::random_bytes(config_.services.keys,transaction_)) return NX_MESH_CLOSE;
                auto packet=nexus::stun::encode_request(transaction_, "tailnode");
                probing_=true;
                probe_start_=event.now_ns;
                return copy_out(event,packet);
            }
            if (event.kind==NX_MESH_INPUT && probing_ && !probed_ &&
                nexus::stun::parse_response({event.input,event.length},transaction_)) {
                auto const& target=probes_[index_];
                auto us=std::chrono::microseconds(std::max<std::uint64_t>(1,(event.now_ns-probe_start_)/1000));
                selector_.record_probe_rtt(target.region_id,target.node_name,us,point(event.now_ns),target.generation);
                probed_=true;
            }
            return NX_MESH_CLOSE;
        }

    public:
        Paths(Config& config,Device& device,nx_ip_host_v1 const& host,nx_mesh_host_v1 const& mesh)
            : config_(config),device_(device),relay_{host,mesh,relay_slot},probe_{host,mesh,probe_slot} {}
        auto install(map_session::State const& state,std::uint64_t installed) -> bool {
            if (!state.self()) return false;
            exit_region_=device_.exit_region(&state);
            bool topology_changed=false;
            if (!config_.relays.empty()) static_home(state);
            else if (state.sync_derp_selector(selector_)) {
                topology_changed=true;
                retry_={};
                probe_.cancel();
                probes_.clear();
                probe_at_=probe_until_=0;
                index_=0;
                probe_.wake();
            }
            // A replacement target wakes the dialer in choose(). A fresh
            // topology can also make a previously failed target reachable
            // without changing its address. Leave live sessions untouched.
            if (!choose() && topology_changed && retry_at_ && !relay_.active && target_) {
                retry_at_=0;
                relay_.wake();
            }
            if (!device_.install(state,installed)) return false;
            auto changed=config_.publish(state);
            if (!std::exchange(installed_,true)) {
                config_.requests.admit(relay_.host,relay_.ip.context);
                probe_.wake();
            }
            if (changed) relay_.host.metadata_changed(relay_.ip.context);
            return true;
        }
        auto update() -> void {
            auto next=device_.exit_region();
            if (std::exchange(exit_region_,next)!=next) (void)choose();
        }
        auto revoke() -> void {
            relay_.cancel();
            probe_.cancel();
            probes_.clear();
            index_=0;
            installed_=false;
            resolve_at_=probe_at_=probe_until_=retry_at_=0;
            retry_={};
            selector_.clear();
            pins_.clear();
            selected_=home_=std::size_t(-1);
            target_.reset();
            exit_region_=0;
            device_.relay_ready(false);
            device_.select_relay(0);
            device_.revoke();
            if (config_.withdraw()) relay_.host.metadata_changed(relay_.ip.context);
        }
        auto plan(std::size_t slot,std::uint64_t now,Plan& plan) -> int {
            if (slot==probe_slot) return probe_plan(now,plan);
            if (now<retry_at_) { plan.deadline_ns=retry_at_; return 0; }
            if (selected_>=config_.relays.size() && !target_) return 0;
            retry_at_=0;
            started_=now;
            relay_.start(now+10*second);
            plan={.generation=relay_.generation,.deadline_ns=relay_.deadline,.flags=NX_MESH_TLS,.output_capacity=65536+37};
            if (target_) {
                auto const& t=*target_;
                plan.profile=std::size_t(-1);
                plan.host=text(t.host_name);
                plan.server_name=text(t.tls_server_name);
                plan.port=t.port;
                set_addresses(plan,t);
                if (t.tls_cert_sha256) {
                    cert_pin_=parse_key(*t.tls_cert_sha256);
                    if (!cert_pin_) return -1;
                    plan.cert_sha256=cert_pin_->data();
                }
            } else {
                auto const& r=config_.relays[selected_];
                plan.profile=selected_+1;
                plan.host=text(r.host);
                plan.server_name=text(r.server_name);
                plan.port=r.port;
                if (r.server) plan.first=to_socket(*r.server);
            }
            return 1;
        }
        auto event(Event& event) -> int {
            if (event.slot==probe_slot)
                return event.generation==probe_.generation ? probe_event(event) : NX_MESH_CLOSE;
            if (event.generation!=relay_.generation) return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_RELEASED) {
                auto was_ready=connection_ && connection_->ready();
                connection_.reset();
                device_.relay_ready(false);
                if (!std::exchange(relay_.active,false)) return NX_MESH_IDLE;
                bool switched=false;
                if (!was_ready && target_) {
                    selector_.record_failure(target_->region_id,target_->node_name);
                    switched=choose();
                }
                auto delay=target_ && !was_ready ?
                    wire::relay_retry(&retry_,selector_.generation(),1,switched,
                                      switched ? selector_.probe_target_count() : 0) :
                    switched ? 0u : 1000u;
                retry_at_=event.now_ns+delay*std::uint64_t(1'000'000);
                return NX_MESH_IDLE;
            }
            if (!relay_.active) return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_CONNECTED) {
                auto const* r=selected_<config_.relays.size() ? &config_.relays[selected_] : nullptr;
                if (!r && !target_) return NX_MESH_CLOSE;
                connection_.emplace(device_,relay_,*config_.identity,r ? r->authority : target_->authority,
                                    r ? r->pin : std::nullopt,started_);
                return NX_MESH_IDLE;
            }
            if (!connection_) return NX_MESH_CLOSE;
            auto ready=connection_->ready();
            event.deadline_ns=0;
            auto result=connection_->event(event);
            if (!event.deadline_ns) event.deadline_ns=relay_.deadline;
            if (!ready && connection_->ready()) {
                retry_={};
                if (target_) {
                    auto us=std::chrono::microseconds(std::max<std::uint64_t>(1,(event.now_ns-started_)/1000));
                    selector_.record_probe_rtt(target_->region_id,target_->node_name,us);
                }
            }
            return result;
        }
    };
}
