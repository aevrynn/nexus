export module relay.endpoints.resolved_dns;
import std;
import relay.endpoints.host_dns_types;
import platform.netlink_abi;
import platform.netlink_codec;
import platform.netlink_socket;
import platform.resolved_bus;
import platform.resolved_types;
import platform.resolved_client;
import packet.tun_network;
import packet.tun_network_types;
import packet.tun_network_records;

export namespace endpoint {
    namespace host_dns_detail {
        template<class KernelHooks> struct Cancellation {
            static auto canceled() noexcept -> bool {if constexpr(requires{KernelHooks::cancelled();})return KernelHooks::cancelled();else return false;}
        };
    }
    struct HostDnsCleanup {
        bool restored=false,preserved=false,uncertain=false,descriptors_closed=false;
        std::optional<platform::resolved::Failure> failure;
    };
    template<class KernelHooks=platform::netlink::NoHooks> class ResolvedHostDns {
      public:
        using Failure=platform::resolved::Failure;
      private:
        using Clock=platform::resolved::Clock;
        using Lease=packet::TunNetworkLease<KernelHooks>;
        using Snapshot=platform::resolved::Snapshot;
        using Error=platform::resolved::Error;
        Lease* lease_=nullptr;
        platform::resolved::Client<host_dns_detail::Cancellation<KernelHooks>> client_;
        Snapshot desired_;
        packet::tun_network_detail::LinkRecord link_;
        Clock::time_point next_check_{};
        HostDnsCleanup cleanup_;
        bool attached_ = false, previously_attached_ = false, retry_read_ = false;
        std::chrono::milliseconds retry_link_{5};
        bool servers_attempted_=false,domains_attempted_=false,dot_attempted_=false,started_=false,stopped_=false;
        static auto failure(Error code,int native=0) noexcept -> std::unexpected<Failure> {return platform::resolved::fail(code,native);}
        auto issue(Failure problem,bool uncertain=true) noexcept -> void {if(!cleanup_.failure)cleanup_.failure=problem;cleanup_.uncertain|=uncertain;}
        static auto kernel_failure(packet::TunNetworkFailure const& problem) noexcept -> Failure {
            if(problem.netlink && problem.netlink->code==platform::netlink::Error::canceled)return Failure{Error::canceled,problem.system};
            if(problem.netlink && problem.netlink->code==platform::netlink::Error::timeout)return Failure{Error::timeout,problem.system};
            return Failure{Error::ownership,problem.system};
        }
        template<bool Cleanup=false> auto identity(Clock::time_point deadline) -> std::expected<void,Failure> {
            if(!lease_ || lease_->native_handle()<0)return failure(Error::ownership);
            auto proof=[&]{if constexpr(Cleanup)return lease_->verified_device_for_cleanup(deadline);else return lease_->verified_device(deadline);}();
            if(!proof)return std::unexpected(kernel_failure(proof.error()));
            if(proof->index!=link_.index || proof->type!=link_.type || proof->mtu!=link_.mtu || proof->name!=link_.name || proof->alias!=link_.alias || proof->ipv6_generation!=link_.ipv6_generation || !(proof->flags&platform::netlink_abi::IFF_UP))return failure(Error::ownership);
            return {};
        }
        [[nodiscard]] auto expected(bool domains) const noexcept -> Snapshot {
            Snapshot result;result.servers=desired_.servers;result.server_count=desired_.server_count;
            if(domains){result.domains=desired_.domains;result.domain_count=desired_.domain_count;}return result;
        }
        [[nodiscard]] auto recognizes(Snapshot const& observed) const noexcept -> bool {
            bool servers=observed.server_count==0 || (servers_attempted_ && observed.server_count==desired_.server_count && observed.servers==desired_.servers);
            bool domains=observed.domain_count==0 || (domains_attempted_ && observed.domain_count==desired_.domain_count && observed.domains==desired_.domains);
            return servers && domains;
        }
        auto detach() noexcept -> void {
            // A new daemon owns a new set of link properties. Never roll back
            // a previous owner's writes against that new daemon.
            servers_attempted_ = domains_attempted_ = dot_attempted_ = attached_ = retry_read_ = false;
            cleanup_ = {};
            retry_link_ = std::chrono::milliseconds(5);
        }
        auto apply(Clock::time_point deadline) -> std::expected<void,Failure> {
            auto owner = identity(deadline);
            if (!owner) return owner;
            auto dot = client_.set_dns_over_tls("no", deadline);
            if (dot) dot_attempted_ = true;
            else if (dot.error().code != Error::remote ||
                     (dot.error().system != std::errc::function_not_supported &&
                      dot.error().system != std::errc::operation_not_supported)) {
                dot_attempted_ = dot.error().submitted;
                cleanup_.uncertain |= dot.error().submitted;
                return dot;
            }
            servers_attempted_ = true;
            auto changed = client_.set_servers(desired_, deadline);
            if (!changed) {
                servers_attempted_ = changed.error().submitted;
                cleanup_.uncertain |= changed.error().submitted;
                return changed;
            }
            auto current = client_.snapshot(deadline);
            if (!current) return std::unexpected(current.error());
            if (*current != expected(false)) {
                cleanup_.preserved = true;
                return failure(Error::conflict);
            }
            owner = identity(deadline);
            if (!owner) return owner;
            domains_attempted_ = true;
            changed = client_.set_domains(desired_, deadline);
            if (!changed) {
                domains_attempted_ = changed.error().submitted;
                cleanup_.uncertain |= changed.error().submitted;
                return changed;
            }
            current = client_.snapshot(deadline);
            if (!current) return std::unexpected(current.error());
            if (*current != desired_) {
                cleanup_.preserved = true;
                return failure(Error::conflict);
            }
            (void)client_.flush_caches(deadline);
            return {};
        }
        auto check(Clock::time_point deadline) -> std::expected<bool,Failure> {
            auto owner = identity(deadline);
            if (!owner) return std::unexpected(owner.error());
            if (!attached_) {
                auto link = client_.find_link(deadline);
                if (!link) return std::unexpected(link.error());
                if (!*link) {
                    next_check_ = Clock::now() + retry_link_;
                    retry_link_ = std::min(2 * retry_link_, std::chrono::milliseconds(100));
                    return false;
                }
            }
            auto current = client_.snapshot(deadline);
            if (!current) return std::unexpected(current.error());
            bool const empty = !current->server_count && !current->domain_count;
            // Only a confirmed owner transition authorizes reapplying a blank
            // lease. A change by the same daemon is a real policy conflict.
            if ((empty && attached_) || (!empty && (!previously_attached_ || *current != desired_))) {
                cleanup_.preserved = true;
                return failure(Error::conflict);
            }
            auto competing = client_.competing_domains(deadline);
            if (!competing) return std::unexpected(competing.error());
            if (*competing) return failure(Error::conflict);
            if (empty) {
                if (auto result = apply(deadline); !result) return std::unexpected(result.error());
            }
            owner = identity(deadline);
            if (!owner) return std::unexpected(owner.error());
            client_.mark_clean();
            attached_ = previously_attached_ = true;
            retry_read_ = false;
            next_check_ = Clock::now() + std::chrono::milliseconds(250);
            return true;
        }
      public:
        ResolvedHostDns()=default;
        ~ResolvedHostDns(){(void)stop(Clock::now()+std::chrono::seconds(2));}
        ResolvedHostDns(ResolvedHostDns const&)=delete;
        auto operator=(ResolvedHostDns const&) -> ResolvedHostDns& = delete;
        ResolvedHostDns(ResolvedHostDns&&)=delete;
        auto operator=(ResolvedHostDns&&) -> ResolvedHostDns& = delete;
        [[nodiscard]] auto prepare(Lease& lease,HostDnsOptions const& options,bool default_route,Clock::time_point deadline,bool local_stub=false) -> std::expected<void,Failure> {
            if(started_ || stopped_)return failure(Error::state);
            if(options.backend!=HostDnsBackend::resolved || !options.valid())return failure(Error::protocol);
            auto const& network=lease.network_options();
            for(std::size_t i=0;i<options.server_count;++i) {
                auto const& server=options.servers[i];auto family=server.ipv6 ? std::uint8_t{6} : std::uint8_t{4};
                packet::TunAddress address{family,server.address,server.ipv6 ? std::uint8_t{128} : std::uint8_t{32}};
                bool family_configured=false,local=false,covered=default_route;
                for(std::size_t j=0;j<network.address_count;++j){auto const& item=network.addresses[j];family_configured|=item.family==family;local|=item.family==family && item.bytes==server.address;}
                for(std::size_t j=0;j<network.route_count;++j)covered|=packet::tun_network_detail::contains(network.routes[j],address);
                if (!family_configured || (local_stub ? !local : local || !covered))
                    return failure(Error::conflict);
                auto& desired=desired_.servers[i];desired.address=server.address;desired.family=family;desired.port=0;
            }
            desired_.server_count=options.server_count;desired_.domain_count=1;desired_.domains[0].name[0]='.';desired_.domains[0].route_only=true;
            auto proof=lease.verified_device(deadline);if(!proof)return std::unexpected(kernel_failure(proof.error()));link_=*proof;lease_=&lease;
            auto opened = client_.open(link_.index, deadline);
            if (opened) started_ = true;
            return opened;
        }
        auto set_stop_token(std::stop_token stop) noexcept -> void { client_.set_stop_token(std::move(stop)); }
        // false means the daemon or its link is still becoming available.
        // The caller bounds the entire handoff, including repeated restarts.
        [[nodiscard]] auto poll(Clock::time_point now, Clock::time_point deadline) -> std::expected<bool,Failure> {
            if (!started_ || stopped_) return failure(Error::state);
            for (;;) {
                auto events = client_.process(deadline);
                if (!events) return std::unexpected(events.error());
                if (!*events) break;
            }
            if (client_.owner_changed()) {
                detach();
                if (client_.missing()) {
                    next_check_ = Clock::time_point::max();
                    return false;
                }
            } else if (client_.revoked()) return failure(Error::ownership);
            else if (!client_.dirty() && now < next_check_) return attached_ && !retry_read_;
            auto result = check(attached_ ? std::min(deadline, now + std::chrono::milliseconds(200)) : deadline);
            if (client_.owner_changed()) {
                // A method call may itself have consumed NameOwnerChanged.
                detach();
                next_check_ = Clock::time_point{};
                return false;
            }
            if (!result && attached_) {
                // The old owner can stop answering just before the bus reports
                // its departure. Retry reads only. Never infer a new owner here.
                auto const& error = result.error();
                if (error.code == Error::timeout || (error.code == Error::remote &&
                    (error.system == std::errc::timed_out || error.system == std::errc::host_unreachable))) {
                    retry_read_ = true;
                    client_.mark_clean();
                    next_check_ = Clock::now() + std::chrono::milliseconds(50);
                    return false;
                }
            }
            return result;
        }
        [[nodiscard]] auto next_poll() const noexcept -> Clock::time_point {return next_check_;}
        [[nodiscard]] auto native_handle() const noexcept -> int {return client_.native_handle();}
        [[nodiscard]] auto stop(Clock::time_point deadline) noexcept -> HostDnsCleanup {
            if(stopped_)return cleanup_;started_=false;
            if(servers_attempted_ || domains_attempted_ || dot_attempted_) {
                auto proof=identity<true>(deadline);
                if(!proof)issue(proof.error());
                else {
                    auto current=client_.template snapshot<false>(deadline);
                    if(!current)issue(current.error());
                    else if(cleanup_.preserved || !recognizes(*current)){cleanup_.preserved=true;issue(Failure{Error::ownership},false);}
                    else {
                        Snapshot empty;
                        if(current->domain_count) {
                            auto changed=client_.template set_domains<false>(empty,deadline);if(!changed)issue(changed.error());
                            auto verified=client_.template snapshot<false>(deadline);
                            if(!verified || verified->domain_count || verified->server_count!=current->server_count || verified->servers!=current->servers)issue(verified ? Failure{Error::ownership} : verified.error());
                            else current=std::move(verified);
                        }
                        if(!cleanup_.preserved && current && !current->domain_count && current->server_count) {
                            proof=identity<true>(deadline);
                            if(!proof)issue(proof.error());
                            else {
                                auto changed=client_.template set_servers<false>(empty,deadline);if(!changed)issue(changed.error());
                                auto verified=client_.template snapshot<false>(deadline);
                                if(!verified || *verified!=empty)issue(verified ? Failure{Error::ownership} : verified.error());
                                else {servers_attempted_=domains_attempted_=false;cleanup_.restored=true;cleanup_.uncertain=false;}
                            }
                        } else if(current && !current->server_count && !current->domain_count){servers_attempted_=domains_attempted_=false;cleanup_.restored=true;cleanup_.uncertain=false;}
                        if(dot_attempted_ && !cleanup_.preserved && !cleanup_.uncertain) {
                            (void)client_.template set_dns_over_tls<false>("",deadline);
                            dot_attempted_=false;
                        }
                        if(!cleanup_.preserved && !cleanup_.uncertain) (void)client_.template flush_caches<false>(deadline);
                    }
                }
            } else cleanup_.restored=true;
            if (client_.owner_changed()) {
                detach();
                cleanup_.preserved = true;
            }
            client_.close();stopped_=true;cleanup_.descriptors_closed=client_.native_handle()<0;return cleanup_;
        }
        [[nodiscard]] auto cleanup() const noexcept -> HostDnsCleanup {return cleanup_;}
        [[nodiscard]] auto drained() const noexcept -> bool {return stopped_ && cleanup_.descriptors_closed && !cleanup_.uncertain;}
    };
}
