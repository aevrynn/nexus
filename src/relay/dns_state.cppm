export module relay.dns_state;
import std;
import relay.dns_backend;
import relay.dns_routing;
import dns.message_cache;
import corosio;

export namespace relay {
    // Workers borrow the root server's cache, which outlives their shutdown.
    struct DnsState {
        DnsRouting routing;
        std::shared_ptr<dns::MessageCache> message_cache;
#ifdef NEXUS_DNS_RESPONSE
        bool has_response_program=policy::dns_has_response_program(routing.rules);
#endif
        policy::DnsContextRequirements context=policy::dns_context_requirements(routing.rules);
        dns_shared::GroupBinding cache;
        std::optional<dns_shared::GroupSnapshot::Reader> reader;
        std::optional<dns_shared::ViewBinding> views;
        std::optional<dns_shared::LocalViewBinding> local_views;
        std::optional<dns_shared::CoordinatorOwner> coordinator;
#ifdef NEXUS_DNS_RESPONSE
        std::optional<dns_shared::ResponseCoordinatorOwner> response_coordinator;
#endif
        std::shared_ptr<std::atomic<std::uint64_t> const> wire_clear_epoch;
        std::uint64_t seen_wire_epoch=0;
        bool optimistic=false;
        inline DnsState(DnsRouting value,dns_shared::GroupSnapshot& shared,std::size_t group,
                        std::optional<std::size_t> reader_index)
            : routing(std::move(value)),cache(shared,group) {
            if (reader_index) reader.emplace(shared.reader(*reader_index));
        }
        inline auto select(std::string_view domain,std::uint16_t type,policy::DnsContext const& input={}) const noexcept -> policy::DnsDecision {
            return policy::select_question_dns_action(routing.rules,domain,type,routing.final,routing.disable_cache,input);
        }
        inline auto sync_wire_clear() noexcept -> void {
            if (!message_cache || !wire_clear_epoch) return;
            auto cur=wire_clear_epoch->load(std::memory_order_acquire);
            if (cur!=seen_wire_epoch) {
                message_cache->clear();
                seen_wire_epoch=cur;
            }
        }
        inline auto wire_cache() -> dns::MessageCache* {
            if (!message_cache) {
                auto cap = routing.cache_capacity.value_or(dns::MessageCache::default_capacity);
                auto bytes = routing.cache_max_bytes
                    ? (*routing.cache_max_bytes == 0 ? std::numeric_limits<std::size_t>::max() : *routing.cache_max_bytes)
                    : (cap > std::numeric_limits<std::size_t>::max() / 512u ? std::numeric_limits<std::size_t>::max()
                        : std::max<std::size_t>(cap * 512u, dns::MessageCache::default_byte_capacity));
                message_cache=std::make_shared<dns::MessageCache>(
                    std::chrono::seconds(routing.optimistic_cache_seconds), cap, bytes);
                if (wire_clear_epoch) seen_wire_epoch=wire_clear_epoch->load(std::memory_order_acquire);
            } else {
                sync_wire_clear();
            }
            return message_cache.get();
        }
        inline auto stop_message_refresh() noexcept -> void {
            if (message_cache) message_cache->stop_refreshes();
        }
        inline auto reset_network() noexcept -> void {
            if (message_cache) message_cache->cancel_and_clear();
            if (coordinator) coordinator->reset_network();
#ifdef NEXUS_DNS_RESPONSE
            if (response_coordinator) response_coordinator->reset_network();
#endif
        }
        inline auto endpoint(std::size_t index) const -> corosio::endpoint {
            auto const& server=routing.servers[index];
            if (server.ipv6) return corosio::endpoint(corosio::ipv6_address(server.address),server.port);
            corosio::ipv4_address::bytes_type bytes{};
            std::copy_n(server.address.begin(),4,bytes.begin());
            return corosio::endpoint(corosio::ipv4_address(bytes),server.port);
        }
    };
}
