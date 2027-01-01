export module net.udp_runtime.shared_cache;
import std;
import relay;
export import dns.shared_cache;
export import net.udp_runtime.inbounds;

export namespace relay::udp_runtime {
    // Executor-local membership in a configuration generation.
    // Group and reader outlive every query, including cancellation.
    class GroupCacheSetup {
        dns_shared::GroupSnapshot* group_=nullptr;
        std::size_t group_index_=0,reader_index_=0;
        std::optional<dns_shared::GroupBinding> cache_;
        std::optional<dns_shared::GroupSnapshot::Reader> reader_;
    public:
        using Lookup=net::udp_flow::detail::UdpCachedLookup<dns_shared::GroupBinding>;
        [[nodiscard]] auto active() const noexcept -> bool { return cache_.has_value(); }
        [[nodiscard]] auto configured() const noexcept -> bool { return group_!=nullptr; }
        [[nodiscard]] auto bind(dns_shared::GroupSnapshot& owner,std::size_t group,std::size_t reader) -> bool {
            if (active() || !owner.supports_binding(group,reader,1)) return false;
            group_=&owner; group_index_=group; reader_index_=reader;
            return true;
        }
        [[nodiscard]] auto start(udp_io::io_context&,DnsRouting const&) -> std::error_code {
            if (!group_ || !group_->supports_binding(group_index_,reader_index_,1))
                return std::make_error_code(std::errc::invalid_argument);
            cache_.emplace(*group_,group_index_);
            reader_.emplace(group_->reader(reader_index_));
            return {};
        }
        [[nodiscard]] auto cache() noexcept -> Lookup::Cache& { return *cache_; }
        [[nodiscard]] auto reader() noexcept -> Lookup::Reader* { return &*reader_; }
        [[nodiscard]] auto extra() noexcept -> Lookup::Extra { return {}; }
        auto stop_begin() noexcept -> void {}
        [[nodiscard]] auto drained() const noexcept -> bool { return true; }
        auto stop_end() noexcept -> void { reader_.reset(); cache_.reset(); }
    };
}
