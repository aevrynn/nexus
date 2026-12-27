export module platform.nftables;
import std;
import platform.socket_options;

export namespace platform::nftables {
    struct Prefix {
        std::uint8_t family=0, length=0;
        std::array<std::uint8_t,16> address{};
    };
    struct UidRange {
        std::uint32_t min=0, max=0;
    };
    struct Redirect {
        std::uint16_t port=0;
        bool ipv4=false, ipv6=false, intercept_dns=false, intercept_udp_dns=false, exclude_mptcp=false;
        std::uint32_t socket_mark=0;
        std::optional<RoutingMarkFilter> include_mark, exclude_mark;
        std::span<Prefix const> excludes, protected_destinations, local_destinations, includes{};
        std::uint32_t input_mark=0, output_mark=0, reset_mark=0, tproxy_mark=0;
        std::uint16_t tproxy_port=0;
        std::span<UidRange const> include_uids{}, exclude_uids{};
        std::span<std::array<char,16> const> include_interfaces{}, exclude_interfaces{};
        std::span<std::array<std::uint8_t,6> const> include_macs{}, exclude_macs{};
        std::uint32_t socket_mark_mask=0xffffffffU, input_mark_mask=0xffffffffU, output_mark_mask=0xffffffffU,
            reset_mark_mask=0xffffffffU, tproxy_mark_mask=0xffffffffU;
        bool fib_local=false;
    };
    struct Transaction {
        std::vector<std::uint8_t> bytes;
        std::uint32_t end=0;
    };
    struct StagedPlan {
        std::vector<Transaction> setup;
        Transaction commit;
        std::vector<std::string> chain_names, set_names;
    };
    using Clock=std::chrono::steady_clock;
    [[nodiscard]] auto encode(std::string_view table,Redirect const*,std::uint32_t first,bool replace_existing=false)
        -> std::expected<Transaction,std::error_code>;
    [[nodiscard]] auto encode_staged(std::string_view table,Redirect const&,std::uint32_t first,
        std::uint32_t generation,std::span<std::string const> old_chains,std::span<std::string const> old_sets,
        bool replace_existing,bool had_tproxy=false) -> std::expected<StagedPlan,std::error_code>;
    [[nodiscard]] auto encode_cleanup_staged(std::string_view table,std::span<std::string const> chains,
        std::span<std::string const> sets,std::uint32_t first) -> std::expected<Transaction,std::error_code>;
    class Table {
        int socket_=-1;
        std::string name_;
        std::uint32_t sequence_=1, gen_=0;
        bool owned_=false, had_tproxy_=false, dirty_=false;
        std::vector<std::string> active_chains_, active_sets_;
        struct ExchangeResult { std::error_code error; bool rejected=false; std::uint32_t rejected_seq=0; };
        static auto encode_fib_probe(std::string_view,std::uint32_t) -> Transaction;
        auto close_socket() noexcept -> void;
        auto exchange(Transaction const&,Clock::time_point) -> ExchangeResult;
    public:
        [[nodiscard]] static auto probe_local_fib(Clock::time_point) -> std::expected<bool,std::error_code>;
        Table()=default;
        Table(Table const&)=delete;
        auto operator=(Table const&) -> Table& = delete;
        ~Table();
        [[nodiscard]] auto dirty() const noexcept -> bool { return dirty_; }
        [[nodiscard]] auto start(Redirect const&,Clock::time_point) -> std::error_code;
        [[nodiscard]] auto replace(Redirect const&,Clock::time_point) -> std::error_code;
        [[nodiscard]] auto stop(Clock::time_point) -> std::error_code;
    };
}
