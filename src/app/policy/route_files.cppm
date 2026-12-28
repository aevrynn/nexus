export module policy.route_files;
import std;
import config;
import rules;
export import rules.rule_input;

export namespace route_config {
    auto set_working_directory(std::filesystem::path directory) -> void;
    auto restore_working_directory(std::optional<std::filesystem::path> directory) -> void;
    [[nodiscard]] auto working_directory() -> std::optional<std::filesystem::path>;

    [[nodiscard]] auto verify_remote_ruleset_sha256(config::BlockRules const& spec, std::string_view body)
        -> std::expected<void, std::string>;

    class RuleFileInput {
        std::filesystem::path config_path_;
        // Local files stay owned inline. A remote body can outlive the
        // configuration generation that originally fetched it.
        struct RemoteFile {
            std::shared_ptr<std::string const> body;
            // Only structural validation is shared. Direction, predicate
            // restrictions, pins and aggregate budgets belong to each use.
            std::shared_ptr<rules::MmapMatcher const> nxmm;
        };
        using File = std::variant<std::string, RemoteFile>;
        std::map<std::string,File,std::less<>> files_;
        std::map<std::string,std::shared_ptr<rules::MmapMatcher const>,std::less<>> mmaps_;
        std::map<std::filesystem::path,std::shared_ptr<rules::MmapMatcher const>> sidecars_;
        bool allow_unfetched_remote_=false;
    public:
        explicit RuleFileInput(std::string_view config_path,bool allow_unfetched_remote=false)
            : config_path_(config_path),allow_unfetched_remote_(allow_unfetched_remote) {}
        auto seed(std::string key,std::string content) -> void {
            seed_shared(std::move(key),std::make_shared<std::string const>(std::move(content)));
        }
        auto seed_shared(std::string key,std::shared_ptr<std::string const> content) -> void {
            if (!content) content=std::make_shared<std::string const>();
            files_.insert_or_assign(std::move(key),RemoteFile{std::move(content),{}});
        }
        [[nodiscard]] auto allows_unfetched_remote() const noexcept -> bool { return allow_unfetched_remote_; }
        [[nodiscard]] auto read(std::string const& path) -> std::expected<std::string_view,std::string>;
        [[nodiscard]] auto open_remote_nxmm(std::string const& url,
            std::size_t max_bytes = rules::max_input_bytes) -> std::expected<std::shared_ptr<rules::MmapMatcher const>,std::string>;
        [[nodiscard]] auto map_srs(std::string_view data, bool match_source, config::StateOptions const& state)
            -> std::shared_ptr<rules::MmapMatcher const>;
        [[nodiscard]] auto open_mapped(std::string const& path,
            std::size_t max_bytes = rules::max_input_bytes) -> std::expected<std::shared_ptr<rules::MmapMatcher const>,std::string>;
    };

    [[nodiscard]] auto load_dns_rules(config::DnsRouting&, RuleFileInput&,
        std::optional<config::StateOptions> const& state = {}) -> std::expected<void,std::string>;

    struct RouteFiles {
        std::vector<rules::ProgramRule> ordered;
        std::vector<std::pair<std::string, std::vector<std::string>>> tun_cidrs;
    };

    [[nodiscard]] auto rule_input_format(config::RuleFormat format) noexcept -> rules::InputFormat;

    struct ProjectedRoutes {
        std::vector<rules::ProgramRule> ordered;
        std::shared_ptr<rules::OutboundDistribution const> distribution;
        std::size_t default_outbound;
    };

    [[nodiscard]] auto resolve_global(config::Config const&, std::string_view preferred = {})
        -> std::pair<std::size_t, std::string>;
    auto project_routes(config::Config const&,std::vector<rules::ProgramRule> ordered) -> ProjectedRoutes;
    auto outbound_names(config::Config const&) -> std::vector<std::string>;
    auto load_route_files(config::Config const&,RuleFileInput&) -> std::expected<RouteFiles,std::string>;
    auto load_route_files(config::Config const&,std::string_view config_path,bool allow_unfetched_remote=false) -> std::expected<RouteFiles,std::string>;
    auto apply_tun_route_sets(config::TunInbound&,RouteFiles const&) -> std::expected<void,std::string>;
}
