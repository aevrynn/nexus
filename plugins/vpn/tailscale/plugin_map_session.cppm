export module plugin.tailscale.map_session;
import std;
import plugin.tailscale.services;
import plugin.tailscale.control_messages;
import plugin.tailscale.control_http;
import plugin.tailscale.snapshot;
import plugin.tailscale.packet_filter;
import plugin.tailscale.magic_dns;
import plugin.tailscale.derp_selector;

export namespace tailscale::map_session {
    namespace cm=control_messages;
    namespace ch=control_http;
    namespace sn=snapshot;
    namespace pf=packet_filter;
    namespace md=magic_dns;
    namespace ds=derp_selector;
    enum class Error { state,frame,parse,snapshot,policy,exhausted };
    struct Result {std::size_t consumed=0;std::optional<Error> error;};

    // Non-installable Map projection. `ready` only means an initial peer view
    // and explicit rule update were received. It does not establish identity,
    // TKA, routing, stateful filtering, or authorize any network operation.
    // Views are valid only until the next feed, EOF, stop, or destruction.
    // No operation or view can be used concurrently with an update.
    class State {
        sn::Snapshot snapshot_;
        pf::Filter filter_;
        std::optional<ds::DerpMap> derp_map_;
        std::optional<md::DnsConfig> dns_;
        std::vector<std::string> cert_domains_;
        std::uint64_t revision_=0,last_non_dns_=0;
        friend class Session;
        auto rebuild_cert_domains() -> void {
            cert_domains_.clear();
            auto add = [&](std::string const& d) {
                if (!d.empty() && std::ranges::find(cert_domains_, d) == cert_domains_.end())
                    cert_domains_.push_back(d);
            };
            if (dns_) for (auto const& d : dns_->cert_domains) add(d);
            if (auto const* s = snapshot_.self()) for (auto const& d : s->cert_domains) add(d);
        }
        auto begin(cm::DecodeOrigin const& origin) noexcept -> bool {
            if(!snapshot_.begin(origin))return false;
            filter_.clear();derp_map_.reset();dns_.reset();cert_domains_.clear();revision_=last_non_dns_=0;return true;
        }
        auto revoke() noexcept -> void {snapshot_.stop();filter_.clear();derp_map_.reset();dns_.reset();cert_domains_.clear();revision_=last_non_dns_=0;}
    public:
        State()=default;
        State(State const&)=delete;
        auto operator=(State const&) -> State& = delete;
        auto ready() const noexcept -> bool {return snapshot_.ready() && filter_.received();}
        auto peers() const noexcept -> std::span<sn::Peer const> {return ready() ? snapshot_.peers() : std::span<sn::Peer const>{};}
        auto self() const noexcept -> sn::Peer const* {return ready() ? snapshot_.self() : nullptr;}
        auto revision() const noexcept -> std::uint64_t {return ready() ? revision_ : 0;}
        // One feed can commit several frames before the sink sees the new state.
        auto dns_only_since(std::uint64_t installed) const noexcept -> bool {
            return installed && installed >= last_non_dns_ && installed < revision();
        }
        auto derp_map() const noexcept -> ds::DerpMap const* {
            return ready() && derp_map_ ? &*derp_map_ : nullptr;
        }
        auto sync_derp_selector(ds::DerpMapSelector& selector) const -> bool {
            if (!ready() || !derp_map_) { selector.clear(); return false; }
            std::uint16_t home = 0;
            if (auto const* s = self(); s && s->home_derp > 0 && s->home_derp <= 65535)
                home = static_cast<std::uint16_t>(s->home_derp);
            return selector.apply_map(*derp_map_, home);
        }
        auto cert_domains() const noexcept -> std::span<std::string const> {
            return ready() ? std::span<std::string const>(cert_domains_) : std::span<std::string const>{};
        }
        auto dns_config() const noexcept -> md::DnsConfig const* {
            return ready() && dns_ ? &*dns_ : nullptr;
        }
        auto sync_magic_dns(md::Resolver& resolver) const -> void {
            if (!ready()) { resolver.clear(); return; }
            md::DnsConfig cfg = dns_.value_or(md::DnsConfig{});
            (void)resolver.update(std::move(cfg), peers(), self());
        }
        auto matches(pf::Address const& source, pf::Address const& target, std::uint8_t protocol,
                     std::uint16_t port) const noexcept -> bool {
            return ready() && filter_.matches(source, target, protocol, port);
        }
        auto policy_chunks() const noexcept -> std::span<pf::Chunk const> {return ready() ? filter_.chunks() : std::span<pf::Chunk const>{};}
        auto allows_relay_target(sn::Peer const& peer, sn::Peer const& local) const noexcept -> bool {
            if (!ready() || peer.capability<121) return false;
            auto host=[](auto const& address){return address.bits==(address.family==4 ? 32 : 128);};
            for (auto const& source:peer.addresses) if (host(source))
                for (auto const& destination:local.addresses) if (host(destination) && source.family==destination.family)
                    return filter_.allows_relay_target({source.address,source.family},{destination.address,destination.family});
            return false;
        }
    };

    // One owner per Map stream, serialized on one executor. The frame backing
    // storage, candidate, state and scratch must outlive the Session destructor,
    // even after stop/eof/error; they are exclusive while active. Feed input
    // must not overlap frame storage. Feed before consuming H2 stream data;
    // on error do not consume the failing chunk and cancel/reset and drain.
    // Reset/release may reclaim discarded bytes as connection-level credit.
    class Session {
        cm::DecodeOrigin origin_;
        ch::MapFrameDecoder decoder_;
        cm::MapCandidate& candidate_;
        State& state_;
        sn::Scratch& scratch_;
        std::uint64_t ordinal_=0;
        bool active_=false;
        static auto value(cm::JsonField field) noexcept -> std::optional<std::string_view> {
            return field.presence==cm::Presence::value ? std::optional(field.json) : std::nullopt;
        }
        auto fail(Error error,std::size_t consumed) noexcept -> Result {
            decoder_.close();candidate_.clear();state_.revoke();active_=false;return {consumed,error};
        }
    public:
        Session(cm::DecodeOrigin origin,std::span<std::uint8_t> frame,cm::MapCandidate& candidate,State& state,sn::Scratch& scratch) noexcept
          :origin_(origin),decoder_(frame),candidate_(candidate),state_(state),scratch_(scratch) {
            active_=state_.begin(origin_);if(active_) {candidate_.clear();}
        }
        Session(Session const&)=delete;
        auto operator=(Session const&) -> Session& = delete;
        ~Session() {stop();}
        auto stop() noexcept -> void {if(active_) {decoder_.close();candidate_.clear();state_.revoke();active_=false;}}
        auto active() const noexcept -> bool {return active_;}
        auto ordinal() const noexcept -> std::uint64_t {return ordinal_;}
        auto feed(std::span<std::uint8_t const> bytes) noexcept -> Result {
            if(!active_)return {0,Error::state};std::size_t total=0;
            while(!bytes.empty()) {
                auto part=decoder_.feed(bytes);total+=part.consumed;bytes=bytes.subspan(part.consumed);
                if(part.error)return fail(Error::frame,total);
                if(part.ready) {
                    try {
                        auto payload=decoder_.payload();cm::FilterFields fields;
                        if(!payload || !cm::parse_map_projection(*payload,origin_,candidate_,fields))return fail(Error::parse,total);
                        auto view=candidate_.view();if(!view || ordinal_==std::numeric_limits<std::uint64_t>::max())return fail(Error::exhausted,total);
                        auto applied=state_.snapshot_.apply(*view,++ordinal_,scratch_);
                        if(!applied)return fail(Error::snapshot,total);
                        if(!state_.filter_.update(value(fields.legacy),value(fields.named)))return fail(Error::policy,total);
                        if(view->derp_map.presence==cm::Presence::value) {
                            if (!state_.derp_map_) state_.derp_map_.emplace();
                            auto applied_map = ds::apply_derp_map_delta(*state_.derp_map_, view->derp_map);
                            if(!applied_map)return fail(Error::parse,total);
                        }
                        if(!md::apply_dns_delta(state_.dns_,view->dns_config,view->domain))return fail(Error::parse,total);
                        if (view->self || view->dns_config.presence!=cm::Presence::missing ||
                            view->domain.presence!=cm::Presence::missing) state_.rebuild_cert_domains();
                        if (!view->keep_alive) {
                            state_.revision_=ordinal_;
                            if (!view->dns_only) state_.last_non_dns_=ordinal_;
                        }
                        candidate_.clear();if(!decoder_.consume())return fail(Error::frame,total);
                    } catch (...) {
                        // Allocating owned names or cert domains must never
                        // publish a partially compacted peer projection.
                        return fail(Error::exhausted,total);
                    }
                } else if(!part.consumed)return fail(Error::frame,total);
            }
            return {total,{}};
        }
        // EOF, including a clean frame boundary, revokes the entire stream.
        auto eof() noexcept -> std::expected<void,Error> {
            if(!active_)return std::unexpected(Error::state);
            auto ok=decoder_.eof();candidate_.clear();state_.revoke();active_=false;
            if(!ok)return std::unexpected(Error::frame);return {};
        }
    };
}
