export module plugin.tailscale.snapshot;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;
import plugin.tailscale.control;
import plugin.tailscale.control_messages;

export namespace tailscale::snapshot {
    namespace cm=control_messages;
    enum class Error { inactive, stale, requires_full, duplicate, capacity, invalid };
    struct Peer {
        std::int64_t id=0,home_derp=0;
        control::NodePublic key;
        inplace_vector<cm::Prefix,cm::max_prefixes> addresses,allowed_ips;
        inplace_vector<cm::Endpoint,cm::max_endpoints> endpoints;
        bool machine_authorized=false,expired=false;
        std::uint8_t capability=0;
        std::optional<std::chrono::sys_seconds> not_after;
        std::optional<cm::DiscoKey> discovery;
        std::string dns_name;
        std::vector<std::string> cert_domains;

        [[nodiscard]] auto offers_exit_node() const noexcept -> bool {
            return std::ranges::any_of(allowed_ips, [](cm::Prefix const& p) {
                return (p.family == 4 || p.family == 6) && p.bits == 0;
            });
        }
    };
    struct Scratch {
        inplace_vector<MapIdentity,cm::max_peers> live,incoming;
        std::array<MapProjection,cm::max_peers> plan;
    };
    // Non-installable peer projection. No JsonField or borrowed Map frame survives.
    // Caller must separately validate policy, TKA, identity and routes before use.
    class Snapshot {
        MapEpoch epoch_{};
        inplace_vector<Peer,cm::max_peers> peers_;
        std::optional<Peer> self_;
        static auto decode_name(JsonText field) -> std::string {
            if (field.size<2 || field.data[0]!='"') return {};
            std::string_view s(field.data+1,field.size-2);
            while (!s.empty() && s.back()=='.') s.remove_suffix(1);
            std::string out(s);
            for (auto& c:out) if (c>='A' && c<='Z') c=static_cast<char>(c-'A'+'a');
            return out;
        }
        static auto decode_cert_domains(JsonText field) -> std::vector<std::string> {
            std::vector<std::string> out;
            if (!field.size || field.data[0]!='[') return out;
            // The module already checked list bounds and rejected escapes.
            auto s=std::string_view(field.data,field.size);
            for (auto pos=s.find('"');pos!=s.npos;pos=s.find('"',pos)) {
                auto end=s.find('"',pos+1);
                if (end==s.npos) break;
                auto name=decode_name({s.data()+pos,end-pos+1});
                if (!name.empty() && std::ranges::find(out,name)==out.end()) out.push_back(std::move(name));
                pos=end+1;
            }
            return out;
        }
        static auto own(cm::PeerCandidate const& p) -> Peer {
            auto const& f=p.fields;
            Peer peer{.id=f.id,.home_derp=f.home,.key=*control::NodePublic::from_bytes(f.key),
                .machine_authorized=bool(f.authorized),.expired=bool(f.expired),.capability=f.capability,
                .dns_name=decode_name(f.name),.cert_domains=decode_cert_domains(f.certs)};
            if (f.has_discovery) peer.discovery=std::to_array(f.discovery);
            if (p.has_expiry) peer.not_after=std::chrono::sys_seconds(std::chrono::seconds(p.expiry_seconds));
            for (std::size_t i=0;i<p.address_count;++i) peer.addresses.push_back(std::bit_cast<cm::Prefix>(p.addresses[i]));
            if (f.allowed.size && f.allowed.data[0]=='[') {
                for (std::size_t i=0;i<p.allowed_count;++i) peer.allowed_ips.push_back(std::bit_cast<cm::Prefix>(p.allowed[i]));
            } else peer.allowed_ips=peer.addresses;
            for (std::size_t i=0;i<p.endpoint_count;++i) peer.endpoints.push_back(std::bit_cast<cm::Endpoint>(p.endpoints[i]));
            return peer;
        }
    public:
        Snapshot()=default;
        Snapshot(Snapshot const&)=delete;
        auto operator=(Snapshot const&) -> Snapshot& = delete;
        // Begin invalidates the old stream immediately; its frames can no
        // longer mutate the state. An empty initial peer set must be explicit.
        auto begin(cm::DecodeOrigin origin) noexcept -> std::expected<void,Error> {

            auto status=::tailscale::wire::map_begin(&epoch_,origin.connection_generation,origin.stream_generation,origin.local_node.view().data());
            if (status) return std::unexpected(status==wire_stale ? Error::stale : Error::invalid);
            peers_.clear();self_.reset();return {};
        }
        auto stop() noexcept -> void { peers_.clear();self_.reset();epoch_.active=0; }
        // frame is the strictly increasing local receive ordinal assigned by
        // the single Map reader, not the optional server Seq checkpoint.
        // The first non-keepalive response must contain the decoded local node;
        // an empty or omitted Peers field initializes an empty projection.
        auto apply(cm::MapView const& view,std::uint64_t frame,Scratch& scratch) -> std::expected<void,Error> {

            auto epoch=epoch_;
            MapUpdate update{view.origin.connection_generation,view.origin.stream_generation,frame,
                view.origin.local_node.view().data(),view.self ? view.self->fields.key : nullptr,
                view.self ? view.self->fields.id : 0,view.peers.size(),view.changed.size(),view.removed.size(),
                static_cast<std::uint8_t>(view.mode),view.keep_alive};
            auto incoming=view.mode==cm::MapMode::full ? view.peers : view.changed;
            if (incoming.size()>scratch.incoming.capacity()) return std::unexpected(Error::capacity);
            if (view.mode==cm::MapMode::delta)
                for (auto const& p:peers_) scratch.live.push_back({p.id,p.key.view().data()});
            for (auto const& p:incoming) scratch.incoming.push_back({p.fields.id,p.fields.key});
            std::size_t n=0;
            auto status=::tailscale::wire::project(&epoch,&update,scratch.live.data(),scratch.live.size(),scratch.incoming.data(),
                                        view.removed.data(),scratch.plan.data(),scratch.plan.size(),&n);
            scratch.live.clear();
            scratch.incoming.clear();
            switch (status) {
            case wire_duplicate: return std::unexpected(Error::duplicate);
            case wire_capacity: return std::unexpected(Error::capacity);
            case 0: break;
            case wire_inactive: return std::unexpected(Error::inactive);
            case wire_stale: return std::unexpected(Error::stale);
            case wire_requires_full: return std::unexpected(Error::requires_full);
            default: return std::unexpected(Error::invalid);
            }
            if (view.mode!=cm::MapMode::unchanged) {
                if (n>peers_.capacity()) return std::unexpected(Error::capacity);
                for (std::size_t i=0;i<n;++i) {
                    auto [index,fresh]=scratch.plan[i];
                    if (fresh ? index>=incoming.size() : (index<i || index>=peers_.size()))
                        return std::unexpected(Error::invalid);
                }
                for (std::size_t i=0;i<n;++i) {
                    auto [index,fresh]=scratch.plan[i];
                    if (!fresh) {
                        if (i!=index) peers_[i]=std::move(peers_[index]);
                    } else if (i<peers_.size()) peers_[i]=own(incoming[index]);
                    else peers_.push_back(own(incoming[index]));
                }
                while (peers_.size()>n) peers_.pop_back();
            }
            if (view.self) self_=own(*view.self);
            epoch_=epoch;return {};
        }
        auto peers() const noexcept -> std::span<Peer const> {return {peers_.data(),peers_.size()};}
        auto self() const noexcept -> Peer const* {return self_ ? &*self_ : nullptr;}
        auto ready() const noexcept -> bool {return epoch_.active && epoch_.self_id;}
    };
}
