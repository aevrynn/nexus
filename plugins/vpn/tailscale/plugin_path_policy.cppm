export module plugin.tailscale.path_policy;
import std;
export import plugin.tailscale.types;

export namespace tailscale::wire {
    inline auto exit_name(const char *dns, std::size_t n, const char *want, std::size_t len) noexcept -> int {
        if (!dns || !n || !want || !len) return 0;
        while (len && want[len-1]=='.') --len;
        if (!len || len>n || (len<n && dns[len]!='.')) return 0;
        for (std::size_t i=0;i<len;i++) {
            if (len<n && dns[i]=='.') return 0;
            if (ascii_fold(static_cast<unsigned char>(dns[i]))!=ascii_fold(static_cast<unsigned char>(want[i]))) return 0;
        }
        return 1;
    }
    inline auto peer_usable(int authorized, int expired, int has_expiry, std::int64_t expiry, std::int64_t now) noexcept -> int {
        return authorized && !expired && (!has_expiry || now<expiry);
    }

    inline auto map_begin(MapEpoch *e, std::uint64_t connection, std::uint64_t stream, const std::uint8_t *node) noexcept -> int {
        static constexpr std::array<std::uint8_t,32> empty{};
        if (!e || e->active || !connection || !stream || !node || !std::memcmp(node,empty.data(),32)) return wire_invalid;
        if (connection<e->connection || (connection==e->connection && stream<=e->stream)) return wire_stale;
        e->connection=connection; e->stream=stream; e->frame=0; e->self_id=0; e->active=1;
        std::memmove(e->node,node,32);
        return 0;
    }
    inline auto map_advance(MapEpoch *e, const MapUpdate *v) noexcept -> int {
        if (!e || !e->active) return wire_inactive;
        if (!v || !v->node) return wire_invalid;
        if (v->connection!=e->connection || v->stream!=e->stream || v->frame<=e->frame ||
            std::memcmp(v->node,e->node,32)) return wire_stale;
        int diff=v->changed || v->removed;
        if (v->keep_alive && (v->self || v->mode!=wire_unchanged || v->peers || diff)) return wire_invalid;
        if (!e->self_id && !v->keep_alive &&
            (!v->self || v->self_id<=0 || std::memcmp(v->self,e->node,32) || v->mode==wire_delta)) return wire_requires_full;
        if (e->self_id && v->self && (v->self_id!=e->self_id || std::memcmp(v->self,e->node,32))) return wire_invalid;
        switch (v->mode) {
        case wire_unchanged: if (v->peers || diff) return wire_invalid; break;
        case wire_full: if (!v->peers || diff) return wire_invalid; break;
        case wire_delta: if (v->peers || !diff) return wire_invalid; break;
        default: return wire_invalid;
        }
        if (v->self) e->self_id=v->self_id;
        e->frame=v->frame;
        return 0;
    }

    inline auto select_exit(const ExitSelector *sel, const ExitCandidate *peer, std::int64_t *id) noexcept -> int {
        if (!sel || !peer || !id) return -1;
        if (!peer->usable || !peer->offers_exit || peer->id<=0) return 0;
        if (sel->key) {
            if (!peer->key || std::memcmp(sel->key,peer->key,32)) return 0;
        } else if (!(sel->address && (sel->family==4 || sel->family==6) && peer->address_match) &&
                   !exit_name(peer->name,peer->name_len,sel->name,sel->name_len)) return 0;
        if (*id && *id!=peer->id) { *id=0; return -1; }
        *id=peer->id;
        return 0;
    }
    inline auto peer_path(int direct, int force_relay, std::int64_t home, std::uint16_t region) noexcept -> int {
        if (direct && !force_relay) return wire_path_direct;
        return region && home==region ? wire_path_relay : 0;
    }
    inline auto route(int local_family, int is_default, int host, int accept_routes, int selected, int named) noexcept -> int {
        if (!local_family) return wire_route_skip;
        if (is_default) return (selected ? wire_route_default : 0) | (named ? wire_route_explicit : 0);
        return host || accept_routes ? wire_route_peer : wire_route_skip;
    }

    inline auto host_prefix(const RoutePrefix *p) noexcept -> int {
        return (p->family==4 && p->bits==32) || (p->family==6 && p->bits==128);
    }
    inline auto canonical_prefix(const RoutePrefix *p) noexcept -> int {
        if (p->family==4 ? p->bits>32 : p->family!=6 || p->bits>128) return 0;
        std::size_t n=p->bits/8;
        unsigned rem=p->bits%8;
        if (rem && (p->address[n++] & (255u>>rem))) return 0;
        for (;n<16;n++) if (p->address[n]) return 0;
        return 1;
    }
    inline auto covers_any(const RoutePrefix *p, const RoutePrefix *hosts, std::size_t count) noexcept -> int {
        std::size_t n=p->bits/8;
        unsigned rem=p->bits%8;
        for (std::size_t i=0;i<count;i++) {
            if (hosts[i].family!=p->family || std::memcmp(p->address,hosts[i].address,n)) continue;
            if (!rem || !((p->address[n]^hosts[i].address[n])>>(8-rem))) return 1;
        }
        return 0;
    }
    inline auto has_address(const RoutePeer *p, std::uint8_t family, const std::uint8_t *ip) noexcept -> int {
        if (!ip) return 0;
        for (std::size_t i=0;i<p->address_count;i++) {
            const RoutePrefix *a=p->addresses+i;
            if (a->family==family && host_prefix(a) && !std::memcmp(a->address,ip,16)) return 1;
        }
        return 0;
    }
    inline auto resolve_exit(const ExitSelector *sel, const RoutePeer *peers, std::size_t n) noexcept -> std::int64_t {
        if (!sel) return 0;
        std::int64_t id=0;
        for (std::size_t i=0;i<n;i++) {
            ExitCandidate c=peers[i].peer;
            if (!c.usable || !c.offers_exit) continue;
            c.address_match=static_cast<std::uint8_t>(has_address(peers+i,sel->family,sel->address));
            if (select_exit(sel,&c,&id)) return 0;
        }
        return id;
    }
    inline auto insert_route(RouteOutput *out, RoutePrefix prefix) noexcept -> int {
        for (std::size_t i=0;i<out->count;i++) {
            const RoutePrefix *p=out->tun+i;
            if (prefix.family==p->family && prefix.bits==p->bits && !std::memcmp(prefix.address,p->address,16))
                return wire_conflict;
        }
        if (out->count>=out->capacity) return wire_capacity;
        out->tun[out->count++]=prefix;
        return 0;
    }
    inline auto route_prefix(const RouteNetworkInput *net, const RoutePrefix *prefix, RouteOutput *out) noexcept -> int {
        if (prefix->bits) {
            if (covers_any(prefix,net->local,net->local_count) || covers_any(prefix,net->underlay,net->underlay_count))
                return wire_conflict;
            return insert_route(out,*prefix);
        }
        /* Only the global exit owns TUN routes. Named exits may share /0
         * in their own WireGuard tables without changing the global default. */
        RoutePrefix half=*prefix;
        half.bits=1;
        int result=insert_route(out,half);
        if (result) return result;
        half.address[0]=128;
        return insert_route(out,half);
    }
    inline auto plan_routes(const RouteNetworkInput *net, RoutePeer *peers, std::size_t n, RouteOutput *out) noexcept -> int {
        if (!net || !out || (n && !peers) || (out->capacity && !out->tun) ||
            (net->view_count && (!out->views || !net->views)) || !net->local_count || !net->local ||
            net->mtu<68 || net->local_count>16 || net->mandatory_count>net->underlay_count ||
            (net->underlay_count && !net->underlay) || (net->advertised_count && !net->advertised))
            return wire_invalid;
        out->count=out->lan_count=0;
        int ipv4=0,ipv6=0;
        for (std::size_t i=0;i<net->local_count;i++) {
            const RoutePrefix *a=net->local+i;
            if (!host_prefix(a) || !canonical_prefix(a) || covers_any(a,net->underlay,net->mandatory_count))
                return wire_invalid;
            if (net->underlay_count>net->mandatory_count &&
                covers_any(a,net->underlay+net->mandatory_count,net->underlay_count-net->mandatory_count))
                return wire_conflict;
            if (a->family==4) ipv4=1; else ipv6=1;
        }
        if (ipv6 && net->mtu<1280) return wire_invalid;
        for (std::size_t i=0;i<net->advertised_count;i++)
            if (!canonical_prefix(net->advertised+i)) return wire_invalid;
        for (std::size_t i=0;i<n;i++) {
            RoutePeer *p=peers+i;
            if ((p->address_count && !p->addresses) || (p->allowed_count && (!p->allowed || !p->actions)))
                return wire_invalid;
            p->peer.offers_exit=0;
            p->path=0;
            if (p->allowed_count) std::memset(p->actions,0,p->allowed_count);
            if (!p->peer.usable) continue;
            for (std::size_t j=0;j<p->allowed_count;j++) {
                const RoutePrefix *a=p->allowed+j;
                if (!a->bits && canonical_prefix(a)) { p->peer.offers_exit=1; break; }
            }
            p->path=static_cast<std::uint8_t>(peer_path(p->direct,net->force_relay,p->home,net->region));
            if (!p->path && p->peer_relay && !net->force_relay) p->path=wire_path_relay;
        }
        std::int64_t primary=resolve_exit(net->primary,peers,n);
        if (net->primary && !primary) return wire_no_exit;
        out->selected=0;
        for (std::size_t i=0;i<net->view_count;i++) out->views[i]=resolve_exit(net->views+i,peers,n);
        int has_exit=0;
        for (std::size_t i=0;i<n;i++) {
            RoutePeer *p=peers+i;
            std::int64_t id=p->peer.id;
            int named=0,explicit_exit=0;
            if (p->peer.offers_exit && id>0)
                for (std::size_t j=0;j<net->view_count;j++) if (out->views[j]==id) { named=1; break; }
            if (p->path) for (std::size_t j=0;j<p->allowed_count;j++) {
                const RoutePrefix *a=p->allowed+j;
                if (!canonical_prefix(a)) return wire_invalid;
                int local=a->family==4 ? ipv4 : ipv6;
                int host=host_prefix(a) && has_address(p,a->family,a->address);
                int action=route(local,!a->bits,host,net->accept_routes,primary && id==primary,named);
                p->actions[j]=static_cast<std::uint8_t>(action);
                if (action & (wire_route_peer|wire_route_default)) {
                    int err=route_prefix(net,a,out);
                    if (err) return err;
                }
                if (action & wire_route_default) out->selected=id;
                if (action & wire_route_explicit) explicit_exit=1;
            }
            if (named && !explicit_exit)
                for (std::size_t j=0;j<net->view_count;j++) if (out->views[j]==id) out->views[j]=0;
            has_exit|=explicit_exit;
        }
        if (net->primary && !out->selected) return wire_no_exit;
        if (net->allow_lan && (has_exit || out->selected)) {
            static const RoutePrefix lan[]={{{10},4,8},{{172,16},4,12},{{192,168},4,16},
                {{169,254},4,16},{{0xfc},6,7},{{0xfe,0x80},6,10}};
            for (std::size_t i=0;i<std::size(lan);i++)
                if (lan[i].family==4 ? ipv4 : ipv6) out->lan[out->lan_count++]=lan[i];
        }
        return 0;
    }

    /* The device keeps the original peer handles. A direct address discovered
     * for a managed peer may change without replacing its authenticated session. */
    inline auto binding_valid(const RouteBinding *p) noexcept -> int {
        return p->peer.id>0 && p->peer.key && p->prefixes && p->count && p->count<=std::size_t(-1)/18 &&
            (p->address ? (p->family==4 || p->family==6) && p->port : !p->family && !p->port);
    }
    inline auto binding_action(const RouteBinding *a, const RouteBinding *b) noexcept -> std::uint8_t {
        if (std::memcmp(a->peer.key,b->peer.key,32) || a->managed!=b->managed || a->primary!=b->primary ||
            a->exit4!=b->exit4 || a->exit6!=b->exit6 || a->count!=b->count ||
            std::memcmp(a->prefixes,b->prefixes,18*a->count)) return wire_erase;
        if (a->family==b->family && a->port==b->port &&
            (!a->address || !std::memcmp(a->address,b->address,16))) return wire_keep;
        return a->managed ? wire_repath : wire_erase;
    }
    /* Zero denotes an empty slot. Collisions always compare the entire ID. */
    inline auto binding_slot(const Reconcile *r, std::int64_t id) noexcept -> std::size_t {
        std::uint64_t hash=static_cast<std::uint64_t>(id)*0x9e3779b97f4a7c15ull;
        std::size_t slot=static_cast<std::size_t>(hash^(hash>>32))%r->slots;
        while (r->index[slot] && r->desired[r->index[slot]-1].peer.id!=id)
            if (++slot==r->slots) slot=0;
        return slot;
    }
    inline auto reconcile(const Reconcile *r) noexcept -> int {
        if (!r || (r->live_count && (!r->live || !r->changes)) ||
            (r->desired_count && (!r->desired || !r->index)) ||
            (r->view_count && !r->views) || r->slots>std::size_t(-1)/sizeof(std::size_t)) return wire_invalid;
        if (r->desired_count>r->slots/2) return wire_capacity;
        if (r->desired_count) std::memset(r->index,0,r->slots*sizeof(std::size_t));
        for (std::size_t i=0;i<r->desired_count;i++) {
            const RouteBinding *b=r->desired+i;
            if (!binding_valid(b)) return wire_invalid;
            std::size_t slot=binding_slot(r,b->peer.id);
            if (r->index[slot]) return wire_duplicate;
            r->index[slot]=i+1;
        }
        for (std::size_t i=0;i<r->live_count;i++) {
            const RouteBinding *b=r->live+i;
            if (!binding_valid(b)) return wire_invalid;
            std::size_t pos=r->desired_count ? r->index[binding_slot(r,b->peer.id)] : 0;
            std::uint8_t action=pos ? binding_action(b,r->desired+pos-1) : wire_erase;
            r->changes[i]=PeerChange{action==wire_erase ? std::size_t(-1) : pos-1,action};
        }
        for (std::size_t i=0;i<r->view_count;i++) {
            std::int64_t id=r->views[i];
            if (!id) continue;
            std::size_t pos=r->desired_count ? r->index[binding_slot(r,id)] : 0;
            if (!pos || (!r->desired[pos-1].exit4 && !r->desired[pos-1].exit6)) return wire_invalid;
            r->views[i]=static_cast<std::int64_t>(pos);
        }
        return 0;
    }

    /* Plan the entire update before releasing a single old peer.
     * Retained indices are increasing and never below their output index,
     * allowing forward compaction in the existing table. */
    inline auto project(MapEpoch *epoch, const MapUpdate *v, const MapIdentity *live,
                       std::size_t count, const MapIdentity *in, const std::int64_t *removed,
                       MapProjection *dst, std::size_t capacity, std::size_t *written) noexcept -> int {
        if (!epoch || !written) return wire_invalid;
        MapEpoch next=*epoch;
        int err=map_advance(&next,v);
        if (err) return err;
        if (v->mode==wire_unchanged) {
            *written=0;
            *epoch=next;
            return 0;
        }
        std::size_t incoming=v->mode==wire_full ? v->peers : v->changed;
        if ((incoming && !in) || (v->removed && !removed) || (capacity && !dst))
            return wire_invalid;
        if (incoming>capacity) return wire_capacity;
        std::size_t n=0;
        if (v->mode==wire_delta) {
            if (count && !live) return wire_invalid;
            for (std::size_t i=0;i<v->removed;i++) {
                if (removed[i]<=0 || removed[i]==next.self_id) return wire_invalid;
                for (std::size_t j=0;j<i;j++) if (removed[j]==removed[i]) return wire_duplicate;
            }
            for (std::size_t i=0;i<count;i++) {
                std::size_t j=0;
                while (j<v->removed && removed[j]!=live[i].id) ++j;
                if (j<v->removed) continue;
                if (n==capacity) return wire_capacity;
                dst[n++]=MapProjection{i,0};
            }
        }
        std::size_t retained=n;
        for (std::size_t i=0;i<incoming;i++) {
            std::size_t j=0;
            while (j<retained && (dst[j].incoming ? in : live)[dst[j].index].id!=in[i].id) ++j;
            if (j==retained) {
                if (n==capacity) return wire_capacity;
                j=n++;
            } else if (dst[j].incoming) return wire_duplicate;
            dst[j]=MapProjection{i,1};
        }
        for (std::size_t i=0;i<n;i++) {
            const MapIdentity *a=(dst[i].incoming ? in : live)+dst[i].index;
            if (!a->key || a->id<=0 || a->id==next.self_id || !std::memcmp(a->key,next.node,32)) return wire_duplicate;
            for (std::size_t j=0;j<i;j++) {
                if (!dst[i].incoming && !dst[j].incoming) continue; /* already validated */
                const MapIdentity *b=(dst[j].incoming ? in : live)+dst[j].index;
                if (a->id==b->id || !std::memcmp(a->key,b->key,32)) return wire_duplicate;
            }
        }
        *epoch=next;
        *written=n;
        return 0;
    }
}
