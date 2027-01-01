export module plugin.tailscale.relay_policy;
import std;
export import plugin.tailscale.framing;

export namespace tailscale::wire {
    inline auto sample_rtt(std::int64_t previous, std::int64_t age, std::int64_t ttl, std::int64_t sample, double alpha) noexcept -> std::int64_t {
        if (sample<0) return previous;
        if (previous<0 || (ttl>0 && age>ttl) || !(alpha>0 && alpha<1)) return sample;
        double blended=alpha*static_cast<double>(sample)+(1-alpha)*static_cast<double>(previous)+0.5;
        return blended>=static_cast<double>(std::numeric_limits<std::int64_t>::max()) ? std::numeric_limits<std::int64_t>::max() : static_cast<std::int64_t>(blended);
    }

    struct RelayRank {
        std::size_t index;
        std::int64_t rtt;
        double cost;
        int tier;
    };

    inline auto relay_before(RelayRank a, RelayRank b, const RelayOption *nodes) noexcept -> int {
        const RelayOption *x=nodes+a.index,*y=nodes+b.index;
        if (x->avoid!=y->avoid) return x->avoid<y->avoid;
        if (a.tier!=b.tier) return a.tier<b.tier;
        if (a.cost!=b.cost) return a.cost<b.cost;
        return x->region<y->region;
    }

    inline auto choose_relay(const RelayOption *nodes, std::size_t count, const RelayPolicy *policy,
                               std::int64_t *rtt_us) noexcept -> std::size_t {
        if (!nodes || !count || !policy || !rtt_us) return std::size_t(-1);
        RelayRank best={.index=std::size_t(-1)},home=best;
        for (std::size_t i=0;i<count;) {
            std::uint16_t region=nodes[i].region;
            RelayRank chosen={.index=std::size_t(-1)};
            for (;i<count && nodes[i].region==region;i++) {
                const RelayOption *node=nodes+i;
                std::int64_t rtt=policy->ttl_us>0 && node->age_us>policy->ttl_us ? -1 : node->rtt_us;
                if (chosen.index!=std::size_t(-1)) {
                    std::int64_t retry=nodes[chosen.index].retry_us;
                    if (node->retry_us>0) {
                        if (node->retry_us>=retry) continue;
                    } else if (retry<=0 && (rtt<0 || (chosen.rtt>=0 && rtt>=chosen.rtt))) continue;
                }
                chosen.index=i;
                chosen.rtt=rtt;
            }
            const RelayOption *node=nodes+chosen.index;
            chosen.tier=node->retry_us>0 ? 3 : chosen.rtt>=0 ? 0 : region==policy->home ? 1 : 2;
            chosen.cost=chosen.tier==0 ? static_cast<double>(chosen.rtt)*node->score : chosen.tier==2 ? node->score : 0;
            if (region==policy->home && region) home=chosen;
            if (best.index==std::size_t(-1) || relay_before(chosen,best,nodes)) best=chosen;
        }
        if (home.index!=std::size_t(-1) && best.index!=home.index && !home.tier && !best.tier &&
            nodes[best.index].avoid==nodes[home.index].avoid) {
            double ratio=policy->ratio;
            if (ratio<0.1) ratio=0.1;
            if (ratio>1) ratio=1;
            if ((policy->dwell_us>0 && policy->elapsed_us<policy->dwell_us) ||
                best.cost>=home.cost*ratio || home.cost-best.cost<static_cast<double>(policy->min_delta_us))
                best=home;
        }
        *rtt_us=best.rtt;
        return best.index;
    }
    inline auto same_host(JsonText a, JsonText b) noexcept -> int {
        return a.data && b.data && a.size && a.size==b.size && !std::memcmp(a.data,b.data,a.size);
    }
    inline auto permit_relay(const RelayPin *pin, const RelayServer *server) noexcept -> int {
        if (server->region!=pin->region || server->port!=pin->port || server->stun_only || server->insecure ||
            !same_host(server->host,pin->host) || (server->cert.size && !same_host(server->cert,server->host)))
            return 0;
        if (!pin->address) return !pin->family;
        if (pin->family==4) return !server->v4 || (server->v4==2 && !std::memcmp(server->ipv4,pin->address,4));
        if (pin->family==6) return !server->v6 || (server->v6==2 && !std::memcmp(server->ipv6,pin->address,16));
        return 0;
    }
    inline auto static_home(RelayPin *pins, std::size_t count, const RelayServer *servers,
                              std::size_t n, std::uint16_t home, const std::uint16_t *peers, std::size_t peer_count, int fixed) noexcept -> std::size_t {
        if (!pins || !count) return std::size_t(-1);
        std::size_t primary=std::size_t(-1),fallback=std::size_t(-1);
        for (std::size_t i=0;i<count;i++) {
            RelayPin *pin=pins+i;
            pin->authorized=0;
            if (fixed) { pin->authorized=(i==0); continue; }
            if (!servers || !pin->region) continue;
            for (std::size_t j=0;j<n;j++) {
                if (!permit_relay(pin,servers+j)) continue;
                pin->authorized=1;
                if (home==pin->region && primary==std::size_t(-1)) primary=i;
                if (fallback==std::size_t(-1) && peers)
                    for (std::size_t k=0;k<peer_count;k++) if (peers[k]==pin->region) { fallback=i; break; }
                break;
            }
        }
        return fixed ? 0 : primary==std::size_t(-1) ? fallback : primary;
    }
    inline auto static_pin(const RelayPin *pins, std::size_t n, std::size_t home, std::uint16_t pin) noexcept -> std::size_t {
        if (!pins) return std::size_t(-1);
        if (pin) for (std::size_t i=0;i<n;i++) if (pins[i].authorized && pins[i].region==pin) return i;
        return home<n && pins[home].authorized ? home : std::size_t(-1);
    }
    inline auto relay_retry(RelayRetry *retry_state, std::uint64_t generation,
                                int failed, int switched, std::size_t candidates) noexcept -> std::uint32_t {
        if (!retry_state) return 0;
        if (!failed || retry_state->generation!=generation) {
            *retry_state=RelayRetry{generation,0,250};
            if (!failed) return 0;
        }
        if (retry_state->failures<std::size_t(-1)) ++retry_state->failures;
        if (switched && retry_state->failures<candidates) return 0;
        std::uint32_t delay=retry_state->delay_ms;
        if (!delay) delay=250;
        retry_state->delay_ms=delay>=2500 ? 5000 : 2*delay;
        return delay;
    }
    inline auto derp_login(DerpLogin *s, int event, std::int64_t now, std::uint8_t type,
                          const std::uint8_t *payload, std::size_t size, const std::uint8_t *pin) noexcept -> int {
        static constexpr std::array<std::uint8_t,32> empty{};
        static constexpr char hello[]="{\"version\":2,\"CanAckPings\":true}";
        if (!s) return wire_invalid;
        if (s->state==wire_derp_closed) return wire_shutdown;
        if (event!=s->state) return wire_invalid;
        if (event==wire_derp_check) { s->state=wire_derp_ready; return 0; }
        if (event!=wire_derp_key && event!=wire_derp_info) return wire_invalid;
        s->state=wire_derp_failed;
        if (now<s->last || now>=s->deadline) return wire_timeout;
        s->last=now;
        if (!derp_valid(type,payload,size)) return wire_frame;
        if (event==wire_derp_key) {
            if (type!=1) return wire_frame;
            if (!std::memcmp(payload+8,empty.data(),32) || (pin && std::memcmp(payload+8,pin,32))) return wire_identity;
            std::memcpy(s->server,payload+8,32);
            std::memcpy(s->client_info,hello,sizeof hello-1);
            s->client_info_size=sizeof hello-1;
            s->state=wire_derp_info;
        } else {
            if (type!=3 || size>24+16+4096) return wire_frame;
            s->state=wire_derp_check;
        }
        return 0;
    }
    inline auto derp_event(std::uint8_t type, const std::uint8_t *payload, std::size_t size) noexcept -> int {
        // Health and Restarting are advisory. Keep the authenticated
        // transport until it actually fails or stops receiving frames.
        if (!derp_valid(type,payload,size)) return wire_derp_close;
        if (type==5) return wire_derp_packet;
        if (type==18) return wire_derp_pong;
        return wire_derp_ignore;
    }
    inline auto derp_packet(std::uint8_t *dst, std::size_t capacity, const std::uint8_t *peer, const std::uint8_t *bytes, std::size_t n) noexcept -> std::size_t {
        if (!peer || (n && !bytes) || n>65536 || capacity<37+n || !derp_write(dst,capacity,4,32+n)) return 0;
        std::memcpy(dst+5,peer,32);
        if (n) std::memcpy(dst+37,bytes,n);
        return 37+n;
    }
    inline auto derp_pace(DerpBucket *s, std::int64_t now, std::size_t n) noexcept -> std::int64_t {
        if (!s || n>65536) return -1;
        if (!s->bytes_per_second) return 0;
        double burst=static_cast<double>(s->burst ? s->burst : s->bytes_per_second);
        double size=static_cast<double>(n+37);
        if (size>burst) return -1;
        if (!s->started) {
            s->started=1;
            s->last_ns=now;
            s->tokens=burst;
        } else if (now>s->last_ns) {
            std::uint64_t elapsed=static_cast<std::uint64_t>(now)-static_cast<std::uint64_t>(s->last_ns);
            s->last_ns=now;
            s->tokens+=static_cast<double>(elapsed)*1e-9*static_cast<double>(s->bytes_per_second);
            if (s->tokens>burst) s->tokens=burst;
        }
        if (size<=s->tokens) {
            s->tokens-=size;
            return 0;
        }
        double ns=(size-s->tokens)*1e9/static_cast<double>(s->bytes_per_second);
        return ns<100000 ? 100000 : static_cast<std::int64_t>(ns);
    }
}
