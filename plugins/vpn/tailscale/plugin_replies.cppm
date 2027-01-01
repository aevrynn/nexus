module;
#include <nexus/protocol_wireguard.h>
export module plugin.tailscale.replies;
import std;
import plugin.tailscale.packet_filter;
import plugin.tailscale.services;

export namespace tailscale {
    using Peer = nx_wg_handle;
    inline auto same_peer(Peer a,Peer b) noexcept -> bool {
        return a.slot==b.slot && a.generation==b.generation;
    }
    struct Flow {
        packet_filter::Address source, destination;
        std::uint8_t protocol{};
        std::uint16_t source_port{}, destination_port{};
        auto operator==(Flow const&) const -> bool = default;
        auto reverse(this Flow const& self) noexcept -> Flow {
            return {self.destination,self.source,self.protocol,self.destination_port,self.source_port};
        }
        auto hash(this Flow const& self) noexcept -> std::size_t {
            auto word=[](auto const& bytes,std::size_t offset){
                std::uint64_t v;
                std::memcpy(&v,bytes.data()+offset,sizeof v);
                return v;
            };
            auto a=word(self.source.bytes,0)^std::rotl(word(self.source.bytes,8),17);
            auto b=word(self.destination.bytes,0)^std::rotl(word(self.destination.bytes,8),31);
            auto key=std::uint64_t{self.source_port}<<16 | self.destination_port;
            auto hash=std::rotl(a*0x9e3779b97f4a7c15ull,23) ^ (b*0x517cc1b727220a95ull) ^
                ((key | (std::uint64_t{self.protocol}<<32))*0xbf58476d1ce4e5b9ull);
            hash=(hash^(hash>>30))*0x94d049bb133111ebull;
            return static_cast<std::size_t>(hash^(hash>>31));
        }
    };
    class ReplyTable {
        using Time=Clock::time_point;
        using Index=std::uint32_t;
        static constexpr auto none=std::numeric_limits<Index>::max();
        struct Entry {
            Flow flow;
            Peer peer;
            Time expires;
            Index prev=none,next=none,chain=none;
        };

        // One TTL per queue makes expiry an ordered prefix. Entries use
        // reusable indices so growth never invalidates links or allocates
        // one node per packet. Bucket chains only change on insert/erase.
        struct Queue {
            std::vector<Index> buckets;
            std::vector<Entry> entries;
            Index head=none,tail=none,free=none;
            auto bucket(this Queue const& self,Flow const& flow) noexcept -> std::size_t {
                return flow.hash()&(self.buckets.size()-1);
            }
            auto unlink(this Queue& self,Index pos) noexcept -> void {
                auto& e=self.entries[pos];
                if (e.prev!=none) self.entries[e.prev].next=e.next;
                else self.head=e.next;
                if (e.next!=none) self.entries[e.next].prev=e.prev;
                else self.tail=e.prev;
            }
            auto touch(this Queue& self,Index pos,Time expires) noexcept -> void {
                auto& e=self.entries[pos];
                e.expires=expires;
                if (pos==self.tail) return;
                if (e.prev!=none || self.head==pos) self.unlink(pos);
                if (self.tail!=none) self.entries[self.tail].next=pos;
                else self.head=pos;
                e.prev=self.tail;
                e.next=none;
                self.tail=pos;
            }
            auto erase(this Queue& self,Index pos) noexcept -> void {
                auto& e=self.entries[pos];
                auto* link=&self.buckets[self.bucket(e.flow)];
                while (*link!=pos) link=&self.entries[*link].chain;
                *link=e.chain;
                self.unlink(pos);
                e.chain=self.free;
                self.free=pos;
            }
            auto expire(this Queue& self,Time now) noexcept -> void {
                while (self.head!=none && self.entries[self.head].expires<=now) self.erase(self.head);
            }
            auto find(this Queue const& self,Flow const& flow) noexcept -> Index {
                if (!self.buckets.empty())
                    for (auto i=self.buckets[self.bucket(flow)];i!=none;i=self.entries[i].chain)
                        if (self.entries[i].flow==flow) return i;
                return none;
            }
            auto insert(this Queue& self,Flow const& flow) -> Index {
                if (auto pos=self.find(flow);pos!=none) return pos;
                if (self.free==none && self.entries.size()==self.buckets.size()) {
                    self.buckets.assign(std::max<std::size_t>(16,self.buckets.size()*2),none);
                    for (Index i=0;i<self.entries.size();++i) {
                        auto& entry=self.entries[i];
                        entry.chain=std::exchange(self.buckets[self.bucket(entry.flow)],i);
                    }
                }
                auto pos=self.free;
                if (pos!=none) self.free=self.entries[pos].chain;
                else {
                    if (self.entries.size()>=none) return none;
                    pos=static_cast<Index>(self.entries.size());
                    self.entries.emplace_back();
                }
                self.entries[pos]=Entry{.flow=flow,.chain=std::exchange(self.buckets[self.bucket(flow)],pos)};
                return pos;
            }
        };
        Queue tcp_,other_;
        auto table(this ReplyTable& self,Flow const& flow) noexcept -> Queue& {
            return flow.protocol==6 ? self.tcp_ : self.other_;
        }
        static auto expiry(Flow const& flow,Time now) noexcept -> Time {
            return now+std::chrono::seconds(flow.protocol==6 ? 300 : 30);
        }
    public:
        enum class Match { missing, wrong_peer, accepted };
        auto clear(this ReplyTable& self) noexcept -> void { self.tcp_={}; self.other_={}; }
        auto forget(this ReplyTable& self,Peer peer) noexcept -> void {
            for (auto* q:{&self.tcp_,&self.other_}) {
                for (auto i=q->head;i!=none;) {
                    auto next=q->entries[i].next;
                    if (same_peer(q->entries[i].peer,peer)) q->erase(i);
                    i=next;
                }
                if (q->head==none) *q={};
            }
        }
        auto match(this ReplyTable& self,Flow const& flow,Peer peer,Time now,bool refresh) noexcept -> Match {
            auto& q=self.table(flow);
            auto pos=q.find(flow);
            if (pos==none) return Match::missing;
            auto& e=q.entries[pos];
            if (e.expires<=now) { q.erase(pos); return Match::missing; }
            if (!same_peer(e.peer,peer)) return Match::wrong_peer;
            if (refresh) q.touch(pos,expiry(flow,now));
            return Match::accepted;
        }
        auto remember(this ReplyTable& self,Flow const& flow,Peer peer,Time now) -> void {
            self.tcp_.expire(now);
            self.other_.expire(now);
            auto& q=self.table(flow);
            auto pos=q.insert(flow.reverse());
            if (pos==none) return;
            q.entries[pos].peer=peer;
            q.touch(pos,expiry(flow,now));
        }
    };
}
