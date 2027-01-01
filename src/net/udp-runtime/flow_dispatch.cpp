module net.udp_flow_dispatch;
import std;
import corosio;
import net.udp_flow_route;
import net.udp_flow_relay;
import net.udp_flow_sessions;
import net.udp_flow_server;
import rules;
namespace net::udp_flow {
    auto UdpDispatcher::attach_direct(corosio::io_context& context) noexcept -> void {
        direct_.context=&context;
        direct_.owner=this;
        direct_.delivered=[](void* owner,UdpSessionHandle handle,UdpPacket& packet) noexcept {
            static_cast<UdpDispatcher*>(owner)->sent(handle,packet);
        };
        server_.attach(direct_);
    }
    auto UdpDispatcher::sent(UdpSessionHandle handle,UdpPacket& packet) noexcept -> void {
        delivered(handle,true,packet.payload.size());
        storage_.reclaim(packet);
    }
    auto UdpDispatcher::advance(Clock::time_point now) noexcept -> bool {
        if (last_ && now<*last_) return false;
        last_=now; return true;
    }
    auto UdpDispatcher::begin(std::span<std::uint8_t const> wire,UdpPeer peer,
        Clock::time_point now,std::uint64_t wall,Clock::time_point deadline,rules::RouteProgram const* policy,UdpListenerAdmission admission,bool allow_tunnel)
        -> std::expected<UdpPending,UdpDispatchError> {
        UdpPending pending{};
        auto view=begin_impl(wire,peer,now,wall,deadline,policy,true,admission,allow_tunnel,&pending.address);
        if (!view) return std::unexpected(view.error());
        pending.token=view->token;
        return pending;
    }
    auto UdpDispatcher::begin_ordered(std::span<std::uint8_t const> wire,UdpPeer peer,
        Clock::time_point now,std::uint64_t wall,Clock::time_point deadline,UdpListenerAdmission admission) -> std::expected<UdpPending,UdpDispatchError> {
        UdpPending pending{};
        auto view=begin_impl(wire,peer,now,wall,deadline,nullptr,false,admission,false,&pending.address);
        if (!view) return std::unexpected(view.error());
        pending.token=view->token;
        return pending;
    }
    auto UdpDispatcher::begin_impl(std::span<std::uint8_t const> wire,UdpPeer peer,
        Clock::time_point now,std::uint64_t wall,Clock::time_point deadline,rules::RouteProgram const* policy,bool preflight,
        UdpListenerAdmission admission,bool allow_tunnel,std::vector<std::uint8_t>* address)
        -> std::expected<UdpPendingView,UdpDispatchError> {
        if (!advance(now)) return std::unexpected(UdpDispatchError::time_reversed);
        if (deadline<=now) return std::unexpected(UdpDispatchError::timeout);
        auto packet=server_.receive(wire,peer,now,wall,admission.allow_new,admission.identity,&storage_);
        if (!packet) {
            if (admission.rejected_session) *admission.rejected_session=packet.error();
            return std::unexpected(UdpDispatchError::session);
        }
        if (traffic_.admitted)
            traffic_.admitted(traffic_.owner,{packet->packet.session_id,packet->generation,packet->owner},packet->source);
        if (preflight && !server_.preflight(*packet,policy,allow_tunnel)) return std::unexpected(UdpDispatchError::route);
        auto size=packet->packet.address.size()+packet->packet.payload.size();
        if ((count_limit_ && pending()>=count_limit_) || (byte_limit_ && size>byte_limit_-bytes_-direct_.bytes))
            return std::unexpected(UdpDispatchError::full);
        if (exhausted_) return std::unexpected(UdpDispatchError::exhausted);
        auto token=next_;
        // Owned callers copy before insertion so allocation failure leaves
        // counters unchanged. Synchronous listeners use the inserted value.
        if (address) *address=packet->packet.address;
        auto it=pending_.emplace(token,Entry{std::move(*packet),deadline,size,policy,!preflight}).first;
        if (pending_.size()==1 || deadline<next_expiry_) next_expiry_=deadline;
        bytes_+=size;
        if (next_==std::numeric_limits<std::uint64_t>::max()) exhausted_=true; else ++next_;
        return UdpPendingView{token,it->second.packet};
    }
    auto UdpDispatcher::consume(std::uint64_t token) noexcept -> std::optional<Entry> {
        auto entry=pending_.take(token);
        if (entry) bytes_-=entry->bytes;
        return entry;
    }
    auto UdpDispatcher::complete(std::uint64_t token,std::span<UdpPeer const> candidates,Clock::time_point now)
        -> std::expected<void,UdpDispatchError> {
        return forward(token,candidates,now,false,Clock::time_point::max());
    }
    auto UdpDispatcher::complete_selected(std::uint64_t token,std::span<UdpPeer const> candidates,Clock::time_point now,
        Clock::time_point deadline)
        -> std::expected<void,UdpDispatchError> {
        return forward(token,candidates,now,true,deadline);
    }
    auto UdpDispatcher::forward(std::uint64_t token,std::span<UdpPeer const> candidates,Clock::time_point now,
        bool selected,Clock::time_point deadline)
        -> std::expected<void,UdpDispatchError> {
        if (!advance(now)) return std::unexpected(UdpDispatchError::time_reversed);
        auto entry=consume(token);
        if (!entry) return std::unexpected(UdpDispatchError::stale);
        deadline=std::min(deadline,entry->deadline);
        if (now>=deadline) return std::unexpected(UdpDispatchError::timeout);
        if (entry->selected!=selected) return std::unexpected(UdpDispatchError::route);
        auto& accepted=entry->packet;
        for (auto const& candidate:candidates) {
            auto result=server_.forward(accepted,candidate,entry->policy,selected,deadline);
            if (result) {
                if (*result==UdpSendState::sent)
                    sent({accepted.packet.session_id,accepted.generation,accepted.owner},accepted.packet);
                return {};
            }
            if (auto e=std::get_if<UdpRouteError>(&result.error())) {
                if (*e==UdpRouteError::invalid_target || (!selected && *e==UdpRouteError::blocked)) continue;
                if (!selected) return std::unexpected(UdpDispatchError::route);
            }
            return std::unexpected(UdpDispatchError::session);
        }
        return std::unexpected(UdpDispatchError::no_candidate);
    }
    auto UdpDispatcher::pending_packet(std::uint64_t token) const noexcept -> UdpAccepted const* {
        auto it=pending_.find(token);return it==pending_.end() ? nullptr : &it->second.packet;
    }
    auto UdpDispatcher::selected_ticket(Entry const& entry,UdpPeer candidate,Clock::time_point now) const
        -> std::expected<UdpTunnelTicket,UdpDispatchError> {
        if (now>=entry.deadline) return std::unexpected(UdpDispatchError::timeout);
        if (!entry.selected) return std::unexpected(UdpDispatchError::route);
        if (!server_.current(entry.packet)) return std::unexpected(UdpDispatchError::session);
        auto target=server_.validate_selected(entry.packet,candidate);
        if (!target) return std::unexpected(UdpDispatchError::route);
        auto const& accepted=entry.packet;
        return UdpTunnelTicket{{accepted.packet.session_id,accepted.generation,accepted.owner},*target,accepted.source};
    }
    auto UdpDispatcher::inspect_selected(std::uint64_t token,UdpPeer candidate,Clock::time_point now)
        -> std::expected<UdpTunnelTicket,UdpDispatchError> {
        if (!advance(now)) return std::unexpected(UdpDispatchError::time_reversed);
        auto it=pending_.find(token);
        if (it==pending_.end()) return std::unexpected(UdpDispatchError::stale);
        return selected_ticket(it->second,candidate,now);
    }
    auto UdpDispatcher::take_selected(std::uint64_t token,UdpPeer candidate,Clock::time_point now)
        -> std::expected<UdpTunnelPacket,UdpDispatchError> {
        if (!advance(now)) return std::unexpected(UdpDispatchError::time_reversed);
        auto entry=consume(token);
        if (!entry) return std::unexpected(UdpDispatchError::stale);
        auto ticket=selected_ticket(*entry,candidate,now);
        if (!ticket) return std::unexpected(ticket.error());
        return UdpTunnelPacket{ticket->session,ticket->target,std::move(entry->packet.packet.payload)};
    }
    auto UdpDispatcher::retire(UdpSessionHandle const& session,Clock::time_point now) noexcept -> bool {
        if (!server_.retire(session,now)) return false;
        for (auto it=pending_.begin();it!=pending_.end();) {
            auto const& entry=it->second;
            if (entry.packet.generation==session.generation && entry.packet.owner==session.owner) {
                bytes_-=entry.bytes;
                it=pending_.erase(it);
            } else ++it;
        }
        return true;
    }

    auto UdpDispatcher::cancel(std::uint64_t token) noexcept -> bool {
        return consume(token).has_value();
    }
    auto UdpDispatcher::expire(Clock::time_point now,std::uint64_t wall) -> std::expected<std::size_t,UdpDispatchError> {
        if (!advance(now)) return std::unexpected(UdpDispatchError::time_reversed);
        std::size_t count=0;
        // Removals can leave this bound early, never late. Recompute it
        // on the first due tick, independently from server session expiry.
        if (now>=next_expiry_) {
            next_expiry_=Clock::time_point::max();
            for (auto it=pending_.begin();it!=pending_.end();) {
                if (now>=it->second.deadline) {
                    bytes_-=it->second.bytes;
                    storage_.reclaim(it->second.packet.packet);
                    it=pending_.erase(it);
                    ++count;
                } else {
                    next_expiry_=std::min(next_expiry_,it->second.deadline);
                    ++it;
                }
            }
        }
        auto sessions=server_.expire(now,wall);
        if (!sessions) return std::unexpected(UdpDispatchError::session);
        return count;
    }
}
