// Direct UDP alias relay and reply delivery.
module;
#include "../../../include/nexus/protocol_proxy_request.h"
module net.associated_udp_ingress;
import std;
import corosio;
import capy;
import net.principal_bytes;
import platform.ip_address;
import platform.socket_fast_io;
import platform.socket_options;

namespace net::associated_udp {
    namespace {
        constexpr std::size_t reply_capacity = 65536 + NX_PROXY_REQUEST_MAX;
        struct ReplyScratch {
            std::unique_ptr<std::uint8_t[]> data;
            bool in_use = false;
            static auto reclaim(void* p) noexcept -> void {
                if (auto* s = static_cast<ReplyScratch*>(p); !s->in_use) s->data.reset();
            }
            ReplyScratch() noexcept { platform::register_thread_reclaim_hook(&reclaim, this); }
            ~ReplyScratch() { platform::unregister_thread_reclaim_hook(&reclaim, this); }
        };
        struct ScratchLease {
            std::uint8_t* data = nullptr;
            bool* flag = nullptr;
            ScratchLease(std::uint8_t* d = nullptr, bool* f = nullptr) noexcept : data(d), flag(f) {}
            ~ScratchLease() { if (flag) *flag = false; }
            ScratchLease(ScratchLease const&) = delete;
            auto operator=(ScratchLease const&) -> ScratchLease& = delete;
            explicit operator bool() const noexcept { return data != nullptr; }
        };
        auto acquire_reply_scratch() noexcept -> ScratchLease {
            thread_local ReplyScratch scratch;
            if (scratch.in_use) return {};
            if (!scratch.data) {
                auto* fresh = new (std::nothrow) std::uint8_t[reply_capacity];
                if (!fresh) return {};
                scratch.data.reset(fresh);
            }
            scratch.in_use = true;
            return {scratch.data.get(), &scratch.in_use};
        }
        auto reply_peer(UdpPeer const& peer) noexcept -> platform::SocketPeer {
            return {peer.family,peer.address,peer.port};
        }
    }
    auto UdpIngress::send_alias(corosio::io_context& ctx,bool const& session_closed,UdpDatagram const& domain,UdpPeer candidate,std::shared_ptr<void> lease,
        std::optional<std::size_t> rule,std::optional<std::size_t> predicate,std::size_t outbound,std::uint16_t dial_port)
        -> UdpRouteSend {
        using Clock=std::chrono::steady_clock;
        if (closed_ || association_.closed()) { close(); return std::unexpected(UdpDirectError{Status::association_closed}); }
        auto packet=pending_route();
        if (!packet || (packet->family!=4 && packet->family!=6) || !lease ||
            packet->port!=domain.port || !association_.client_peer())
            return std::unexpected(UdpDirectError{UdpRouteError::invalid_target});
        if (outbound==1) return std::unexpected(UdpDirectError{UdpRouteError::blocked});
        if (!outbound && binding_ && binding_->udp_bind_port)
            return std::unexpected(UdpDirectError{UdpRouteError::unsupported});
        auto now=Clock::now();
        if (now>=input_metadata_.deadline)
            return std::unexpected(UdpDirectError{std::make_error_code(std::errc::timed_out)});
        auto destination=udp_target(domain);
        if (dial_port) destination.port=dial_port;
        auto checked=net::udp_validate_candidate(destination,candidate);
        if (!checked) return std::unexpected(UdpDirectError{checked.error()});
        auto target=*checked;
        if (allow_target_ && !allow_target_(filter_context_,target))
            return std::unexpected(UdpDirectError{UdpRouteError::blocked});
        UdpPeer alias{packet->family,{},packet->port};
        std::copy_n(packet->address.begin(),packet->address_length,alias.address.begin());
        if (outbound>=2) {
            if (!allow_tunnels_) return std::unexpected(UdpDirectError{UdpRouteError::unsupported});
            tunnel_alias_.emplace(UdpTunnelAlias{alias,std::move(lease)});
            tunnel_=UdpSelection{target,outbound,rule,predicate};
            route_pending_=false;
            wake();
            return {};
        }
        auto slot=std::ranges::find_if(aliases_,[&](auto const& relay) {
            return relay.alias==alias && relay.target==target;
        });
        std::unique_ptr<UdpSocket> fresh;
        if (slot==aliases_.end()) {
            if (aliases_.size()==64)
                return std::unexpected(UdpDirectError{std::make_error_code(std::errc::no_buffer_space)});
            if (aliases_.size()==aliases_.capacity()) aliases_.reserve(64);
            fresh=std::make_unique<UdpSocket>(binding_);
            if (fresh->needs_protection(target))
                return send_protected(ctx,session_closed,{target,0,rule,predicate},packet->data,
                    AliasRelay{alias,target,std::move(lease),std::move(fresh),now});
        }
        auto credit=reserve_bytes(true,packet->data.size());
        if (!credit) return std::unexpected(UdpDirectError{UdpRouteError::blocked});
        auto& socket=fresh ? *fresh : *slot->socket;
        auto sent=socket.send(target,packet->data,input_metadata_.deadline);
        if (!sent) return std::unexpected(UdpDirectError{sent.error()});
        if (fresh) aliases_.push_back(AliasRelay{alias,target,std::move(lease),std::move(fresh),now});
        else slot->touched=now;
        credit->complete(packet->data.size());
        delivered({target,0,rule,predicate},packet->data.size());
        return {};
    }

    auto UdpIngress::poll_aliases(UdpIngressStep& report) -> void {
        auto now=std::chrono::steady_clock::now();
        if (aliases_.empty()) return;
        std::array<std::uint8_t,65536> bytes;
        for (std::size_t checked=0; checked<aliases_.size(); ++checked) {
            next_alias_%=aliases_.size();
            auto& relay=aliases_[next_alias_++];
            auto result=relay.socket->receive(bytes);
            if (!result) {report.output_error=UdpDirectError{result.error()};return;}
            if (!*result) continue;
            auto packet=**result;
            if (!packet.valid || packet.size>bytes.size() || packet.source!=relay.target) {
                report.output_dropped=true;
                continue;
            }
            auto queued=queue_tunnel_reply(relay.alias,std::span(bytes).first(packet.size),0);
            if (!queued) report.output_error=queued.error();
            else if (*queued==UdpReplyStatus::queued) relay.touched=now;
            else report.output_dropped=true;
            return;
        }
    }

    auto UdpIngress::step_replies(UdpIngressStep& report) -> void {
        bool const had_pending=pending_reply();
        alias_turn_=!alias_turn_;
        if (!pending_reply() && alias_turn_ && !aliases_.empty()) poll_aliases(report);
        auto send_reply=[&](UdpPeer const& client,std::span<std::uint8_t const> wire,std::size_t payload_size,bool from_pending,std::size_t outbound) -> bool {
            auto credit=reserve_bytes(false,payload_size);
            if (!credit) { report.output_dropped=true; if (from_pending) release_reply(); return false; }
            auto const res=platform::send_raw_datagram(platform::to_socket_handle(fd_),reply_peer(client),std::as_bytes(wire));
            auto const droppable = res.status==platform::FastIoStatus::error &&
                (res.error==std::errc::message_size || res.error==std::errc::network_unreachable ||
                 res.error==std::errc::host_unreachable || res.error==std::errc::connection_refused);
            if (res.status==platform::FastIoStatus::would_block) {
                if (!from_pending) {
                    reply_.wire.assign(wire.begin(),wire.end());
                    reply_.client=client;
                    reply_.payload_size=payload_size;
                    reply_.outbound=outbound;
                }
                report.backpressured=true;
            } else if (droppable) {
                report.output_dropped=true; if (from_pending) release_reply();
            } else if (res.status!=platform::FastIoStatus::ok || res.bytes!=wire.size()) {
                report.output_error=UdpDirectError{res.status==platform::FastIoStatus::error
                    ? res.error : std::make_error_code(std::errc::io_error)};
                if (from_pending) release_reply();
            } else {
                credit->complete(payload_size); delivery_(false,payload_size,outbound); report.delivered=true;
                if (from_pending) release_reply();
            }
            return true;
        };
        if (!pending_reply()) {
            bool consumed=false;
            auto scratch = acquire_reply_scratch();
            if (scratch) {
                auto reply=direct_.poll_into({scratch.data,reply_capacity},&consumed);
                if (!reply) report.output_error=reply.error();
                else if (*reply) {
                    if (!send_reply((*reply)->client,(*reply)->wire,(*reply)->payload_size,false,0)) {
                        if (had_pending) changed_.set();
                        return;
                    }
                } else if (consumed) report.output_dropped=true;
            } else {
                auto reply=direct_.poll(&consumed);
                if (!reply) report.output_error=reply.error();
                else if (*reply) reply_=std::move(**reply);
                else if (consumed) report.output_dropped=true;
            }
        }
        if (!pending_reply() && !report.delivered && !report.output_dropped && !report.output_error &&
            !alias_turn_ && !aliases_.empty()) poll_aliases(report);
        if (pending_reply() && !report.backpressured) {
            if (!send_reply(reply_.client,reply_.wire,reply_.payload_size,true,reply_.outbound)) {
                changed_.set();
                return;
            }
        }
        if (report.route_pending || report.tunnel_pending || collecting_ ||
            (had_pending && (report.delivered || report.output_dropped))) changed_.set();
    }
}
