module socks5.udp_ingress;
import net.principal_bytes;
import platform.ip_address;
import platform.socket_fast_io;
import platform.socket_options;
import std;
import rules;
import capy;
import corosio;
namespace socks5 {
    namespace {
        auto is_v4_mapped(std::array<std::uint8_t,16> const& a) noexcept -> bool {
            return std::ranges::all_of(std::span(a).first<10>(),[](auto b){return b==0;}) && a[10]==0xff && a[11]==0xff;
        }
        auto to_socket_peer(UdpPeer const& p) noexcept -> platform::SocketPeer {
            return {static_cast<std::uint8_t>(p.address_type==1 ? 4 : 6),p.address,p.port};
        }
        auto from_socket_peer(platform::SocketPeer const& p) noexcept -> std::optional<UdpPeer> {
            if (p.family==4) { UdpPeer r{1,{},p.port}; std::copy_n(p.address.begin(),4,r.address.begin()); return r; }
            if (p.family==6 && !is_v4_mapped(p.address)) return UdpPeer{4,p.address,p.port};
            return {};
        }
    }
    UdpIngress::~UdpIngress() { close(); }
    auto UdpIngress::close() noexcept -> void {
        closed_=true; backpressured_family_=0; wake(); reply_={}; reply_ready_.set(); tunnel_.reset(); input_pending_=false; route_pending_=false; input_size_=0; direct_.close();
        protected_route_.reset();
        tunnel_alias_.reset();
        deferred_.clear(); deferred_bytes_=0;parked_=replaying_=collecting_=false;input_metadata_={};parked_metadata_={};std::vector<std::uint8_t>{}.swap(parked_bytes_);
        if (pending_alias_) pending_alias_->close();
        aliases_.clear();
        if (!waiting_) watches_.clear();
        if (fd_>=0) { platform::close_unadopted_socket(fd_); fd_=-1; }
    }
    auto UdpIngress::open(UdpPeer local) -> std::expected<UdpPeer,UdpDirectError> {
        if (closed_ || association_.closed()) return std::unexpected(UdpDirectError{Status::association_closed});
        if (fd_>=0) return std::unexpected(UdpDirectError{std::make_error_code(std::errc::operation_not_permitted)});
        if ((local.address_type!=1 && local.address_type!=4) ||
            std::ranges::all_of(local.address,[](auto b){return b==0;}) ||
            (local.address_type==1 && std::ranges::any_of(std::span(local.address).subspan(4),[](auto b){return b!=0;})) ||
            (local.address_type==4 && is_v4_mapped(local.address)))
            return std::unexpected(UdpDirectError{Status::invalid_address});
        auto bound=platform::open_bound_udp_socket(to_socket_peer(local));
        if (!bound) {
            if (bound.error()==std::errc::address_family_not_supported) return std::unexpected(UdpDirectError{Status::invalid_address});
            return std::unexpected(UdpDirectError{bound.error()});
        }
        auto result=from_socket_peer(bound->local);
        if (!result) { platform::close_unadopted_socket(bound->fd); return std::unexpected(UdpDirectError{Status::invalid_address}); }
        fd_=bound->fd; return *result;
    }
    auto UdpIngress::reserve_bytes(bool upstream,std::size_t size) const
        -> std::optional<net::PrincipalBytes::Reservation> {
        if (byte_budget_) return byte_budget_->reserve_datagram(upstream,size,std::chrono::steady_clock::now());
        return std::optional<net::PrincipalBytes::Reservation>(std::in_place);
    }
    auto UdpIngress::send_target(UdpDatagram const& packet,UdpPeer target,std::chrono::steady_clock::time_point deadline)
        -> std::expected<void,UdpDirectError> {
        auto credit=reserve_bytes(true,packet.data.size());
        if (!credit) return std::unexpected(UdpDirectError{UdpRouteError::blocked});
        auto sent=direct_.send_selected(packet,target,deadline);
        if (sent) credit->complete(packet.data.size());
        return sent;
    }

    auto UdpIngress::step() -> std::expected<UdpIngressStep,UdpDirectError> {
        if (closed_ || association_.closed()) { close(); return std::unexpected(UdpDirectError{Status::association_closed}); }
        if (fd_<0) return std::unexpected(UdpDirectError{std::make_error_code(std::errc::bad_file_descriptor)});
        work_.clear(); backpressured_family_=0;
        UdpIngressStep report;
        if (!aliases_.empty()) {
            auto now=std::chrono::steady_clock::now();
            std::erase_if(aliases_,[&](auto const& relay) {
                if (now-relay.touched<std::chrono::seconds(60)) return false;
                auto descriptors=relay.socket->native_handles();
                std::erase_if(watches_,[&](auto const& watch) {return std::ranges::find(descriptors,watch.fd)!=descriptors.end();});
                return true;
            });
        }
        if(collecting_ && route_pending_) {
            auto received=read_lookahead(report);if(!received)return std::unexpected(received.error());
        }
        if (!input_pending_ && !replaying_) {
            auto rec=platform::try_recvfrom_nonblock(platform::to_socket_handle(fd_),std::as_writable_bytes(std::span(input_bytes_)));
            if (rec.status==platform::FastIoStatus::ok) {
                report.input=true;
                if (rec.truncated) report.input_error=UdpDirectError{Status::too_large};
                else if (auto source=from_socket_peer(rec.source); !source) report.input_error=UdpDirectError{Status::invalid_address};
                else { input_size_=rec.bytes; input_source_=*source; input_pending_=true; input_metadata_={}; }
            } else if (rec.status==platform::FastIoStatus::error) {
                close(); return std::unexpected(UdpDirectError{rec.error});
            }
        }
        if (input_pending_ && !route_pending_ && !tunnel_) {
            report.input=true;
            auto packet=association_.admit(input_source_,std::span(input_bytes_).first(input_size_));
            bool expired=false;
            if (packet) {
                auto now=std::chrono::steady_clock::now();
                if (input_metadata_.deadline==std::chrono::steady_clock::time_point{}) {
                    input_metadata_.started=now; input_metadata_.deadline=now+std::chrono::seconds(10);
                } else expired=now>=input_metadata_.deadline;
            }
            if (!packet) report.input_error=UdpDirectError{packet.error()};
            else if (expired) report.input_error=UdpDirectError{std::make_error_code(std::errc::timed_out)};
            else if (external_route_ && (!inline_ip_route_ || packet->address_type==3 || replaying_ || collecting_)) {
                route_pending_=true;report.route_pending=true;
            }
            else if (packet->address_type==3) {
                report.input_error=UdpDirectError{UdpRouteError::unsupported};
            }
            else {
                UdpPeer target{packet->address_type,{},packet->port};
                std::copy_n(packet->address.begin(),packet->address_length,target.address.begin());
                if (allow_target_ && !allow_target_(filter_context_,target)) {
                    route_pending_=true;
                    report.route_pending=true;
                } else {
                    auto selected=udp_select(policy_,*packet,target,&input_source_,auth_user_);
                    if (!selected) report.input_error=UdpDirectError{selected.error()};
                    else if (selected->outbound>=2) {
                        if (allow_tunnels_) { tunnel_=*selected; report.tunnel_pending=true; }
                        else report.input_error=UdpDirectError{UdpRouteError::unsupported};
                    }
                    else if (external_route_ && direct_.needs_protection(selected->target)) {
                        // Keep this exact decision, including its predicate. Re-running
                        // distribution in the ordered writer could select a different route.
                        protected_route_=*selected;
                        route_pending_=true;
                        report.route_pending=true;
                    }
                    else {
                        auto sent=send_target(*packet,selected->target,input_metadata_.deadline);
                        if (sent) {
                            route_delivery_(false,*selected);
                            delivery_(true,packet->data.size(),0);
                            report.forwarded=true;
                        }
                        else if (auto error=std::get_if<std::error_code>(&sent.error()); error &&
                                 (*error==std::errc::resource_unavailable_try_again || *error==std::errc::interrupted))
                            { report.input_backpressured=true; backpressured_family_=selected->target.address_type; }
                        else report.input_error=sent.error();
                    }
                }
            }
            if (!report.input_backpressured && !route_pending_ && !tunnel_) { input_pending_=false; input_size_=0; }
        }
        if (route_pending_) report.route_pending=true;
        if (tunnel_) report.tunnel_pending=true;
        step_replies(report);
        return report;
    }

    auto UdpIngress::wait(corosio::io_context& context,UdpIngressStep const& report,
        std::chrono::steady_clock::time_point deadline) -> capy::task<bool> {
        namespace capy = ::capy;
        namespace io = ::corosio;
        using Wait=capy::task<capy::results<std::error_code>>;
        using Direction=io::wait_type;
        if (closed_) { watches_.clear(); co_return false; }
        if (work_.is_set()) co_return true;
        struct WaitGuard { UdpIngress& s; ~WaitGuard() { s.waiting_=false; if (s.closed_) s.watches_.clear(); } };
        waiting_=true; WaitGuard guard{*this};

        std::vector<std::pair<int,Direction>> ready;
        if (report.backpressured) ready.emplace_back(fd_,Direction::write);
        else if ((!input_pending_ && !replaying_) || (collecting_ && route_pending_ && !route_lookahead_full()))
            ready.emplace_back(fd_,Direction::read);

        auto direct=direct_.native_handles();
        std::size_t blocked_idx=(direct[1]>=0 && backpressured_family_==4) ? 1u : 0u;
        for (std::size_t i=0;i<direct.size();++i) if (direct[i]>=0 && (!pending_reply() || (report.input_backpressured && i==blocked_idx)))
            ready.emplace_back(direct[i],(report.input_backpressured && i==blocked_idx) ? Direction::write : Direction::read);
        for (auto const& relay:aliases_) {
            deadline=std::min(deadline,relay.touched+std::chrono::seconds(60));
            if (!pending_reply()) for (int fd:relay.socket->native_handles())
                if (fd>=0) ready.emplace_back(fd,Direction::read);
        }

        // Keep watches alive for the lifetime of each underlying socket so Windows IOCP
        // never re-duplicates and re-assigns a handle whose kernel object is already bound.
        std::erase_if(watches_,[&](auto const& watch) {
            if (watch.fd==fd_) return false;
            if (std::ranges::find(direct,watch.fd)!=direct.end()) return false;
            return std::ranges::none_of(aliases_,[&](auto const& relay) {
                auto d=relay.socket->native_handles();
                return std::ranges::find(d,watch.fd)!=d.end();
            });
        });
        for (auto [fd,direction]:ready) {
            (void)direction;
            if (std::ranges::find(watches_,fd,&Watch::fd)!=watches_.end()) continue;
            Watch watch{fd,io::udp_socket(context)};
            auto duplicate=platform::duplicate_socket_fd(platform::to_socket_handle(fd));
            if (!duplicate) co_return false;
            if (watch.socket.assign(*duplicate)) {
                platform::close_unadopted_socket(*duplicate);
                co_return false;
            }
            watches_.push_back(std::move(watch));
        }
        auto wait_socket=[](io::udp_socket& socket,Direction direction) -> Wait {
            auto [error]=co_await socket.wait(direction);
            co_return capy::results<std::error_code>{std::error_code{},error};
        };
        auto wait_work=[](capy::async_event& work) -> Wait {
            auto [error]=co_await work.wait();
            co_return capy::results<std::error_code>{std::error_code{},error};
        };
        auto wait_deadline=[](std::chrono::steady_clock::time_point until) -> Wait {
            auto [error]=co_await io::delay(until);
            co_return capy::results<std::error_code>{std::error_code{},error};
        };
        std::vector<Wait> waits;
        waits.reserve(ready.size()+2);
        for (auto [fd,direction]:ready) {
            auto watch=std::ranges::find(watches_,fd,&Watch::fd);
            waits.push_back(wait_socket(watch->socket,direction));
        }
        waits.push_back(wait_work(work_));
        if (deadline!=std::chrono::steady_clock::time_point::max()) waits.push_back(wait_deadline(deadline));
        auto result=co_await capy::when_any(std::move(waits));
        auto winner=std::get_if<1>(&result);
        co_return winner && !winner->second;
    }

    auto UdpIngress::promote_parked() -> void {
        // Count the fixed current packet in the configured packet/byte storage
        // budget (0 = unbounded). One overflow packet can still occupy the parked slot.
        if(!parked_ || (deferred_limit_!=0 && deferred_.size()+1>=deferred_limit_) ||
           (deferred_byte_limit_!=0 && (input_size_+deferred_bytes_>deferred_byte_limit_ ||
            parked_bytes_.size()>deferred_byte_limit_-input_size_-deferred_bytes_)))return;
        DeferredRoute item{parked_bytes_,parked_source_,parked_metadata_};
        deferred_.push_back(std::move(item));deferred_bytes_+=parked_bytes_.size();
        parked_=false;parked_bytes_.clear();parked_metadata_={};
    }
    auto UdpIngress::read_lookahead(UdpIngressStep& report) -> std::expected<void,UdpDirectError> {
        if(route_lookahead_full())return {};
        // Reuse the existing overflow storage as receive scratch. Tail entries
        // copy their exact wire size, so small datagrams do not each retain a
        // 64 KiB scratch allocation.
        parked_bytes_.resize(input_bytes_.size());
        auto rec=platform::try_recvfrom_nonblock(platform::to_socket_handle(fd_),std::as_writable_bytes(std::span(parked_bytes_)));
        if(rec.status==platform::FastIoStatus::would_block) { parked_bytes_.clear(); return {}; }
        if(rec.status!=platform::FastIoStatus::ok) { parked_bytes_.clear(); close(); return std::unexpected(UdpDirectError{rec.error}); }
        report.input=true;
        if(rec.truncated) report.input_error=UdpDirectError{Status::too_large};
        else if(auto source=from_socket_peer(rec.source); !source) report.input_error=UdpDirectError{Status::invalid_address};
        else {
            parked_bytes_.resize(rec.bytes);
            auto packet=association_.admit(*source,parked_bytes_);
            if(!packet)report.input_error=UdpDirectError{packet.error()};
            else {
                parked_source_=*source;
                auto started=std::chrono::steady_clock::now();
                parked_metadata_={.deadline=started+std::chrono::seconds(10),.started=started};
                parked_=true;promote_parked();return {};
            }
        }
        parked_bytes_.clear();return {};
    }
    auto UdpIngress::begin_route_lookahead() -> bool {
        if(closed_ || association_.closed() || !external_route_ || !route_pending_ || collecting_)return false;
        promote_parked();collecting_=true;replaying_=true;wake();return true;
    }
    auto UdpIngress::lookahead_route(std::size_t index) const noexcept -> std::optional<UdpRouteLookahead> {
        if(closed_ || association_.closed() || !route_pending_)return {};
        std::span<std::uint8_t const> wire;UdpPeer source;std::chrono::steady_clock::time_point deadline;
        if(index<deferred_.size()) {
            auto const& item=deferred_[index];wire=item.wire;source=item.source;deadline=item.metadata.deadline;
        } else if(index==deferred_.size() && parked_) {
            wire=parked_bytes_;source=parked_source_;deadline=parked_metadata_.deadline;
        } else return {};
        auto packet=parse_udp_datagram(wire);if(!packet)return {};
        return UdpRouteLookahead{*packet,source,deadline};
    }
    auto UdpIngress::remember_route_sniff(std::optional<std::string> domain,bool matched) -> bool {
        if(closed_ || !route_pending_)return false;
        input_metadata_.quic_inspected=true;
        input_metadata_.quic_matched=matched || domain.has_value();
        input_metadata_.quic_domain=std::move(domain);
        return true;
    }
    auto UdpIngress::remember_lookahead_sniff(std::size_t index,std::optional<std::string> domain,bool matched) -> bool {
        if(closed_ || !route_pending_)return false;
        auto* metadata=index<deferred_.size() ? &deferred_[index].metadata :
            index==deferred_.size() && parked_ ? &parked_metadata_ : nullptr;
        if(!metadata)return false;
        metadata->quic_inspected=true;
        metadata->quic_matched=matched || domain.has_value();
        metadata->quic_domain=std::move(domain);
        return true;
    }
    auto UdpIngress::pending_route() const noexcept -> std::optional<UdpDatagram> {
        if(closed_ || association_.closed() || !route_pending_)return {};
        auto packet=parse_udp_datagram(std::span(input_bytes_).first(input_size_));
        if(!packet)return {};
        return *packet;
    }
    auto UdpIngress::send_pending_direct(corosio::io_context& ctx,bool const& session_closed) -> capy::task<bool> {
        while (!session_closed && !closed_ && protected_route_ && std::chrono::steady_clock::now()<input_metadata_.deadline) {
            auto sent=co_await send_selected(ctx,session_closed,protected_route_->target,0,protected_route_->rule);
            if (sent) co_return true;
            auto* ec=std::get_if<std::error_code>(&sent.error());
            if (!ec || (*ec!=std::errc::resource_unavailable_try_again && *ec!=std::errc::interrupted)) break;
            auto [error]=co_await corosio::delay(std::chrono::milliseconds(5));
            if (error) break;
        }
        co_return false;
    }
    auto UdpIngress::send_selected(corosio::io_context& ctx,bool const& session_closed,UdpPeer candidate,std::size_t outbound,std::optional<std::size_t> rule,
        bool replaced_address,std::uint16_t dial_port)
        -> UdpRouteSend {
        if(closed_ || association_.closed()) {close();return std::unexpected(UdpDirectError{Status::association_closed});}
        auto packet=pending_route();
        if(!packet)return std::unexpected(UdpDirectError{std::make_error_code(std::errc::operation_not_permitted)});
        if(std::chrono::steady_clock::now()>=input_metadata_.deadline)
            return std::unexpected(UdpDirectError{std::make_error_code(std::errc::timed_out)});
        // Only the route decision may replace the target. Leave the original
        // wire packet intact for replay, accounting and tunnel replies.
        if (dial_port) packet->port=dial_port;
        if (replaced_address) {
            if (candidate.address_type!=1 && candidate.address_type!=4)
                return std::unexpected(UdpDirectError{Status::invalid_address});
            packet->address_type=candidate.address_type;
            packet->address_length=candidate.address_type==1 ? 4 : 16;
            std::copy_n(candidate.address.begin(),packet->address_length,packet->address.begin());
        }
        auto checked=net::udp_validate_candidate(udp_target(*packet),udp_endpoint(candidate));
        if(!checked)return std::unexpected(UdpDirectError{checked.error()});
        auto target=udp_peer(*checked);
        if (allow_target_ && !allow_target_(filter_context_,target))
            return std::unexpected(UdpDirectError{UdpRouteError::blocked});
        if(outbound==1)return std::unexpected(UdpDirectError{UdpRouteError::blocked});
        if(outbound>=2) {
            if(!allow_tunnels_)return std::unexpected(UdpDirectError{UdpRouteError::unsupported});
            tunnel_=UdpSelection{target,outbound,rule};route_pending_=false;wake();return {};
        }
        auto selection=protected_route_.value_or(UdpSelection{target,0,rule});
        if (direct_.needs_protection(target))
            return send_protected(ctx,session_closed,selection,packet->data);
        auto sent=send_target(*packet,target,input_metadata_.deadline);
        if (sent) delivered(selection,packet->data.size());
        return sent;
    }
    auto UdpIngress::delivered(UdpSelection const& selection,std::size_t size) -> void {
        route_delivery_(external_route_ && !protected_route_,selection);
        delivery_(true,size,0);
        discard_route();
    }
    auto UdpIngress::send_protected(corosio::io_context& ctx,bool const& session_closed,UdpSelection selection,
        std::span<std::uint8_t const> payload,std::optional<AliasRelay> alias) -> capy::task<UdpRouteSend::Result> {
        if (session_closed || closed_ || association_.closed() || !route_pending_)
            co_return std::unexpected(UdpDirectError{Status::association_closed});
        if (!association_.client_peer()) co_return std::unexpected(UdpDirectError{Status::unauthorized_source});
        auto credit=reserve_bytes(true,payload.size());
        if (!credit) co_return std::unexpected(UdpDirectError{UdpRouteError::blocked});
        // The private alias socket and lease stay in this frame. close() can
        // cancel the wait without invalidating a borrowed vector element.
        struct Pending {
            UdpIngress& owner;
            bool const& stopped;
            std::uint64_t token=0;
            ~Pending() {
                owner.pending_alias_=nullptr;
                if (token) (void)owner.association_.finish_send(token,false);
            }
        } pending{*this,session_closed};
        if (alias) pending_alias_=alias->socket.get();
        else {
            auto token=association_.begin_send(selection.target);
            if (!token) co_return std::unexpected(UdpDirectError{token.error()});
            pending.token=*token;
        }
        auto current=[](void* p) noexcept {
            auto& guard=*static_cast<Pending*>(p);
            return !guard.stopped && !guard.owner.closed_ && guard.owner.route_pending_ &&
                   !guard.owner.association_.closed();
        };
        auto operation=alias
            ? alias->socket->send_protected(ctx,selection.target,payload,input_metadata_.deadline,current,&pending)
            : direct_.send_protected(ctx,selection.target,payload,input_metadata_.deadline,current,&pending);
        auto sent=co_await std::move(operation);
        if (!sent) co_return std::unexpected(UdpDirectError{sent.error()});
        if (alias) {
            pending_alias_=nullptr;
            alias->touched=std::chrono::steady_clock::now();
            aliases_.push_back(std::move(*alias));
        } else {
            auto done=association_.finish_send(std::exchange(pending.token,0),true);
            if (!done) co_return std::unexpected(UdpDirectError{done.error()});
        }
        credit->complete(payload.size());
        delivered(selection,payload.size());
        co_return UdpRouteSend::Result{};
    }

    auto UdpIngress::discard_route() noexcept -> void {
        if(route_pending_) {protected_route_.reset();route_pending_=false;input_pending_=false;input_size_=0;input_metadata_={};wake();}
    }
    auto UdpIngress::replay_deferred() noexcept -> bool {
        if(closed_ || association_.closed() || !replaying_ || collecting_ || input_pending_ || route_pending_ || tunnel_)return false;
        if(!deferred_.empty()) {
            auto& item=deferred_.front();
            std::ranges::copy(item.wire,input_bytes_.begin());input_size_=item.wire.size();input_source_=item.source;input_metadata_=std::move(item.metadata);
            deferred_bytes_-=input_size_;deferred_.pop_front();
        } else if(parked_) {
            std::ranges::copy(parked_bytes_,input_bytes_.begin());input_size_=parked_bytes_.size();input_source_=parked_source_;input_metadata_=std::move(parked_metadata_);
            parked_=false;std::vector<std::uint8_t>{}.swap(parked_bytes_);
        } else {replaying_=false;std::vector<std::uint8_t>{}.swap(parked_bytes_);wake();return false;}
        input_pending_=true;route_pending_=true;
        return true;
    }
    auto UdpIngress::pending_tunnel() const noexcept -> std::optional<UdpTunnelPacket> {
        if (closed_ || association_.closed() || !tunnel_) return {};
        auto packet=parse_udp_datagram(std::span(input_bytes_).first(input_size_));
        if (!packet) return {};
        return UdpTunnelPacket{*packet,tunnel_->target,tunnel_->outbound,input_metadata_.deadline,tunnel_alias_};
    }
    auto UdpIngress::complete_tunnel(bool delivered) noexcept -> void {
        if (!tunnel_) return;
        if (delivered) route_delivery_(external_route_,*tunnel_);
        tunnel_.reset(); tunnel_alias_.reset(); input_pending_=false; input_size_=0; input_metadata_={}; wake();
    }
    auto UdpIngress::reply_route(std::span<std::uint8_t const> payload) -> std::expected<UdpReplyStatus,UdpDirectError> {
        auto packet=pending_route();
        if(!packet)return std::unexpected(UdpDirectError{std::make_error_code(std::errc::operation_not_permitted)});
        packet->data=payload; return queue_reply(*packet,false);
    }
    auto UdpIngress::queue_tunnel_reply(UdpPeer source, std::span<std::uint8_t const> payload, std::size_t outbound) -> std::expected<UdpReplyStatus,UdpDirectError> {
        if ((source.address_type!=1 && source.address_type!=4) || !source.port ||
            (source.address_type==1 && std::ranges::any_of(std::span(source.address).subspan(4),[](auto b){ return b!=0; })))
            return std::unexpected(UdpDirectError{Status::invalid_address});
        UdpDatagram packet; packet.address_type=source.address_type; packet.address_length=source.address_type==1 ? 4 : 16;
        packet.port=source.port; std::copy_n(source.address.begin(),packet.address_length,packet.address.begin()); packet.data=payload;
        return queue_reply(packet,outbound);
    }
    auto UdpIngress::queue_reply(UdpDatagram const& packet, std::size_t outbound) -> std::expected<UdpReplyStatus,UdpDirectError> {
        if (closed_ || association_.closed()) { close(); return std::unexpected(UdpDirectError{Status::association_closed}); }
        if (fd_<0) return std::unexpected(UdpDirectError{std::make_error_code(std::errc::bad_file_descriptor)});
        if (pending_reply()) return UdpReplyStatus::busy;
        auto client=association_.client_peer();
        if (!client) return std::unexpected(UdpDirectError{Status::unauthorized_source});
        auto limit=client->address_type==1 ? std::size_t{65507} : std::size_t{65527};
        if (packet.data.size()>limit-6-packet.address_length-(packet.address_type==3)) return UdpReplyStatus::dropped;
        auto encoded=encode_udp_datagram_into(reply_.wire,packet);
        if (!encoded) return std::unexpected(UdpDirectError{encoded.error()});
        reply_.client=*client;
        reply_.payload_size=packet.data.size();
        reply_.outbound=outbound;
        work_.set();
        return UdpReplyStatus::queued;
    }
}
