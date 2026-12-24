export module xudp.server_direct;
import std;
import containers.flat_id_map;
import xudp;
import xudp.server_sessions;
import net.udp_route;
import net.udp_socket;
import net.udp_dial;
import platform.socket_options;
import rules;

export namespace xudp {
    enum class ServerDirectError { closed, stale, invalid, authorization };
    using ServerDirectFailure=std::variant<ServerDirectError,net::UdpRouteError,std::error_code>;
    struct ServerDirectReply { ServerToken token; Address source; std::size_t size=0; };
    // Nonblocking direct-only UDP sockets, one per Mux session. All calls use
    // one executor; the caller resolves domains, preserves frame payload while
    // retrying backpressure, and closes the owner when the stream ends.
    class ServerDirect {
        using Clock=std::chrono::steady_clock;
        struct Slot {
            ServerToken token;
            // A detached socket must not borrow the previous session's binding.
            std::unique_ptr<::platform::SocketBinding> owned_binding;
            net::UdpDialSockets socket;
            GlobalId global{};
            std::size_t user=0;
            bool delivered=false;
            Clock::time_point touched;
            Slot *older=nullptr,*newer=nullptr;
            std::array<int,2> watched{-1,-1};
            Slot(::platform::SocketBinding const* binding,GlobalId id,std::size_t principal)
                : owned_binding(binding && id!=GlobalId{} ? std::make_unique<::platform::SocketBinding>(*binding) : nullptr),
                  socket(owned_binding ? owned_binding.get() : binding),global(id),user(principal) {}
        };
    public:
        // One owner per authenticated inbound profile. Only detached sockets
        // are eligible. Concurrent connections never share an active socket.
        class Handover {
            friend class ServerDirect;
            std::mutex mutex_;
            std::vector<std::unique_ptr<Slot>> idle_;
            static constexpr auto grace=std::chrono::seconds(30);
            static constexpr std::size_t max_idle=64;
            auto sweep(Clock::time_point now) -> void {
                std::erase_if(idle_,[&](auto const& item){return now-item->touched>=grace;});
            }
            auto take(GlobalId id,std::size_t user,::platform::SocketBinding const* binding,Clock::time_point now)
                    -> std::unique_ptr<Slot> {
                std::lock_guard lock(mutex_);
                sweep(now);
                for (auto it=idle_.begin();it!=idle_.end();++it) {
                    auto& saved=**it;
                    if (saved.user!=user || saved.global!=id || bool(saved.owned_binding)!=bool(binding) ||
                        (binding && *saved.owned_binding!=*binding)) continue;
                    auto result=std::move(*it);
                    idle_.erase(it);
                    result->older=result->newer=nullptr;
                    result->watched={-1,-1};
                    result->delivered=false;
                    return result;
                }
                return {};
            }
            auto put(std::unique_ptr<Slot> slot,Clock::time_point now) noexcept -> void {
                try {
                    std::lock_guard lock(mutex_);
                    sweep(now);
                    if (now-slot->touched>=grace) return;
                    for (auto& saved:idle_) if (saved->user==slot->user && saved->global==slot->global) {
                        if (saved->touched<slot->touched) saved=std::move(slot);
                        return;
                    }
                    if (idle_.size()==max_idle) idle_.erase(idle_.begin());
                    idle_.push_back(std::move(slot));
                } catch (...) {} // Handover is optional even under memory pressure.
            }
        };
        auto enable_handover(Handover& owner,std::size_t user) noexcept -> void {
            handover_=&owner; user_=user;
        }
    private:
        Handover* handover_=nullptr;
        std::size_t user_=0;
        // Slot storage stays stable across vector growth and swap removal.
        Slot *oldest_=nullptr,*newest_=nullptr;
        auto unlink(Slot& slot) noexcept -> void {
            if (slot.older) slot.older->newer=slot.newer; else oldest_=slot.newer;
            if (slot.newer) slot.newer->older=slot.older; else newest_=slot.older;
        }
        auto touch(Slot& slot,Clock::time_point now) noexcept -> void {
            slot.touched=now;
            if (&slot==newest_) return;
            if (slot.newer) unlink(slot);
            slot.older=newest_;
            slot.newer=nullptr;
            if (newest_) newest_->newer=&slot; else oldest_=&slot;
            newest_=&slot;
        }
        ::rules::RouteProgram const& policy_;
        ::platform::SocketBinding const* binding_;
        std::optional<net::UdpEndpoint> source_;
        std::optional<std::string_view> auth_user_;
        ServerSessions sessions_;
        std::vector<std::unique_ptr<Slot>> slots_;
        containers::FlatIdMap<std::uint16_t, std::size_t> slot_index_;
        std::size_t cursor_=0;
        static constexpr auto clean=std::numeric_limits<std::size_t>::max();
        std::size_t first_dirty_=clean;
        bool closed_=false;
        auto find_slot(ServerToken token) noexcept -> Slot* {
            auto it=slot_index_.find(token.id);
            if (it==slot_index_.end()) return nullptr;
            auto* slot=slots_[it->second].get();
            return slot->token==token ? slot : nullptr;
        }
        static auto to_address(net::UdpEndpoint const& peer) noexcept -> Address {
            Address out; out.family=peer.family==4 ? Family::ipv4 : Family::ipv6;
            out.length=peer.family==4 ? 4 : 16; out.port=peer.port;
            std::copy_n(peer.address.begin(),out.length,out.bytes.begin()); return out;
        }
        static auto route_target(Address const& target) noexcept -> std::optional<net::UdpTarget> {
            namespace n=net;
            auto kind=target.family==Family::ipv4 ? n::UdpTargetKind::ipv4 :
                target.family==Family::ipv6 ? n::UdpTargetKind::ipv6 : n::UdpTargetKind::domain;
            if ((kind==n::UdpTargetKind::ipv4 && target.length!=4) ||
                (kind==n::UdpTargetKind::ipv6 && target.length!=16) ||
                (kind==n::UdpTargetKind::domain && !target.length)) return {};
            return n::UdpTarget{kind,std::span{target.bytes}.first(target.length),target.port};
        }
    public:
        // auth_user is borrowed for the lifetime of this stream owner.
        ServerDirect(::rules::RouteProgram const& policy,std::size_t limit,net::UdpEndpoint const* source=nullptr,
                     std::optional<std::string_view> auth_user={},::platform::SocketBinding const* binding=nullptr)
            : policy_(policy),binding_(binding),source_(source ? std::optional(*source) : std::nullopt),auth_user_(auth_user),sessions_(limit) {
            slots_.reserve(std::min<std::size_t>(limit ? limit : 16,16));
            slot_index_.reserve(std::min<std::size_t>(limit ? limit : 16,16));
        }
        ServerDirect(ServerDirect const&)=delete;
        auto operator=(ServerDirect const&) -> ServerDirect& = delete;
        [[nodiscard]] auto receive(Frame const& frame,Clock::time_point now=Clock::now()) -> ServerEvent {
            // Pre-allocate slot, vector, and hash index storage before mutating
            // sessions_ so post-open insertion cannot throw.
            std::unique_ptr<Slot> created;
            if (!closed_ && frame.kind==Kind::open) {
                if (slots_.size()==slots_.capacity())
                    slots_.reserve(std::max<std::size_t>(16,slots_.capacity()*2));
                slot_index_.prepare_insert();
                auto id=handover_ && frame.has_data ? frame.global_id.value_or(GlobalId{}) : GlobalId{};
                if (id!=GlobalId{}) created=handover_->take(id,user_,binding_,now);
                if (!created) created=std::make_unique<Slot>(binding_,id,user_);
            }
            auto event=sessions_.receive(frame);
            if (event.action==ServerAction::opened) {
                auto idx=slots_.size();
                created->token=event.token; touch(*created,now);
                if (created->socket.native_handles()!=std::array<int,2>{-1,-1}) first_dirty_=std::min(first_dirty_,idx);
                slots_.push_back(std::move(created));
                slot_index_.emplace(event.token.id,idx);
            } else if (event.action==ServerAction::ended) {
                if (auto it=slot_index_.find(event.token.id); it!=slot_index_.end()) {
                    auto idx=it->second;
                    if (slots_[idx]->token==event.token) {
                        // Closing the last socket handle removes its epoll entry.
                        // A swapped-in slot may still need registration.
                        if (watches_dirty()) first_dirty_=std::min(first_dirty_,idx);
                        unlink(*slots_[idx]);
                        slot_index_.erase(it);
                        auto last=slots_.size()-1;
                        if (idx!=last) {
                            slots_[idx]=std::move(slots_[last]);
                            if (auto moved=slot_index_.find(slots_[idx]->token.id); moved!=slot_index_.end())
                                moved->second=idx;
                        }
                        slots_.pop_back();
                    }
                }
                if (slots_.empty()) cursor_=0; else cursor_%=slots_.size();
            } else if (event.action==ServerAction::datagram) {
                if (auto* slot=find_slot(event.token)) touch(*slot,now);
            }
            return event;
        }
        [[nodiscard]] auto contains(ServerToken token) noexcept -> bool { return !closed_ && find_slot(token)!=nullptr; }
        [[nodiscard]] auto oldest_activity() const noexcept -> std::optional<Clock::time_point> {
            if (oldest_) return oldest_->touched;
            return {};
        }
        // Remove at most one idle session; the caller serializes this with I/O
        // and sends an end to the peer. Time moving backwards never expires it.
        [[nodiscard]] auto expire_one(Clock::time_point now,Clock::duration idle) -> std::optional<ServerToken> {
            if (closed_ || idle<=Clock::duration::zero()) return {};
            if (!oldest_ || now<oldest_->touched || now-oldest_->touched<idle) return {};
            auto token=oldest_->token;
            auto event=receive(Frame{token.id,Kind::end},now);
            return event.action==ServerAction::ended && event.token==token ? std::optional{token} : std::nullopt;
        }
        [[nodiscard]] auto preflight(Address const& target) const -> std::expected<void,ServerDirectFailure> {
            if (closed_) return std::unexpected(ServerDirectFailure{ServerDirectError::closed});
            auto packet=route_target(target); if (!packet) return std::unexpected(ServerDirectFailure{ServerDirectError::invalid});
            auto result=net::udp_preflight(policy_,*packet,source_ ? &*source_ : nullptr,auth_user_);
            if (!result) return std::unexpected(ServerDirectFailure{result.error()});
            return {};
        }
        [[nodiscard]] auto send(ServerToken token,Address const& target,net::UdpEndpoint candidate,std::span<std::uint8_t const> payload)
            -> std::expected<void,ServerDirectFailure> {
            if (closed_) return std::unexpected(ServerDirectFailure{ServerDirectError::closed});
            auto* slot=find_slot(token); if (!slot) return std::unexpected(ServerDirectFailure{ServerDirectError::stale});
            auto packet=route_target(target);
            if (!packet) return std::unexpected(ServerDirectFailure{ServerDirectError::invalid});
            auto selected=net::udp_route(policy_,*packet,candidate,source_ ? &*source_ : nullptr,auth_user_);
            if (!selected) return std::unexpected(ServerDirectFailure{selected.error()});
            auto before=slot->socket.native_handles();
            auto written=slot->socket.send(*selected,payload);
            if (before!=slot->socket.native_handles())
                first_dirty_=std::min(first_dirty_,slot_index_.find(token.id)->second);
            if (!written) return std::unexpected(ServerDirectFailure{written.error()});
            if (!sessions_.sent(token,to_address(*selected))) { close(); return std::unexpected(ServerDirectFailure{ServerDirectError::authorization}); }
            slot->delivered=true;
            touch(*slot,Clock::now());
            return {};
        }
        // At most one datagram is consumed per call, including unauthorized or
        // oversized data. Bytes in buffer are valid only until the next poll.
        [[nodiscard]] auto poll(std::span<std::uint8_t> buffer,bool* dropped=nullptr,
                                std::optional<std::uint16_t> ready={})
            -> std::expected<std::optional<ServerDirectReply>,ServerDirectFailure> {
            if (dropped) *dropped=false;
            if (closed_) return std::unexpected(ServerDirectFailure{ServerDirectError::closed});
            if (slots_.empty()) return std::optional<ServerDirectReply>{};
            // Max UDP payload is 65527 B (IPv6) / 65507 B (IPv4); a >=65535 B buffer cannot truncate valid UDP.
            bool const full_datagram_buffer = buffer.size() >= 65535;
            auto start=cursor_, count=slots_.size();
            if (ready) {
                auto it=slot_index_.find(*ready);
                if (it==slot_index_.end()) return std::optional<ServerDirectReply>{};
                start=it->second;
                count=1;
            }
            for (std::size_t i=0;i<count;++i) {
                auto index=(start+i)%slots_.size(); auto& slot=*slots_[index];
                if (full_datagram_buffer) {
                    auto packet=slot.socket.receive(buffer);
                    if (!packet) return std::unexpected(ServerDirectFailure{packet.error()});
                    if (!*packet) continue;
                    auto metadata=**packet;
                    cursor_=(index+1)%slots_.size();
                    auto source=to_address(metadata.source);
                    if (!metadata.valid || !sessions_.accepts(slot.token,source)) {
                        if (dropped) *dropped=true; return std::optional<ServerDirectReply>{};
                    }
                    touch(slot,Clock::now());
                    return std::optional{ServerDirectReply{slot.token,source,metadata.size}};
                }
                auto packet=slot.socket.peek(buffer); if (!packet) return std::unexpected(ServerDirectFailure{packet.error()});
                if (!*packet) continue;
                auto metadata=**packet; auto consumed=slot.socket.consume();
                if (!consumed) return std::unexpected(ServerDirectFailure{consumed.error()});
                if (!*consumed) continue;
                cursor_=(index+1)%slots_.size();
                auto source=to_address(metadata.source);
                if (!metadata.valid || **consumed!=metadata.size || !sessions_.accepts(slot.token,source)) {
                    if (dropped) *dropped=true; return std::optional<ServerDirectReply>{};
                }
                touch(slot,Clock::now());
                return std::optional{ServerDirectReply{slot.token,source,metadata.size}};
            }
            return std::optional<ServerDirectReply>{};
        }
        [[nodiscard]] auto empty() const noexcept -> bool { return slots_.empty(); }
        [[nodiscard]] auto multiple() const noexcept -> bool { return slots_.size()>1; }
        [[nodiscard]] auto watches_dirty() const noexcept -> bool { return first_dirty_!=clean; }
        template<class Fn>
        auto sync_watches(Fn&& add) -> void {
            auto start=std::exchange(first_dirty_,clean);
            for (auto i=start;i<slots_.size();++i) {
                auto& slot=*slots_[i];
                auto handles=slot.socket.native_handles();
                for (std::size_t j=0;j<handles.size();++j) {
                    int fd=handles[j];
                    if (slot.watched[j]==fd) continue;
                    if (fd<0 || add(fd,slot.token.id)) slot.watched[j]=fd;
                    else first_dirty_=std::min(first_dirty_,i);
                }
            }
        }
        auto close(Clock::time_point now=Clock::now()) noexcept -> void {
            if (closed_) return;
            closed_=true;
            oldest_=newest_=nullptr;
            if (handover_) for (auto& slot:slots_) {
                if (slot->delivered && slot->global!=GlobalId{}) handover_->put(std::move(slot),now);
            }
            slot_index_.clear(); slots_.clear(); sessions_.close();
        }
    };
}
