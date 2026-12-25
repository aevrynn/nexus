module shadowsocks.udp_relay;
import std;
namespace shadowsocks {
    namespace {
        auto failure(UdpRelayError kind) -> UdpRelayFailure { return {kind,{}}; }
        auto system_failure(std::error_code error) -> UdpRelayFailure { return {UdpRelayError::system,error}; }
        auto valid(UdpPeer const& peer) -> bool {
            return peer.port && std::ranges::any_of(peer.address,[](auto b){return b!=0;}) && (peer.family==6 || (peer.family==4 &&
                std::ranges::none_of(std::span{peer.address}.subspan(4),[](auto b){return b!=0;})));
        }
        auto endpoint(UdpPeer const& peer) -> net::UdpEndpoint { return {peer.family,peer.address,peer.port}; }
        auto peer(net::UdpEndpoint const& source) -> UdpPeer { return {source.family,source.address,source.port}; }
    }
    UdpRelay::~UdpRelay() { clear(); }
    auto UdpRelay::sync_fds(Entry& entry, std::uint64_t key) noexcept -> void {
        if (!fd_observer_.opened) return;
        auto fds = entry.socket.native_handles();
        for (std::size_t i = 0; i < 2; ++i) {
            if (fds[i] >= 0 && fds[i] != entry.observed_fds[i]) {
                if (entry.observed_fds[i] >= 0 && fd_observer_.closing)
                    fd_observer_.closing(fd_observer_.owner, entry.observed_fds[i]);
                entry.observed_fds[i] = fds[i];
                fd_observer_.opened(fd_observer_.owner, fds[i], key);
            }
        }
    }
    auto UdpRelay::unobserve_fds(Entry& entry) noexcept -> void {
        for (int& fd : entry.observed_fds) {
            if (fd >= 0) {
                if (fd_observer_.closing) fd_observer_.closing(fd_observer_.owner, fd);
                fd = -1;
            }
        }
    }
    auto UdpRelay::observe_fds(UdpRelayFdObserver observer) noexcept -> void {
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        for (auto cur=sockets_.head();cur!=kNull;cur=sockets_.next_of(cur))
            sockets_.at(cur).observed_fds={-1,-1};
        fd_observer_=observer;
        if (fd_observer_.opened) {
            for (auto cur=sockets_.head();cur!=kNull;cur=sockets_.next_of(cur))
                sync_fds(sockets_.at(cur), sockets_.key_of(cur));
        }
    }
    auto UdpRelay::close(std::array<std::uint8_t,8> session) noexcept -> void {
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        auto found=sockets_.find(udp_detail::id_to_u64(session));
        if (!found) return;
        auto idx=*found;
        if (cursor_==idx) {
            auto next=sockets_.next_of(idx);
            cursor_=(next!=kNull) ? next : (sockets_.head()!=idx ? sockets_.head() : kNull);
        }
        unobserve_fds(sockets_.at(idx));
        sockets_.at(idx).socket.close();
        sockets_.erase(idx);
        if (sockets_.empty()) cursor_=kNull;
    }
    auto UdpRelay::clear() noexcept -> void {
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        for (auto cur=sockets_.head();cur!=kNull;cur=sockets_.next_of(cur)) {
            unobserve_fds(sockets_.at(cur));
            sockets_.at(cur).socket.close();
        }
        sockets_.clear();
        cursor_=kNull;
    }
    auto UdpRelay::send(std::array<std::uint8_t,8> session,UdpPeer target,std::span<std::uint8_t const> payload)
        -> std::expected<void,UdpRelayFailure> {
        if (!valid(target) || (target.family==6 && std::ranges::all_of(std::span{target.address}.first<10>(),[](auto byte){return byte==0;}) && target.address[10]==255 && target.address[11]==255))
            return std::unexpected(failure(UdpRelayError::invalid_target));
        auto const key=udp_detail::id_to_u64(session);
        auto found=sockets_.find(key);
        bool fresh=!found.has_value();
        std::uint32_t idx=0;
        if (fresh) {
            if (max_sessions_>0 && sockets_.size()>=max_sessions_) return std::unexpected(failure(UdpRelayError::session_limit));
            idx=sockets_.emplace_back(key,binding_);
        } else {
            idx=*found;
        }
        auto& entry=sockets_.at(idx);
        auto& targets=entry.targets;
        auto pos=std::ranges::lower_bound(targets,target);
        bool const exists=pos!=targets.end() && *pos==target;
        if (max_targets_>0 && !exists && targets.size()>=max_targets_) return std::unexpected(failure(UdpRelayError::target_limit));
        if (!exists) {
            try { pos=targets.insert(pos,target); }
            catch (...) { if (fresh) close(session); throw; }
        }
        auto sent=entry.socket.send(endpoint(target),payload);
        if (!sent) {
            auto e=system_failure(sent.error());
            if (!exists) targets.erase(pos);
            if (fresh) close(session);
            else sync_fds(entry, key);
            return std::unexpected(e);
        }
        sync_fds(entry, key);
        return {};
    }
    auto UdpRelay::poll_entry_view(std::uint32_t idx, std::span<std::uint8_t> buffer)
        -> std::expected<std::optional<RelayView>,UdpRelayFailure> {
        auto& entry=sockets_.at(idx);
        auto const session=udp_detail::u64_to_id(sockets_.key_of(idx));
        auto received=entry.socket.receive(buffer);
        if (!received) {
            auto error=system_failure(received.error());
            close(session);
            return std::unexpected(error);
        }
        if (!*received || !(**received).valid) return std::optional<RelayView>{};
        auto const& packet=**received;
        auto source=peer(packet.source);
        if (!std::ranges::binary_search(entry.targets,source)) return std::optional<RelayView>{};
        return std::optional{RelayView{session,source,{buffer.data(),packet.size}}};
    }
    auto UdpRelay::poll_view() -> std::expected<std::optional<RelayView>,UdpRelayFailure> {
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        if (sockets_.empty()) return std::optional<RelayView>{};
        thread_local std::array<std::uint8_t,65536> buffer;
        auto cur=cursor_!=kNull ? cursor_ : sockets_.head();
        auto count=std::min<std::size_t>(sockets_.size(),64);
        for (std::size_t i=0;i<count;++i) {
            auto next=sockets_.next_of(cur);
            if (next==kNull) next=sockets_.head();
            cursor_=next;
            auto reply=poll_entry_view(cur,buffer);
            if (!reply) return std::unexpected(reply.error());
            if (*reply) return reply;
            cur=next;
        }
        return std::optional<RelayView>{};
    }
    auto UdpRelay::poll_session_view(std::uint64_t key)
        -> std::expected<std::optional<RelayView>,UdpRelayFailure> {
        auto found=sockets_.find(key);
        if (!found) return std::optional<RelayView>{};
        thread_local std::array<std::uint8_t,65536> buffer;
        return poll_entry_view(*found,buffer);
    }
    auto UdpRelay::poll_session(std::uint64_t key) -> std::expected<std::optional<UdpRelayReply>,UdpRelayFailure> {
        auto result=poll_session_view(key);
        if (!result) return std::unexpected(result.error());
        if (!*result) return std::optional<UdpRelayReply>{};
        auto const& view=**result;
        return std::optional{UdpRelayReply{view.session,view.source,{view.payload.begin(),view.payload.end()}}};
    }
    auto UdpRelay::poll() -> std::expected<std::optional<UdpRelayReply>,UdpRelayFailure> {
        auto result=poll_view();
        if (!result) return std::unexpected(result.error());
        if (!*result) return std::optional<UdpRelayReply>{};
        auto const& view=**result;
        return std::optional{UdpRelayReply{view.session,view.source,{view.payload.begin(),view.payload.end()}}};
    }
}
