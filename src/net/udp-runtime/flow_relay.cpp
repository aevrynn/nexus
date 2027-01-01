module net.udp_flow_relay;
import std;
import capy;
import corosio;
import net.udp_dial;
import net.udp_socket;
import net.principal_bytes;
import net.udp_flow_sessions;
import net.udp_flow_cache;
namespace net::udp_flow {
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
    UdpRelay::~UdpRelay() {
        if (executor_ && executor_->writers) std::terminate();
        clear();
    }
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
        auto& entry=sockets_.at(idx);
        unobserve_fds(entry);
        sockets_.detach(idx);
        if (sockets_.empty()) cursor_=kNull;
        if (entry.protection) {
            // Its writer still borrows the pending socket and payload.
            // A new generation can immediately reuse the session ID.
            entry.protection->detached=true;
            entry.socket.close();
        } else {
            entry.socket.close();
            sockets_.release(idx);
        }
    }
    auto UdpRelay::clear() noexcept -> void {
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        if (executor_ && executor_->writers) {
            while (!sockets_.empty()) close(udp_detail::u64_to_id(sockets_.key_of(sockets_.head())));
        } else {
            for (auto cur=sockets_.head();cur!=kNull;cur=sockets_.next_of(cur)) {
                unobserve_fds(sockets_.at(cur));
                sockets_.at(cur).socket.close();
            }
            sockets_.clear();
        }
        cursor_=kNull;
    }
    auto UdpRelay::send(std::array<std::uint8_t,8> session,UdpPeer target,std::span<std::uint8_t const> payload)
        -> std::expected<void,UdpRelayFailure> {
        auto rc=send_impl(session,target,payload,nullptr,nullptr,Clock::time_point::max());
        if (!rc) return std::unexpected(rc.error());
        return {};
    }
    auto UdpRelay::submit(UdpAccepted& packet,UdpPeer target,net::PrincipalBytes::Reservation& credit,
        Clock::time_point deadline) -> std::expected<UdpSendState,UdpRelayFailure> {
        return send_impl(packet.packet.session_id,target,packet.packet.payload,&packet,&credit,deadline);
    }
    auto UdpRelay::send_impl(std::array<std::uint8_t,8> session,UdpPeer target,std::span<std::uint8_t const> payload,
        UdpAccepted* packet,net::PrincipalBytes::Reservation* credit,Clock::time_point deadline)
        -> std::expected<UdpSendState,UdpRelayFailure> {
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
        auto dest=endpoint(target);
        if (entry.socket.needs_protection(dest)) {
            if (!executor_ || !executor_->context || !packet || !credit) {
                if (fresh) close(session);
                return std::unexpected(system_failure(std::make_error_code(std::errc::operation_not_supported)));
            }
            try {
                auto result=enqueue(idx,target,*packet,*credit,deadline);
                if (!result && fresh) close(session);
                return result;
            } catch (...) {
                if (fresh) close(session);
                throw;
            }
        }
        auto& targets=entry.targets;
        auto pos=std::ranges::lower_bound(targets,target);
        bool const exists=pos!=targets.end() && *pos==target;
        if (!exists) {
            auto reserved=entry.protection && entry.protection->reserved;
            if (max_targets_ && targets.size()+reserved>=max_targets_)
                return std::unexpected(failure(UdpRelayError::target_limit));
            try {
                // The other address family can still send while a new
                // socket awaits protection. Keep a slot for that target.
                if (reserved && targets.capacity()<targets.size()+2) {
                    auto offset=pos-targets.begin();
                    targets.reserve(std::max(targets.size()+2,targets.size()*2));
                    pos=targets.begin()+offset;
                }
                pos=targets.insert(pos,target);
            }
            catch (...) { if (fresh) close(session); throw; }
        }
        auto sent=entry.socket.send(dest,payload);
        if (!sent) {
            auto e=system_failure(sent.error());
            if (!exists) targets.erase(pos);
            if (fresh) close(session);
            else sync_fds(entry, key);
            return std::unexpected(e);
        }
        sync_fds(entry, key);
        return UdpSendState::sent;
    }
    auto UdpRelay::Protection::current(void* owner) noexcept -> bool {
        auto& flow=*static_cast<Protection*>(owner);
        return !flow.detached && flow.session.owner->current(flow.session);
    }
    auto UdpRelay::enqueue(std::uint32_t idx,UdpPeer target,UdpAccepted& packet,net::PrincipalBytes::Reservation& credit,
        Clock::time_point deadline) -> std::expected<UdpSendState,UdpRelayFailure> {
        auto& entry=sockets_.at(idx);
        auto& flow=entry.protection;
        auto size=packet.packet.payload.size()+packet.packet.address.size();
        if (!packet.owner || (flow && (flow->session.generation!=packet.generation || flow->session.owner!=packet.owner)))
            return std::unexpected(system_failure(std::make_error_code(std::errc::operation_canceled)));
        auto launch=!flow;
        if (launch) {
            flow=std::make_unique<Protection>();
            flow->session={packet.packet.session_id,packet.generation,packet.owner};
            flow->first.emplace(Job{target,deadline,std::move(packet.packet),std::move(credit)});
        } else {
            flow->waiting.push_back({target,deadline,std::move(packet.packet),std::move(credit)});
        }
        ++executor_->packets;
        executor_->bytes+=size;
        if (launch) {
            try { start_writer(idx); }
            catch (...) {
                settle(*flow,*flow->first,false);
                flow.reset();
                throw;
            }
        }
        return UdpSendState::queued;
    }
    auto UdpRelay::settle(Protection& flow,Job& job,bool sent) noexcept -> void {
        --executor_->packets;
        executor_->bytes-=job.packet.address.size()+job.packet.payload.size();
        if (sent) {
            job.credit.complete(job.packet.payload.size());
            executor_->delivered(executor_->owner,flow.session,job.packet);
        }
    }
    auto UdpRelay::write_loop(std::uint32_t idx) -> capy::task<> {
        auto& entry=sockets_.at(idx);
        auto& flow=*entry.protection;
        // Never borrow from the growable wait list across a suspension.
        while (Protection::current(&flow)) {
            auto& job=*flow.first;
            auto& targets=entry.targets;
            auto it=std::ranges::lower_bound(targets,job.target);
            bool exists=it!=targets.end() && *it==job.target;
            bool allowed=exists || !max_targets_ || targets.size()<max_targets_;
            bool sent=false;
            if (allowed && Clock::now()<job.deadline) {
                // Reserve before sending. The authorization itself must stay
                // invisible to poll_entry until the protected send succeeds.
                if (!exists && targets.capacity()==targets.size())
                    targets.reserve(std::max<std::size_t>(1,targets.size()*2));
                auto dest=endpoint(job.target);
                if (entry.socket.needs_protection(dest)) {
                    flow.reserved=!exists;
                    auto result=co_await entry.socket.send_protected(*executor_->context,dest,job.packet.payload,
                        job.deadline,Protection::current,&flow);
                    flow.reserved=false;
                    if (flow.detached || !result) co_return;
                    sent=true;
                } else sent=entry.socket.send(dest,job.packet.payload,job.deadline).has_value();
                if (sent && !exists) targets.insert(std::ranges::lower_bound(targets,job.target),job.target);
                sync_fds(entry,sockets_.key_of(idx));
            }
            settle(flow,job,sent);
            if (flow.next==flow.waiting.size()) {
                flow.first.reset();
                co_return;
            }
            job=std::move(flow.waiting[flow.next++]);
        }
    }
    auto UdpRelay::start_writer(std::uint32_t idx) -> void {
        ++executor_->writers;
        try {
            capy::run_async(executor_->context->get_executor(),[this,idx]() noexcept { writer_done(idx); },
                [this,idx](std::exception_ptr) noexcept { writer_done(idx); })(write_loop(idx));
        } catch (...) {
            --executor_->writers;
            throw;
        }
    }
    auto UdpRelay::writer_done(std::uint32_t idx) noexcept -> void {
        auto& entry=sockets_.at(idx);
        auto& flow=*entry.protection;
        --executor_->writers;
        // Another packet can arrive between returning from write_loop and
        // completion dispatch. Resume that queue on the same executor.
        if (!flow.first && !flow.detached && flow.next<flow.waiting.size()) {
            flow.first=std::move(flow.waiting[flow.next++]);
            try { start_writer(idx); return; }
            catch (...) { /* Drop the unsent batch below. */ }
        }
        if (flow.first) settle(flow,*flow.first,false);
        for (;flow.next<flow.waiting.size();++flow.next) settle(flow,flow.waiting[flow.next],false);
        bool detached=flow.detached;
        auto session=flow.session.id;
        entry.protection.reset();
        if (detached) sockets_.release(idx);
        else if (entry.targets.empty()) close(session);
        else sync_fds(entry,sockets_.key_of(idx));
    }
    auto UdpRelay::poll_entry(std::uint32_t idx,ReceiveBuffer& buffer)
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
    auto UdpRelay::poll_into(ReceiveBuffer& buffer,std::optional<std::uint64_t> key)
        -> std::expected<std::optional<RelayView>,UdpRelayFailure> {
        if (key) {
            auto found=sockets_.find(*key);
            if (!found) return std::optional<RelayView>{};
            return poll_entry(*found,buffer);
        }
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        if (sockets_.empty()) return std::optional<RelayView>{};
        auto cur=cursor_!=kNull ? cursor_ : sockets_.head();
        auto count=std::min<std::size_t>(sockets_.size(),64);
        for (std::size_t i=0;i<count;++i) {
            auto next=sockets_.next_of(cur);
            if (next==kNull) next=sockets_.head();
            cursor_=next;
            auto reply=poll_entry(cur,buffer);
            if (!reply) return std::unexpected(reply.error());
            if (*reply) return reply;
            cur=next;
        }
        return std::optional<RelayView>{};
    }
    auto UdpRelay::poll_owned(std::optional<std::uint64_t> key)
        -> std::expected<std::optional<UdpRelayReply>,UdpRelayFailure> {
        ReceiveBuffer buffer;
        auto result=poll_into(buffer,key);
        if (!result) return std::unexpected(result.error());
        if (!*result) return std::optional<UdpRelayReply>{};
        auto const& view=**result;
        return std::optional{UdpRelayReply{view.session,view.source,{view.payload.begin(),view.payload.end()}}};
    }
}
