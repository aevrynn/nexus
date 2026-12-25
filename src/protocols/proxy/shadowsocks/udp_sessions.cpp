module shadowsocks.udp_sessions;
import net.principal_bytes;
import std;
import crypto;
namespace shadowsocks {
    auto UdpRequestStorage::take(UdpPacketView const& view) -> UdpPacket {
        address_.assign(view.address.begin(),view.address.end());
        payload_.assign(view.payload.begin(),view.payload.end());
        return {view.session_id,view.packet_id,view.timestamp,view.client_session,std::move(address_),std::move(payload_)};
    }
    auto UdpRequestStorage::reclaim(UdpPacket& packet) noexcept -> void {
        auto release=[](auto& spare,auto& bytes) {
            if (bytes.capacity()>2048 || bytes.capacity()<=spare.capacity()) return;
            crypto::cleanse(bytes);
            bytes.clear();
            spare=std::move(bytes);
        };
        release(address_,packet.address);
        release(payload_,packet.payload);
    }
    UdpServerSessions::~UdpServerSessions() { psk_state_.clear(); }
    auto UdpServerSessions::touch_order(std::uint32_t idx) noexcept -> void {
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        auto const ts=entries_.at(idx).last;
        auto const h=entries_.head();
        if (h==kNull || idx==h) return;
        if (ts>=entries_.at(h).last) { entries_.promote(idx); return; }
        auto cur=entries_.prev_of(idx);
        if (cur==kNull || entries_.at(cur).last>=ts) return;
        while (cur!=kNull && entries_.at(cur).last<ts) cur=entries_.prev_of(cur);
        entries_.move_before(idx,cur==kNull ? h : entries_.next_of(cur));
    }
    auto UdpServerSessions::advance(Clock::time_point now,std::uint64_t wall) -> bool {
        if (last_ && now<*last_) return false;
        if (last_) {
            auto elapsed=std::chrono::duration_cast<std::chrono::seconds>(now-anchor_mono_).count();
            bool regressed = wall < anchor_wall_;
            std::uint64_t delta = regressed ? 0 : (wall - anchor_wall_);
            auto seconds = static_cast<std::uint64_t>(elapsed);
            regressed = regressed || (seconds > delta && seconds - delta > 1);
            if (regressed || wall < last_wall_) {
                if (!recovery_anchor_) { recovery_anchor_ = {now, wall}; return false; }
                auto rec_mono = std::chrono::duration_cast<std::chrono::seconds>(now - recovery_anchor_->first).count();
                if (rec_mono < 0 || wall < recovery_anchor_->second) { recovery_anchor_ = {now, wall}; return false; }
                auto rec_mono_u = static_cast<std::uint64_t>(rec_mono);
                auto rec_wall = wall - recovery_anchor_->second;
                if (rec_mono_u > rec_wall && rec_mono_u - rec_wall > 1) { recovery_anchor_ = {now, wall}; return false; }
                if (rec_mono_u < 62 || rec_wall < 62 || wall < last_wall_ || wall - last_wall_ < 62) return false;
                anchor_mono_ = now; anchor_wall_ = wall; recovery_anchor_.reset();
            } else {
                recovery_anchor_.reset();
                if (delta > seconds) { anchor_mono_ = now; anchor_wall_ = wall; }
            }
        } else { anchor_mono_=now; anchor_wall_=wall; recovery_anchor_.reset(); }
        last_=now; last_wall_=wall;
        return true;
    }
    auto UdpServerSessions::receive(std::span<std::uint8_t const> psk,std::span<std::uint8_t const> wire,
        UdpPeer peer,Clock::time_point now,std::uint64_t wall,UdpReceiveScope scope)
        -> std::expected<UdpAccepted,UdpSessionError> {
        if ((peer.family!=4 && peer.family!=6) || !peer.port ||
            (peer.family==4 && std::ranges::any_of(std::span{peer.address}.subspan(4),[](auto byte){return byte!=0;})))
            return std::unexpected(UdpSessionError::invalid_peer);
        if (psk_state_.valid() && !psk_state_.matches(psk))
            return std::unexpected(UdpSessionError::key_mismatch);
        if (scope.identity && method_!=CipherMethod::aes) return std::unexpected(UdpSessionError::packet);
        UdpPacketBuffer buffer;
        std::expected<UdpPacketView,UdpPacketError> packet=std::unexpected(UdpPacketError::crypto);
        std::optional<std::uint32_t> found;
        if (psk_state_.valid() && method_==CipherMethod::aes) {
            std::array<std::uint8_t,16> header;
            if (scope.identity) {
                header=scope.identity->header;
            } else {
                if (wire.size()<udp_cipher_overhead(CipherMethod::aes) || wire.size()>65535 ||
                    !psk_state_.decrypt_header(wire.first<16>(),header))
                    return std::unexpected(UdpSessionError::packet);
                wire=wire.subspan(16);
            }
            // The authenticated packet takes its ID from the same header.
            // Lookup may select a cached context, but cannot mutate the entry.
            std::array<std::uint8_t,8> sid;
            std::memcpy(sid.data(),header.data(),sid.size());
            found=entries_.find(udp_detail::id_to_u64(sid));
            auto const* cached=found ? &entries_.at(*found).rx_aead : nullptr;
            packet=decode_udp_aes_body_view(buffer,psk_state_,header,wire,UdpDirection::client,wall,{},cached);
        } else {
            if (scope.identity) packet=decode_udp_identity_view(buffer,psk,scope.identity->header,wire,wall);
            else if (psk_state_.valid()) packet=decode_udp_packet_view(buffer,psk_state_,UdpDirection::client,wire,wall,{});
            else packet=decode_udp_packet_view(buffer,psk,UdpDirection::client,wire,wall,{},method_);
            if (packet) found=entries_.find(udp_detail::id_to_u64(packet->session_id));
        }
        if (!packet) return std::unexpected(UdpSessionError::packet);
        auto const sid_key=udp_detail::id_to_u64(packet->session_id);
        if (issued_server_ids_.contains(sid_key)) return std::unexpected(UdpSessionError::session_id_conflict);
        bool fresh=!found.has_value();
        auto const* byte_budget=scope.identity ? scope.identity->byte_budget : nullptr;
        if ((fresh && !scope.allow_new) || (!fresh && (entries_.at(*found).listener_generation!=scope.listener_generation ||
            entries_.at(*found).byte_budget!=byte_budget)))
            return std::unexpected(UdpSessionError::other_listener_generation);
        if (!psk_state_.valid()) {
            if (!psk_state_.reset(psk,method_)) return std::unexpected(UdpSessionError::packet);
        }
        if (!advance(now,wall)) return std::unexpected(UdpSessionError::time_reversed);
        if (!fresh && entries_.at(*found).retired) return std::unexpected(UdpSessionError::missing);
        std::uint32_t idx=0;
        if (fresh) {
            if (capacity_>0 && entries_.size()>=capacity_) return std::unexpected(UdpSessionError::full);
            if (generations_exhausted_) return std::unexpected(UdpSessionError::exhausted);
            std::shared_ptr<void> lease;
            if (scope.identity && scope.identity->acquire) {
                lease=scope.identity->acquire(scope.identity->principal);
                if (!lease) return std::unexpected(UdpSessionError::admission);
            }
            idx=entries_.emplace_front(sid_key);
            auto& entry=entries_.at(idx);
            entry.principal_lease=std::move(lease);
            entry.byte_budget=byte_budget;
            entry.generation=next_generation_;
            entry.listener_generation=scope.listener_generation;
            if (method_==CipherMethod::aes) (void)psk_state_.init_session_aead(packet->session_id,entry.rx_aead);
            if (next_generation_==std::numeric_limits<std::uint64_t>::max()) generations_exhausted_=true;
            else ++next_generation_;
        } else {
            idx=*found;
        }
        auto& entry=entries_.at(idx);
        auto replay=entry.replay.commit(packet->packet_id);
        if (replay==UdpReplayResult::duplicate) return std::unexpected(UdpSessionError::duplicate);
        if (replay==UdpReplayResult::too_old) return std::unexpected(UdpSessionError::too_old);
        entry.peer=peer; entry.last=now;
        touch_order(idx);
        return UdpAccepted{scope.storage ? scope.storage->take(*packet) : packet->own(),fresh,entry.generation,this,peer,
            scope.identity ? std::optional(scope.identity->user) : std::nullopt};
    }
    auto UdpServerSessions::allocate_server_id(std::array<std::uint8_t,8> client)
        -> std::expected<std::array<std::uint8_t,8>,UdpSessionError> {
        if (!next_server_id_ && !server_ids_exhausted_) {
            std::array<std::uint8_t,8> seed{};
            if (!::crypto::random_bytes(seed)) return std::unexpected(UdpSessionError::random);
            std::uint64_t value=0;
            for (auto byte:seed) value=(value<<8)|byte;
            next_server_id_=value;
        }
        while (!server_ids_exhausted_) {
            auto value=*next_server_id_;
            if (value==std::numeric_limits<std::uint64_t>::max()) server_ids_exhausted_=true;
            else ++*next_server_id_;
            std::array<std::uint8_t,8> id{};
            for (std::size_t i=0;i<8;++i) id[i]=static_cast<std::uint8_t>(value>>(56-8*i));
            auto const id_key=udp_detail::id_to_u64(id);
            if (id!=client && !entries_.find(id_key) && !issued_server_ids_.contains(id_key)) return id;
        }
        return std::unexpected(UdpSessionError::exhausted);
    }
    auto UdpServerSessions::response(std::span<std::uint8_t const> psk,std::array<std::uint8_t,8> client,
        std::span<std::uint8_t const> address,std::span<std::uint8_t const> payload,
        std::span<std::uint8_t const> padding,Clock::time_point now,std::uint64_t wall)
        -> std::expected<UdpResponse,UdpSessionError> {
        if (psk_state_.valid() && !psk_state_.matches(psk))
            return std::unexpected(UdpSessionError::key_mismatch);
        auto found=entries_.find(udp_detail::id_to_u64(client));
        if (!found || entries_.at(*found).retired) return std::unexpected(UdpSessionError::missing);
        return encode_response(*found,address,payload,padding,now,wall,{});
    }
    auto UdpServerSessions::response_from(UdpResponse& output,std::span<std::uint8_t const> psk,
        std::array<std::uint8_t,8> client,UdpPeer source,std::span<std::uint8_t const> payload,
        Clock::time_point now,std::uint64_t wall,std::uint64_t listener_generation) -> std::expected<bool,UdpSessionError> {
        auto found=entries_.find(udp_detail::id_to_u64(client));
        if (!found || entries_.at(*found).retired || !entries_.at(*found).peer.port ||
            entries_.at(*found).listener_generation!=listener_generation)
            return std::unexpected(UdpSessionError::missing);
        if ((source.family!=4 && source.family!=6) || !source.port ||
            std::ranges::all_of(source.address,[](auto b){return b==0;}) ||
            (source.family==4 && std::ranges::any_of(std::span(source.address).subspan(4),[](auto b){return b!=0;})))
            return std::unexpected(UdpSessionError::invalid_peer);
        auto const size=source.family==4 ? 4u : 16u;
        auto const limit=entries_.at(*found).peer.family==4 ? std::size_t{65507} : std::size_t{65527};
        auto const overhead=udp_cipher_overhead(method_)+19+size+3;
        if (payload.size()>limit-overhead) return false;
        if (!psk_state_.matches(psk)) return std::unexpected(UdpSessionError::key_mismatch);
        std::array<std::uint8_t,19> address;
        address[0]=source.family==4 ? 1 : 4;
        std::copy_n(source.address.begin(),size,address.begin()+1);
        address[size+1]=static_cast<std::uint8_t>(source.port>>8);
        address[size+2]=static_cast<std::uint8_t>(source.port);
        // Keep the old wire alive when a caller forwards a slice of it.
        auto const less=std::less<std::uint8_t const*>{};
        bool const overlaps=!payload.empty() && !output.wire.empty() &&
            less(output.wire.data(),payload.data()+payload.size()) && less(payload.data(),output.wire.data()+output.wire.size());
        auto response=encode_response(*found,std::span(address).first(size+3),payload,{},now,wall,
            overlaps ? std::vector<std::uint8_t>{} : std::move(output.wire));
        if (!response) return std::unexpected(response.error());
        output=std::move(*response);
        return true;
    }
    auto UdpServerSessions::encode_response(std::uint32_t idx,std::span<std::uint8_t const> address,
        std::span<std::uint8_t const> payload,std::span<std::uint8_t const> padding,
        Clock::time_point now,std::uint64_t wall,std::vector<std::uint8_t> storage)
        -> std::expected<UdpResponse,UdpSessionError> {
        auto& entry=entries_.at(idx);
        if (!entry.peer.port) return std::unexpected(UdpSessionError::missing);
        auto const client=udp_detail::u64_to_id(entries_.key_of(idx));
        if (!advance(now,wall)) return std::unexpected(UdpSessionError::time_reversed);
        if (!entry.server_id) {
            auto id=allocate_server_id(client);
            if (!id) return std::unexpected(id.error());
            entry.server_id=*id;
            // If allocation fails, do not retain an ID that could be used
            // without being recorded. The consumed allocator ID is not reused.
            try { issued_server_ids_.insert(udp_detail::id_to_u64(*entry.server_id)); }
            catch (...) { entry.server_id.reset(); throw; }
            if (method_==CipherMethod::aes) (void)psk_state_.init_session_aead(*entry.server_id,entry.tx_aead);
        }
        if (entry.exhausted) return std::unexpected(UdpSessionError::exhausted);
        auto packet_id=entry.next_packet;
        if (packet_id==std::numeric_limits<std::uint64_t>::max()) entry.exhausted=true;
        else ++entry.next_packet;
        UdpPacketView packet{*entry.server_id,packet_id,wall,client,address,payload};
        auto wire=encode_udp_packet_view(psk_state_,UdpDirection::server,packet,padding,
            entry.tx_aead.valid() ? &entry.tx_aead : nullptr,{},std::move(storage));
        if (!wire) return std::unexpected(UdpSessionError::packet);
        entry.last=now;
        touch_order(idx);
        return UdpResponse{entry.peer,std::move(*wire),{client,entry.generation,this},payload.size()};
    }
    auto UdpServerSessions::expire(Clock::time_point now,std::uint64_t wall,
        std::optional<std::uint64_t> listener_generation)
        -> std::expected<std::vector<std::array<std::uint8_t,8>>,UdpSessionError> {
        if (!advance(now,wall)) return std::unexpected(UdpSessionError::time_reversed);
        std::vector<std::array<std::uint8_t,8>> expired;
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        if (entries_.tail()==kNull || now-entries_.at(entries_.tail()).last<std::chrono::seconds(62)) return expired;
        // Size the result for only the idle suffix owned by this listener.
        // Allocate before erasing anything, so failure cannot lose session IDs.
        auto end=entries_.tail();
        std::size_t count=0;
        while (end!=kNull && now-entries_.at(end).last>=std::chrono::seconds(62)) {
            if (!listener_generation || entries_.at(end).listener_generation==*listener_generation) ++count;
            end=entries_.prev_of(end);
        }
        expired.reserve(count);
        for (auto cur=entries_.tail();cur!=end;) {
            auto prev=entries_.prev_of(cur);
            auto const& entry=entries_.at(cur);
            bool owns=!listener_generation || entry.listener_generation==*listener_generation;
            if (owns || entry.retired) {
                if (owns) expired.push_back(udp_detail::u64_to_id(entries_.key_of(cur)));
                if (entry.server_id) (void)issued_server_ids_.erase(udp_detail::id_to_u64(*entry.server_id));
                entries_.erase(cur);
            }
            cur=prev;
        }
        return expired;
    }
    auto UdpServerSessions::current(UdpAccepted const& packet,std::optional<std::uint64_t> listener_generation) const noexcept -> bool {
        return current(UdpSessionHandle{packet.packet.session_id,packet.generation,packet.owner},listener_generation);
    }
    auto UdpServerSessions::retire_listener(std::uint64_t listener_generation,Clock::time_point now) noexcept -> void {
        constexpr auto kNull=udp_detail::IntrusiveU64Table<Entry>::kNull;
        for (auto cur=entries_.tail();cur!=kNull;) {
            auto prev=entries_.prev_of(cur);
            auto& entry=entries_.at(cur);
            if (entry.listener_generation==listener_generation && !entry.retired) {
                entry.retired=true;
                entry.principal_lease.reset();
                entry.rx_aead.clear();
                entry.tx_aead.clear();
                if (now>entry.last) { entry.last=now; touch_order(cur); }
            }
            cur=prev;
        }
    }
    auto UdpServerSessions::retire(UdpSessionHandle const& session,Clock::time_point now,
        std::optional<std::uint64_t> listener_generation) noexcept -> bool {
        auto idx=current_index(session,listener_generation);
        if (!idx) return false;
        // Keep the generation closed until its replay state reaches normal expiry.
        auto& entry=entries_.at(*idx);
        entry.retired=true;
        entry.principal_lease.reset();
        entry.rx_aead.clear();
        entry.tx_aead.clear();
        if (now>entry.last) { entry.last=now; touch_order(*idx); }
        return true;
    }
    auto UdpServerSessions::reserve_bytes(UdpSessionHandle const& session,std::uint64_t listener_generation,
        bool upstream,std::size_t size,Clock::time_point now) const -> std::optional<net::PrincipalBytes::Reservation> {
        auto idx=current_index(session,listener_generation);
        if (!idx) return {};
        auto const* budget=entries_.at(*idx).byte_budget;
        if (budget) return budget->reserve_datagram(upstream,size,now);
        return std::optional<net::PrincipalBytes::Reservation>(std::in_place);
    }
    auto UdpServerSessions::current_index(UdpSessionHandle const& session,
        std::optional<std::uint64_t> listener_generation) const noexcept -> std::optional<std::uint32_t> {
        if (session.owner!=this) return {};
        auto found=entries_.find(udp_detail::id_to_u64(session.id));
        if (!found) return {};
        auto const& entry=entries_.at(*found);
        if (entry.retired || entry.generation!=session.generation ||
            (listener_generation && entry.listener_generation!=*listener_generation)) return {};
        return found;
    }
    auto UdpServerSessions::current(UdpSessionHandle const& session,std::optional<std::uint64_t> listener_generation) const noexcept -> bool {
        return current_index(session,listener_generation).has_value();
    }
    auto UdpServerSessions::peer(std::array<std::uint8_t,8> id) const -> std::optional<UdpPeer> {
        auto found=entries_.find(udp_detail::id_to_u64(id));
        if (!found) return std::nullopt;
        auto const& p=entries_.at(*found).peer;
        return !p.port ? std::nullopt : std::optional{p};
    }
}
