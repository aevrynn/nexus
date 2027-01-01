module plugin.wireguard.endpoint;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.admission;
import plugin.wireguard.crypto;
import plugin.wireguard.identity;
import plugin.wireguard.initiation;
import plugin.wireguard.noise;
import plugin.wireguard.routing;
import plugin.wireguard.session;

namespace wireguard {
    auto Endpoint::validate_attempt(std::uint64_t ticket, AttemptPhase expected, Clock::time_point now,
                                    std::int64_t jitter) const noexcept -> std::expected<Clock::time_point, EndpointFailure> {
        auto const& active=expected==AttemptPhase::response_requested ? response_ : attempt_;
        if (!active || (expected != AttemptPhase::initiation_requested && !active->handshake))
            return failure(EndpointError::stale_attempt);
        // A crossed response may hold a newer reservation. The committed
        // initiation still owns its ticket until its own attempt expires.
        bool sent = expected == AttemptPhase::initiation_sent;
        bool response = expected == AttemptPhase::response_requested;
        if (!ticket || ticket != active->request.ticket || ticket > latest_ || active->phase != expected ||
            (!sent && (ticket != latest_ || now >= active->request.expires)) ||
            (!response && due(timers_.window, now)))
            return failure(EndpointError::stale_attempt);
        if (sent) return Clock::time_point{};
        if (!config_.relay_only && !(response ? active->source.has_value() : config_.peer.has_value()))
            return failure(response ? EndpointError::stale_attempt : EndpointError::source);
        if (sending_) return failure(EndpointError::not_due);
        if (response) return Clock::time_point{};
        if (jitter < 0 || jitter > 333 || now < timers_.allowed) return failure(EndpointError::not_due);
        return after(now, std::chrono::milliseconds(5000 + jitter));
    }

    auto Endpoint::initiate(HandshakeRequest request,std::uint32_t seed,crypto::X25519Private ephemeral,Timestamp const& timestamp,
        std::chrono::milliseconds jitter,Clock::time_point now,IndexMode mode) -> std::expected<EndpointDatagram,EndpointFailure> {
        auto checked=observe(now); if (!checked) return std::unexpected(checked.error());
        auto retry = validate_attempt(request.ticket, AttemptPhase::initiation_requested, now, jitter.count());
        if (!retry) return std::unexpected(retry.error());
        auto handshake=Handshake::create(*identity_,config_.peer_public,psk_.view());
        if (!handshake) return failure(EndpointError::protocol,handshake.error());
        auto index=reserve_index(seed,request.ticket,mode); if (!index) return std::unexpected(index.error());
        IndexLease lease{*this,*index,request.ticket};
        auto wire=handshake->initiate(*index,timestamp,std::move(ephemeral)); if (!wire) return failure(EndpointError::protocol,wire.error());
        std::vector<std::uint8_t> bytes(wire->begin(),wire->end());
        auto destination=config_.peer.value_or(EndpointAddress{});
        auto macs = authenticate_output(bytes, request.ticket, destination, now);
        if (!macs) return std::unexpected(macs.error());
        attempt_->handshake.emplace(std::move(*handshake)); attempt_->index=*index; attempt_->phase=AttemptPhase::initiation_sent;
        attempt_->retry = *retry;
        timers_.allowed = after(now, std::chrono::seconds(5));
        if (timers_.window == Clock::time_point{}) activity(Activity::queue, now);
        lease.committed=true; return output(std::move(bytes),OutboundKind::initiation,request.ticket,destination);
    }
    auto Endpoint::respond(HandshakeRequest request,std::uint32_t seed,crypto::X25519Private ephemeral,Clock::time_point now,IndexMode mode)
        -> std::expected<EndpointDatagram,EndpointFailure> {
        auto checked=observe(now); if (!checked) return std::unexpected(checked.error());
        auto valid = validate_attempt(request.ticket, AttemptPhase::response_requested, now);
        if (!valid) return std::unexpected(valid.error());
        auto index=reserve_index(seed,request.ticket,mode); if (!index) return std::unexpected(index.error());
        IndexLease lease{*this,*index,request.ticket};
        auto wire=response_->handshake->respond(*index,std::move(ephemeral)); if (!wire) return failure(EndpointError::protocol,wire.error());
        std::vector<std::uint8_t> bytes(wire->begin(),wire->end());
        auto destination=response_->source.value_or(EndpointAddress{});
        auto macs = authenticate_output(bytes, request.ticket, destination, now);
        if (!macs) {
            response_.reset();
            return std::unexpected(macs.error());
        }
        auto session=response_->handshake->finish(now); if (!session) return failure(EndpointError::protocol,session.error());
        drop(pending_); pending_.emplace(std::move(*session),*index,request.ticket,now,false);
        response_.reset(); lease.committed=true;
        return output(std::move(bytes),OutboundKind::response,request.ticket,destination);
    }
    auto Endpoint::receive(std::span<std::uint8_t const> wire,EndpointAddress source,bool source_allowed,Clock::time_point now,bool require_cookie,SourcePolicyView source_policy)
        -> std::expected<EndpointReceived,EndpointFailure> {
        auto checked=observe(now); if (!checked) return std::unexpected(checked.error());
        if (config_.relay_only || !source_allowed || !valid_address(source)) return failure(EndpointError::source);
        if (!source_policy.current()) return failure(EndpointError::disallowed_source);
        prune(now);
        PacketFields fields;
        auto type=message_type(wire,&fields); if (!type) return failure(EndpointError::protocol,type.error());
        if (*type==MessageType::initiation || (require_cookie && *type==MessageType::response)) {
            auto admitted=admit_handshake(wire,source,now,require_cookie); if (!admitted) return std::unexpected(admitted.error());
            if (admitted->cookie) { EndpointReceived result; if (!sending_) result.cookie=*admitted->cookie; return result; }
            if (*type==MessageType::initiation) return receive_initiation(std::move(*admitted->admitted),source,now);
        }
        switch (*type) {
        case MessageType::initiation: return failure(EndpointError::protocol,Error::invalid_state);
        case MessageType::response: return receive_response(wire,source,now);
        case MessageType::transport:
            return receive_transport({fields.receiver,fields.counter,wire.subspan(transport_header_size)},source,now,source_policy);
        case MessageType::cookie: return receive_cookie(wire,source,now);
        }
        return failure(EndpointError::protocol,Error::invalid_type);
    }
    // The outer port decoded this header while locating the owning peer.
    // The path and the route generation are still checked before AEAD.
    auto Endpoint::receive_data(TransportView transport, EndpointAddress source, Clock::time_point now,
                                SourcePolicyView policy) -> std::expected<EndpointReceived, EndpointFailure> {
        auto checked = observe(now);
        if (!checked) return std::unexpected(checked.error());
        if (config_.relay_only || !valid_address(source)) return failure(EndpointError::source);
        if (!policy.current()) return failure(EndpointError::disallowed_source);
        prune(now);
        return receive_transport(transport, source, now, policy);
    }

    auto Endpoint::receive_relay(std::span<const std::uint8_t> wire,Clock::time_point now,SourcePolicyView source_policy)
        -> std::expected<EndpointReceived,EndpointFailure> {
        auto checked=observe(now); if (!checked) return std::unexpected(checked.error());
        if (!config_.relay_only || !source_policy.enabled() || !source_policy.current()) return failure(EndpointError::source);
        prune(now);
        PacketFields fields;
        auto type=message_type(wire,&fields); if (!type) return failure(EndpointError::protocol,type.error());
        switch (*type) {
        case MessageType::initiation: {
            auto admitted=AdmittedHandshake::authenticate(identity_->services(),admission_.local_public(),wire);
            if (!admitted) return failure(EndpointError::protocol,admitted.error());
            return receive_initiation(std::move(*admitted),std::nullopt,now);
        }
        case MessageType::response: return receive_response(wire,std::nullopt,now);
        case MessageType::transport:
            return receive_transport({fields.receiver,fields.counter,wire.subspan(transport_header_size)},std::nullopt,now,source_policy);
        case MessageType::cookie: break;
        }
        return failure(EndpointError::protocol,Error::invalid_type);
    }
    auto Endpoint::receive_initiation(AdmittedHandshake admitted,std::optional<EndpointAddress> source,Clock::time_point now)
        -> std::expected<EndpointReceived,EndpointFailure> {
        auto opened=OpenedInitiation::open(*identity_,admission_.local_public(),std::move(admitted)); if (!opened) return failure(EndpointError::protocol,opened.error());
        return receive_opened(std::move(*opened),source,now);
    }
    auto Endpoint::receive_selected(SelectedInitiation selected,PeerKeyView peers,Clock::time_point now,SourcePolicyView source_policy)
        -> std::expected<EndpointReceived,EndpointFailure> {
        auto checked=observe(now); if (!checked) return std::unexpected(checked.error());
        if (!source_policy.matches_peer(selected.peer())) return failure(EndpointError::disallowed_source);
        auto state=selected.take(peers); if (!state) return failure(EndpointError::stale_attempt);
        if (config_.relay_only || !valid_address(state->source)) return failure(EndpointError::source);
        prune(now); return receive_opened(std::move(state->opened),state->source,now);
    }
    auto Endpoint::receive_opened(OpenedInitiation opened,std::optional<EndpointAddress> source,Clock::time_point now)
        -> std::expected<EndpointReceived,EndpointFailure> {
        if (!opened.valid()) return failure(EndpointError::protocol,Error::invalid_state);
        if (!crypto::constant_time_equal(identity_->services(),opened.local_public(),admission_.local_public()) || !crypto::constant_time_equal(identity_->services(),opened.remote_public(),config_.peer_public))
            return failure(EndpointError::protocol,Error::authentication);
        auto handshake=Handshake::create(*identity_,config_.peer_public,psk_.view());
        if (!handshake) return failure(EndpointError::protocol,handshake.error());
        auto accepted=handshake->consume_opened(std::move(opened),timestamps_,now); if (!accepted) return failure(EndpointError::protocol,accepted.error());
        auto request=issue(HandshakeReason::response,AttemptPhase::response_requested,now); if (!request) return std::unexpected(request.error());
        response_->handshake.emplace(std::move(*handshake)); response_->source=source;
        clear_cookie_challenge();
        auto changed=config_.peer!=source;
        config_.peer=source; activity(Activity::handshake_rx, now);
        EndpointReceived result; if (!sending_) result.handshake=*request; result.peer_changed=changed; return result;
    }
    auto Endpoint::receive_response(std::span<std::uint8_t const> wire,std::optional<EndpointAddress> source,Clock::time_point now)
        -> std::expected<EndpointReceived,EndpointFailure> {
        if (!attempt_) return failure(EndpointError::stale_attempt);
        auto ticket=attempt_->request.ticket;
        auto valid = validate_attempt(ticket, AttemptPhase::initiation_sent, now);
        if (!valid || !attempt_->index) return failure(EndpointError::stale_attempt);
        auto response=parse_response(wire); if (!response) return failure(EndpointError::protocol,response.error());
        auto index=std::ranges::find_if(indexes_,[&](auto const& value) { return value.used && value.value==response->receiver && value.ticket==ticket; });
        if (index==indexes_.end() || response->receiver!=*attempt_->index) return failure(EndpointError::stale_attempt);
        auto accepted=attempt_->handshake->consume_response(wire); if (!accepted) return failure(EndpointError::protocol,accepted.error());
        auto session=attempt_->handshake->finish(now); if (!session) return failure(EndpointError::protocol,session.error());
        auto local=*attempt_->index;
        install_current(std::move(*session),local,ticket,now); clear_attempt(false);
        clear_cookie_challenge();
        auto changed=config_.peer!=source;
        config_.peer=source; activity(Activity::handshake_rx, now);
        EndpointReceived result; result.peer_changed=changed; return result;
    }
    auto Endpoint::receive_transport(TransportView transport,std::optional<EndpointAddress> source,Clock::time_point now,SourcePolicyView const& source_policy)
        -> std::expected<EndpointReceived,EndpointFailure> {
        Generation* generation=nullptr;
        bool is_pending=false;
        for (auto* item:{&current_,&previous_,&pending_}) if (*item && (*item)->index==transport.receiver) {
            generation=&**item; is_pending=item==&pending_; break;
        }
        if (!generation) return failure(EndpointError::no_key);
        auto owned=std::ranges::any_of(indexes_,[&](auto const& index) { return index.used && index.value==generation->index && index.ticket==generation->ticket; });
        if (!owned) return failure(EndpointError::no_key);
        auto plaintext=generation->session.open_transport(transport,now); if (!plaintext) return failure(EndpointError::protocol,plaintext.error());
        detail::Erase erase{*plaintext};
        bool keepalive=plaintext->empty();
        if (!keepalive) {
            auto packet=parse_inner_packet(*plaintext); if (!packet) return std::unexpected(packet.error());
            if (!allowed(*packet,true)) return failure(EndpointError::disallowed_source);
            if (!source_policy.permits(packet->family,std::span(packet->source).first(packet->family==4 ? 4 : 16),
                                       packet->packet,now)) return failure(EndpointError::disallowed_source);
            crypto::cleanse(std::span(*plaintext).subspan(packet->packet.size())); plaintext->resize(packet->packet.size());
        }
        bool current = current_ && generation == &*current_;
        if (is_pending) promote_pending();
        auto changed=config_.peer!=source;
        config_.peer=source; activity(keepalive ? Activity::keepalive_rx : Activity::data_rx, now, current);
        EndpointReceived result; result.packet=std::move(*plaintext); result.keepalive=keepalive;
        result.peer_changed=changed; result.key_confirmed=is_pending; return result;
    }
}
