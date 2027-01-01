module plugin.wireguard.endpoint;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.admission;
import plugin.wireguard.crypto;
import plugin.wireguard.noise;
import plugin.wireguard.routing;
import plugin.wireguard.session;

namespace wireguard {
    auto Endpoint::valid_address(EndpointAddress const& peer) noexcept -> bool {
        return admission::valid_source(peer);
    }
    auto parse_inner_packet(std::span<std::uint8_t const> input) noexcept -> std::expected<InnerPacket,EndpointFailure> {
        if (input.size() < 20) return failure(EndpointError::invalid_packet);
        InnerPacket result{};
        result.family = input.front() >> 4;
        if (result.family == 4) {
            auto header = (input.front() & 15u) * 4;
            auto size = load_integer<std::endian::big, std::uint16_t>(input.subspan<2, 2>());
            if (header < 20 || size < header || size > input.size()) return failure(EndpointError::invalid_packet);
            std::ranges::copy(input.subspan<12, 4>(), result.source.begin());
            std::ranges::copy(input.subspan<16, 4>(), result.destination.begin());
            result.packet = input.first(size);
        } else {
            if (result.family != 6 || input.size() < 40) return failure(EndpointError::invalid_packet);
            auto size = 40u + load_integer<std::endian::big, std::uint16_t>(input.subspan<4, 2>());
            if (size > input.size()) return failure(EndpointError::invalid_packet);
            std::ranges::copy(input.subspan<8, 16>(), result.source.begin());
            std::ranges::copy(input.subspan<24, 16>(), result.destination.begin());
            result.packet = input.first(size);
        }
        return result;
    }
    Endpoint::Endpoint(ConstructionKey,crypto::X25519Private identity,Key local_public,SecretKey psk,EndpointConfig config)
        : identity_(std::move(identity)),admission_(identity_->services(),local_public),psk_(std::move(psk)),config_(std::move(config)) {}
    Endpoint::~Endpoint() { close(); }
    auto Endpoint::validate(crypto::X25519Private const& identity,EndpointConfig& config,std::span<std::uint8_t const> psk)
        -> std::expected<Key,EndpointFailure> {
        if ((!psk.empty() && psk.size() != 32) || config.mtu < 68 || config.mtu > endpoint_max_inner_mtu ||
            !config.queue_packets || config.queue_packets > 1024 || config.queue_bytes < config.mtu ||
            config.queue_bytes > 16 * 1024 * 1024 || config.persistent_keepalive.count() < 0 ||
            config.persistent_keepalive.count() > 65535 ||
            (config.peer && (config.relay_only || !valid_address(*config.peer))) ||
            !routing::prepare_prefixes(config.allowed_ips))
            return failure(EndpointError::configuration);
        auto public_key=identity.public_key();
        auto shared=identity.agree(config.peer_public);
        if (!public_key || !shared) return failure(EndpointError::configuration,Error::invalid_key);
        return *public_key;
    }
    auto Endpoint::create(crypto::X25519Private identity,EndpointConfig config,std::span<std::uint8_t const> psk)
        -> std::expected<Endpoint,EndpointFailure> {
        auto public_key=validate(identity,config,psk); if (!public_key) return std::unexpected(public_key.error());
        SecretKey secret; std::ranges::copy(psk,secret.writable().begin());
        return std::expected<Endpoint,EndpointFailure>(std::in_place,ConstructionKey{},std::move(identity),*public_key,std::move(secret),std::move(config));
    }
    auto Endpoint::emplace_into(std::optional<Endpoint>& target,crypto::X25519Private identity,EndpointConfig config,std::span<std::uint8_t const> psk)
        -> std::expected<void,EndpointFailure> {
        if (target) return failure(EndpointError::configuration);
        auto public_key=validate(identity,config,psk); if (!public_key) return std::unexpected(public_key.error());
        SecretKey secret; std::ranges::copy(psk,secret.writable().begin());
        target.emplace(ConstructionKey{},std::move(identity),*public_key,std::move(secret),std::move(config)); return {};
    }
    auto Endpoint::close() noexcept -> void {
        if (closed_) return;
        response_.reset(); clear_attempt(); drop(pending_); drop(previous_); drop(current_); sending_.reset(); queue_.clear(); queued_bytes_=0;
        clear_cookie_challenge(); cookie_binding_.reset(); cookie_generator_.reset(); admission_.close();
        psk_.clear(); identity_.reset(); closed_=true;
    }
    auto Endpoint::discard_business() noexcept -> void {
        queue_.clear(); queued_bytes_=0;
        if (sending_ && sending_->kind==OutboundKind::data) sending_.reset();
    }
    auto Endpoint::change_path(std::optional<EndpointAddress> peer,bool relay) noexcept -> std::expected<void,EndpointFailure> {
        if (closed_) return failure(EndpointError::closed);
        if (relay==peer.has_value() || (peer && !valid_address(*peer))) return failure(EndpointError::configuration);
        if (config_.peer==peer && config_.relay_only==relay) return {};
        response_.reset();
        if (sending_ && sending_->kind==OutboundKind::response) {
            for (auto* session:{&pending_,&previous_})
                if (*session && (*session)->ticket==sending_->ticket) { drop(*session); break; }
        }
        clear_attempt();
        clear_cookie_challenge();
        cookie_binding_.reset();
        cookie_generator_.reset();
        sending_.reset();
        activity(Activity::path, {});
        config_.peer=peer;
        config_.relay_only=relay;
        return {};
    }
    auto Endpoint::observe(Clock::time_point now) noexcept -> std::expected<void,EndpointFailure> {
        if (closed_) return failure(EndpointError::closed);
        if (now<Clock::time_point{} || (observed_ && now<*observed_)) return failure(EndpointError::clock);
        if (!observed_) activity(Activity::begin, now);
        observed_=now; return {};
    }
    auto Endpoint::reserve_index(std::uint32_t seed,std::uint64_t ticket,IndexMode mode) noexcept -> std::expected<std::uint32_t,EndpointFailure> {
        auto slot = std::ranges::find(indexes_, false, &Index::used);
        if (slot == indexes_.end()) return failure(EndpointError::index_exhausted);
        for (std::size_t i = 0; i <= indexes_.size(); ++i, ++seed) {
            if (std::ranges::none_of(indexes_, [&](auto const& e) { return e.used && e.value == seed; })) {
                *slot = {true, seed, ticket};
                indexes_changed_ = true;
                return seed;
            }
            if (mode == IndexMode::exact) return failure(EndpointError::index_conflict);
        }
        return failure(EndpointError::index_exhausted);
    }
    auto Endpoint::release_index(std::uint32_t value, std::uint64_t ticket) noexcept -> void {
        for (auto& index : indexes_) {
            if (index.used && index.value == value && index.ticket == ticket) {
                index = {};
                indexes_changed_ = true;
                return;
            }
        }
    }
    Endpoint::IndexLease::~IndexLease() { if (!committed) owner.release_index(index,ticket); }
    auto Endpoint::clear_attempt(bool release) noexcept -> void {
        if (!attempt_) return;
        if (release && attempt_->index) release_index(*attempt_->index,attempt_->request.ticket);
        if (sending_ && sending_->ticket==attempt_->request.ticket && sending_->kind==OutboundKind::initiation)
            sending_.reset();
        attempt_.reset();
    }
    auto Endpoint::drop(std::optional<Generation>& generation) noexcept -> void {
        if (!generation) return;
        release_index(generation->index,generation->ticket);
        if (sending_ && sending_->kind!=OutboundKind::cookie && sending_->ticket==generation->ticket) sending_.reset();
        generation.reset();
        if (&generation==&current_) activity(Activity::key_dropped, {});
    }
    auto Endpoint::prune(Clock::time_point now) noexcept -> void {
        for (auto* generation:{&current_,&previous_,&pending_})
            if (*generation && now>=(*generation)->born && now-(*generation)->born>=reject_after_time) drop(*generation);
    }
    auto Endpoint::allowed(InnerPacket const& packet,bool source) const noexcept -> bool {
        auto const& address=source ? packet.source : packet.destination;
        for (auto const& prefix : config_.allowed_ips) {
            if (prefix.family < packet.family) continue;
            if (prefix.family > packet.family) break;
            if (routing::contains_valid_prefix(prefix, address)) return true;
        }
        return false;
    }
    auto Endpoint::issue(HandshakeReason reason,AttemptPhase phase,Clock::time_point now) -> std::expected<HandshakeRequest,EndpointFailure> {
        if (latest_==std::numeric_limits<std::uint64_t>::max()) return failure(EndpointError::protocol,Error::counter_exhausted);
        auto expires = after(now, std::chrono::seconds(5));
        HandshakeRequest request{++latest_,reason,expires};
        indexes_changed_ = true;
        if (phase==AttemptPhase::response_requested) {
            // An uncommitted reservation cannot survive a newer ticket.
            if (attempt_ && !attempt_->index) clear_attempt();
            drop(pending_);
            response_.emplace(request,phase);
        } else {
            clear_attempt();
            attempt_.emplace(request,phase);
        }
        return request;
    }
    auto Endpoint::promote_pending() noexcept -> void {
        if (!pending_) return;
        // The peer confirmed our response before our own response arrived.
        clear_attempt();
        drop(previous_);
        if (current_) { previous_.emplace(std::move(*current_)); current_.reset(); }
        current_.emplace(std::move(*pending_)); pending_.reset();
        activity(Activity::key_confirmed, {});
    }
    auto Endpoint::install_current(Session session,std::uint32_t index,std::uint64_t ticket,Clock::time_point now) noexcept -> void {
        drop(previous_);
        if (pending_) {
            // The remote may send its first data on our response even
            // after we have installed our own outgoing session.
            drop(current_);
            previous_.emplace(std::move(*pending_)); pending_.reset();
        } else if (current_) { previous_.emplace(std::move(*current_)); current_.reset(); }
        current_.emplace(std::move(session),index,ticket,now,true);
        activity(Activity::key_installed, now);
    }
    auto Endpoint::output(std::vector<std::uint8_t> bytes,OutboundKind kind,std::uint64_t ticket,EndpointAddress target)
        -> std::expected<EndpointDatagram,EndpointFailure> {
        if (sending_) return failure(EndpointError::not_due);
        if (serial_==std::numeric_limits<std::uint64_t>::max()) return failure(EndpointError::protocol,Error::counter_exhausted);
        auto serial=++serial_; sending_=Sending{serial,ticket,kind};
        return EndpointDatagram{serial,target,std::move(bytes),kind,config_.relay_only};
    }
    auto Endpoint::emit_transport(std::vector<std::uint8_t>& bytes,OutboundKind kind,Clock::time_point now)
        -> std::expected<EndpointDatagram,EndpointFailure> {
        if (sending_) return failure(EndpointError::not_due);
        if (!current_ || (!config_.relay_only && !config_.peer)) return failure(EndpointError::no_key);
        if (serial_ == std::numeric_limits<std::uint64_t>::max())
            return failure(EndpointError::protocol, Error::counter_exhausted);
        auto sealed = current_->session.seal_staged(bytes, now);
        if (!sealed) return failure(EndpointError::protocol, sealed.error());
        return output(std::move(bytes), kind, current_->ticket, config_.peer.value_or(EndpointAddress{}));
    }
    auto Endpoint::enqueue(InnerPacket const& packet, Clock::time_point now, std::vector<std::uint8_t>&& storage)
        -> std::expected<void, EndpointFailure> {
        auto checked = observe(now);
        if (!checked) return checked;
        if (packet.packet.size() > config_.mtu) return failure(EndpointError::invalid_packet);
        if (!allowed(packet, false)) return failure(EndpointError::disallowed_destination);
        if (queue_.size() >= config_.queue_packets || packet.packet.size() > config_.queue_bytes - queued_bytes_)
            return failure(EndpointError::queue_full);
        queue_.emplace_back(identity_->services(), packet.packet, config_.mtu, std::move(storage));
        queued_bytes_ += packet.packet.size();
        if ((!current_ || attempt_) && timers_.window == Clock::time_point{}) activity(Activity::queue, now);
        return {};
    }
    auto Endpoint::request_handshake(Clock::time_point now) -> std::expected<void,EndpointFailure> {
        auto checked=observe(now); if (!checked) return checked;
        activity(Activity::manual, now); return {};
    }
    auto Endpoint::output_valid(std::uint64_t serial) const noexcept -> bool { return !closed_ && sending_ && sending_->serial==serial; }
    auto Endpoint::complete_send(std::uint64_t serial,bool success,Clock::time_point now) -> std::expected<void,EndpointFailure> {
        auto checked=observe(now); if (!checked) return checked;
        if (!sending_ || sending_->serial!=serial) return failure(EndpointError::stale_attempt);
        auto sent=*sending_; sending_.reset();
        auto event = Activity::send_failed;
        if (success) {
            switch (sent.kind) {
            case OutboundKind::cookie: event = Activity::cookie_tx; break;
            case OutboundKind::data: event = Activity::data_tx; break;
            case OutboundKind::keepalive: event = Activity::keepalive_tx; break;
            case OutboundKind::initiation:
            case OutboundKind::response: event = Activity::handshake_tx; break;
            }
        }
        activity(event, now, current_ && current_->ticket == sent.ticket);
        return {};
    }
    auto Endpoint::status() const noexcept -> EndpointStatus {
        EndpointStatus result; result.peer=config_.peer; result.latest_attempt=latest_; result.queued_packets=queue_.size(); result.queued_bytes=queued_bytes_;
        if (current_) result.current=current_->index;
        if (previous_) result.previous=previous_->index;
        if (pending_) result.pending=pending_->index;
        if (attempt_) result.handshake=attempt_->index;
        result.indexes=std::ranges::count(indexes_,true,&Index::used); return result;
    }
}
