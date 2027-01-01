export module plugin.wireguard.port;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.admission;
import plugin.wireguard.crypto;
import plugin.wireguard.endpoint;
import plugin.wireguard.host;
import plugin.wireguard.identity;
import plugin.wireguard.port_types;
import plugin.wireguard.registry;
import plugin.wireguard.routing;

export namespace wireguard {
    // A mesh owner serializes all port operations. Readiness is driven
    // externally, with a bounded amount of nonblocking work on each poll.
    template<class OuterPolicy, std::size_t PeerCapacity = 64, std::size_t PacketCapacity = 32,
             std::size_t PacketBytes = 2048, std::size_t PrefixCapacity = 64>
    class UdpPort {
    public:
        using Packet=PortPacket;
        static constexpr std::size_t packet_bytes=PacketBytes;
        class ConstructionKey { friend class UdpPort; ConstructionKey()=default; public: ConstructionKey(ConstructionKey&&)=default; };
    private:
        using PeerSlot=port_detail::PeerSlot;
        PortOptions options_;
        OuterPolicy outer_;
        std::optional<crypto::X25519Private> identity_;
        std::expected<IdentityIngress,identity::Failure> ingress_;
        PeerHost<PeerCapacity,PacketCapacity,PacketBytes,std::min<std::size_t>(4,PacketCapacity)> host_;
        routing::RouteTable<PeerCapacity,PrefixCapacity> routes_;
        PeerKeys<PeerCapacity> keys_;
        std::array<PeerSlot,PeerCapacity> peers_{};
        std::array<Packet,PacketCapacity> deliveries_{};
        std::array<std::uint8_t,PacketBytes> input_{};
        std::vector<std::uint8_t> spare_;
        std::optional<admission::Reply> cookie_;
        std::size_t delivery_head_=0,delivery_count_=0,delivery_bytes_=0,next_peer_=0;
        std::uint64_t delivery_serial_=0,policy_epoch_=1;
        std::optional<Clock::time_point> observed_;
        Clock::time_point deadline_=Clock::time_point::max(),cookie_rotated_{};
        port_detail::HandshakePressure handshake_pressure_;
        PortMetrics metrics_;
        bool opened_=false,stopped_=false;
        std::uint16_t business_packets_=0;
        std::uint32_t business_bytes_=0;
        auto slot_handle(std::size_t position) const noexcept -> std::optional<PeerHandle> {
            auto const& handle=peers_[position].handle; return handle && host_.registry().valid(*handle) ? handle : std::nullopt;
        }
        auto observe(Clock::time_point now) noexcept -> std::expected<void,PortFailure> {
            if (stopped_) return port_detail::failure(PortError::closed);
            if (now<Clock::time_point{} || (observed_ && now<*observed_)) return port_detail::failure(PortError::clock);
            observed_=now; return {};
        }
        auto rotate_cookie(Clock::time_point now) -> std::expected<void,PortFailure> {
            SecretKey secret; auto filled=port_detail::entropy(identity_->services(), secret.writable()); if (!filled) return filled;
            auto rotated=ingress_->rotate_cookie_secret(std::move(secret),now);
            if (!rotated) return port_detail::identity_failure(identity::Failure{identity::ErrorCode::admission,{},rotated.error()});
            cookie_.reset(); cookie_rotated_=now; return {};
        }
        auto sync(PeerHandle peer) noexcept -> std::expected<void,PortFailure> {
            auto synced=host_.registry().sync(peer,*peers_[peer.slot].endpoint);
            if (!synced) return port_detail::host_failure(synced.error()); return {};
        }
        auto clear_sending(PeerSlot& slot) noexcept -> void {
            port_detail::clear_sending(slot,business_packets_,business_bytes_);
        }
        auto discard_front(this UdpPort& self) noexcept -> void {
            auto& packet = self.deliveries_[self.delivery_head_];
            self.delivery_bytes_ -= packet.bytes.size();
            crypto::cleanse(packet.bytes);
            packet = {};
            self.delivery_head_ = (self.delivery_head_ + 1) % PacketCapacity;
            --self.delivery_count_;
        }
        auto prune_deliveries(this UdpPort& self) noexcept -> void {
            // Policy changes and peer removals advance the shared epoch.
            // Invalidated packets therefore form a prefix of this FIFO.
            while (self.delivery_count_ && !self.valid_output(self.deliveries_[self.delivery_head_]))
                self.discard_front();
        }
        auto discard_business() noexcept -> void {
            for (auto& slot:peers_) if (slot.endpoint) {
                slot.endpoint->discard_business();
                if (slot.sending && slot.sending->kind==OutboundKind::data) slot.sending.reset();
                slot.pending_business_bytes=0;
            }
            business_packets_=0; business_bytes_=0;
            prune_deliveries();
        }
        auto erase_peer_unchecked(PeerHandle peer) noexcept -> void {
            (void)routes_.erase(peer); (void)keys_.erase(peer); (void)host_.registry().erase(peer);
            auto& slot=peers_[peer.slot]; clear_sending(slot);
            if (slot.endpoint) {
                business_packets_-=static_cast<std::uint16_t>(slot.endpoint->queued_packets());
                business_bytes_-=static_cast<std::uint32_t>(slot.endpoint->queued_bytes());
            }
            slot.endpoint.reset(); slot.handle.reset();
        }
        auto queue_ip(PeerHandle peer, InnerPacket const& packet, Clock::time_point now)
            -> std::expected<PeerHandle, PortFailure> {
            if (business_packets_ >= options_.business_packets || packet.packet.size() > options_.business_bytes - business_bytes_)
                return port_detail::failure(PortError::queue_full);
            try {
                auto queued = peers_[peer.slot].endpoint->enqueue(packet, now, std::move(spare_));
                if (!queued) return port_detail::endpoint_failure(queued.error());
            } catch (std::bad_alloc const&) {
                return port_detail::failure(PortError::allocation);
            }
            ++business_packets_;
            business_bytes_ += static_cast<std::uint32_t>(packet.packet.size());
            return peer;
        }
        auto received(PeerHandle peer,std::expected<EndpointReceived,EndpointFailure> result) -> std::expected<void,PortFailure> {
            auto synced=sync(peer); if (!synced) return synced;
            auto& peer_slot=peers_[peer.slot];
            if (peer_slot.sending && !peer_slot.endpoint->output_valid(peer_slot.sending->serial)) clear_sending(peer_slot);
            if (!result) {
                ++metrics_.dropped;
                if (result.error().code==EndpointError::disallowed_source) ++metrics_.source_rejects;
                if (result.error().protocol==Error::authentication) ++metrics_.authentication_rejects;
                if (result.error().protocol==Error::replay) ++metrics_.replay_rejects;
                if (result.error().protocol==Error::backend) return port_detail::endpoint_failure(result.error());
                return {};
            }
            if (result->packet.empty()) return {};
            detail::Erase erase{result->packet};
            if (delivery_count_ == PacketCapacity || result->packet.size() > PacketBytes)
                return port_detail::failure(PortError::queue_full);
            if (delivery_serial_==std::numeric_limits<std::uint64_t>::max()) return port_detail::failure(PortError::configuration);
            auto& slot = deliveries_[(delivery_head_ + delivery_count_) % PacketCapacity];
            slot = {peer, std::move(result->packet), ++delivery_serial_, policy_epoch_};
            ++delivery_count_;
            delivery_bytes_ += slot.bytes.size();
            ++metrics_.delivered;
            return {};
        }
        auto send(EndpointAddress destination, Bytes bytes) -> std::expected<void, std::error_code> {
            if (!outer_.allows(destination)) return std::unexpected(std::make_error_code(std::errc::permission_denied));
            return outer_.send(destination, bytes);
        }
        // A blocked cookie reply is held separately until its original
        // deadline; other queued peer outputs still get a send attempt.
        auto flush_cookie(PortProgress& progress) -> void {
            if (cookie_ && !ingress_->cookie_output_valid(cookie_->request.ticket)) cookie_.reset();
            if (!cookie_) return;
            auto sent=send(cookie_->destination, cookie_->bytes);
            if (!sent && (sent.error()==std::errc::resource_unavailable_try_again || sent.error()==std::errc::operation_would_block || sent.error()==std::errc::interrupted)) {
                progress.write_blocked=true;return;
            }
            if (sent) {++progress.sent;++metrics_.sent;}
            else {++metrics_.send_errors;progress.send_error=sent.error();}
            cookie_.reset();
        }
        auto flush(Clock::time_point now,PortProgress& progress) -> std::expected<void,PortFailure> {
            using Sent=std::expected<void,std::error_code>;
            auto complete=[&](PeerSlot& slot,Sent result) -> std::expected<bool,PortFailure> {
                if (result) { ++progress.sent; ++metrics_.sent; }
                else if (result.error()==std::errc::resource_unavailable_try_again ||
                         result.error()==std::errc::operation_would_block || result.error()==std::errc::interrupted)
                    return false;
                else { ++metrics_.send_errors; progress.send_error=result.error(); }
                auto done=slot.endpoint->complete_send(slot.sending->serial,result.has_value(),now);
                if (!done) return port_detail::endpoint_failure(done.error());
                if (slot.sending->kind == OutboundKind::data && slot.sending->bytes.capacity() > spare_.capacity())
                    spare_ = std::move(slot.sending->bytes);
                clear_sending(slot);
                return true;
            };
            port_detail::DirectBatch direct;
            auto drain=[&]() -> std::expected<bool,PortFailure> {
                if constexpr (requires { outer_.batched(); }) return direct.flush(outer_,complete);
                return true;
            };
            if (!progress.write_blocked) flush_cookie(progress);
            for (std::size_t offset=0;offset<PeerCapacity;++offset) {
                auto position=(next_peer_+offset)%PeerCapacity; auto& slot=peers_[position];
                if (!slot.endpoint || !slot.sending) continue;
                if (!slot.endpoint->output_valid(slot.sending->serial)) { clear_sending(slot); continue; }
                auto handle=slot_handle(position); if (!handle) return port_detail::failure(PortError::stale_peer);
                auto& packet=*slot.sending;
                bool direct_allowed=!packet.relay && outer_.allows(packet.destination);
                if constexpr (requires { outer_.batched(); }) {
                    if (outer_.batched() && direct_allowed) {
                        if (!direct.add(slot)) continue;
                        auto done=drain();
                        if (!done) return std::unexpected(done.error());
                        if (!*done) { progress.write_blocked=true; return {}; }
                        continue;
                    }
                    // A relay or a policy rejection ends the direct prefix.
                    // Never overtake a blocked item on either path.
                    auto done=drain();
                    if (!done) return std::unexpected(done.error());
                    if (!*done) { progress.write_blocked=true; return {}; }
                }
                Sent sent = packet.relay ? outer_.send_relay(*handle,packet.bytes) :
                    direct_allowed ? outer_.send(packet.destination,packet.bytes) :
                    Sent{std::unexpected(std::make_error_code(std::errc::permission_denied))};
                auto done=complete(slot,sent);
                if (!done) return std::unexpected(done.error());
                if (!*done) { progress.write_blocked=true; return {}; }
            }
            auto done=drain();
            if (!done) return std::unexpected(done.error());
            if (!*done) progress.write_blocked=true;
            return {};
        }
    public:
        UdpPort(ConstructionKey, crypto::X25519Private identity, PortOptions options, OuterPolicy policy)
            : options_(options), outer_(std::move(policy)), identity_(std::move(identity)),
              ingress_(IdentityIngress::create(*identity_)) {}
        ~UdpPort() { stop(); }
        UdpPort(UdpPort const&)=delete;
        auto operator=(UdpPort const&) -> UdpPort& = delete;
        UdpPort(UdpPort&&)=delete;
        auto operator=(UdpPort&&) -> UdpPort& = delete;
        [[nodiscard]] static auto create(crypto::Services const& services, SecretKey private_bytes,
                                         PortOptions options, OuterPolicy policy) -> std::expected<std::unique_ptr<UdpPort>, PortFailure> {
            if (!options.business_packets || options.business_packets > 1024 || options.business_bytes < 68 ||
                options.business_bytes > 16 * 1024 * 1024 || options.tick.count() < 1 || options.tick.count() > 1000)
                return port_detail::failure(PortError::configuration);
            crypto::X25519Private identity(services, std::move(private_bytes));
            auto port = std::make_unique<UdpPort>(ConstructionKey{}, std::move(identity), options, std::move(policy));
            if (!port->ingress_) return port_detail::identity_failure(port->ingress_.error());
            return port;
        }
        [[nodiscard]] auto open(Clock::time_point now, Clock::time_point deadline = Clock::time_point::max())
            -> std::expected<void, PortFailure> {
            auto checked = observe(now);
            if (!checked) return checked;
            if (opened_) return port_detail::failure(PortError::already_open);
            if (deadline <= now) return port_detail::failure(PortError::configuration);
            auto rotated = rotate_cookie(now);
            if (!rotated) return rotated;
            opened_ = true;
            deadline_ = deadline;
            return {};
        }
        auto send_auxiliary(EndpointAddress target, Bytes packet) -> bool {
            return opened_ && !stopped_ && send(target, packet).has_value();
        }
        [[nodiscard]] auto add_peer(EndpointConfig config,std::span<std::uint8_t const> psk={}) -> std::expected<PeerHandle,PortFailure> {
            if (stopped_) return port_detail::failure(PortError::closed);
            if (!opened_) return port_detail::failure(PortError::not_open);
            if (config.mtu>PacketBytes-transport_overhead) return port_detail::failure(PortError::configuration);
            config.queue_packets=std::min(config.queue_packets,options_.business_packets); config.queue_bytes=std::min(config.queue_bytes,options_.business_bytes);
            auto handle = host_.registry().add();
            if (!handle) return port_detail::host_failure(handle.error());
            struct Reservation {
                UdpPort& port;
                PeerHandle handle;
                bool published = false;
                ~Reservation() {
                    if (published) return;
                    port.peers_[handle.slot].endpoint.reset();
                    (void)port.keys_.erase(handle);
                    (void)port.host_.registry().erase(handle);
                }
            } lease{*this, *handle};
            auto key = keys_.activate(*handle, config.peer_public);
            if (!key) return port_detail::identity_failure(key.error());
            try {
                auto endpoint = Endpoint::emplace_into(peers_[handle->slot].endpoint, identity_->duplicate(),
                                                       std::move(config), psk);
                if (!endpoint) return port_detail::endpoint_failure(endpoint.error());
            } catch (std::bad_alloc const&) {
                return port_detail::failure(PortError::allocation);
            }
            auto routed = routes_.activate(*handle);
            if (!routed) return port_detail::route_failure(routed.error());
            peers_[handle->slot].handle = *handle;
            lease.published = true;
            return *handle;
        }
        [[nodiscard]] auto assign_route(PeerHandle peer,AllowedPrefix const& prefix) noexcept -> std::expected<void,PortFailure> {
            if (!host_.registry().valid(peer)) return port_detail::failure(PortError::stale_peer);
            if (policy_epoch_==std::numeric_limits<std::uint64_t>::max()) return port_detail::failure(PortError::policy_exhausted);
            auto assigned=routes_.assign(peer,prefix); if (!assigned) return port_detail::route_failure(assigned.error());
            ++policy_epoch_; discard_business(); return {};
        }
        [[nodiscard]] auto remove_route(PeerHandle peer,AllowedPrefix const& prefix) noexcept -> std::expected<void,PortFailure> {
            if (!host_.registry().valid(peer)) return port_detail::failure(PortError::stale_peer);
            if (policy_epoch_==std::numeric_limits<std::uint64_t>::max()) return port_detail::failure(PortError::policy_exhausted);
            auto removed=routes_.unassign(peer,prefix);
            if (!removed) return port_detail::route_failure(removed.error());
            ++policy_epoch_;
            discard_business();
            return {};
        }
        [[nodiscard]] auto replace_allowed(PeerHandle peer,std::vector<AllowedPrefix> prefixes) noexcept -> bool {
            if (!host_.registry().valid(peer) || prefixes.empty() || !routing::prepare_prefixes(prefixes) ||
                policy_epoch_==std::numeric_limits<std::uint64_t>::max()) return false;
            peers_[peer.slot].endpoint->replace_allowed(std::move(prefixes));
            ++policy_epoch_;
            discard_business();
            return true;
        }
        [[nodiscard]] auto erase_peer(PeerHandle peer) noexcept -> std::expected<void,PortFailure> {
            if (!host_.registry().valid(peer)) return port_detail::failure(PortError::stale_peer);
            if (policy_epoch_==std::numeric_limits<std::uint64_t>::max()) return port_detail::failure(PortError::policy_exhausted);
            ++policy_epoch_; erase_peer_unchecked(peer); discard_business(); return {};
        }
        [[nodiscard]] auto change_peer_path(PeerHandle peer,std::optional<EndpointAddress> address,bool relay) noexcept
            -> std::expected<void,PortFailure> requires requires(std::span<const std::uint8_t> bytes) { outer_.send_relay(peer,bytes); } {
            if (!host_.registry().valid(peer)) return port_detail::failure(PortError::stale_peer);
            auto& slot=peers_[peer.slot];
            auto changed=slot.endpoint->change_path(address,relay);
            if (!changed) return port_detail::endpoint_failure(changed.error());
            if (slot.sending && !slot.endpoint->output_valid(slot.sending->serial)) clear_sending(slot);
            return sync(peer);
        }
        [[nodiscard]] auto peer_status(PeerHandle peer) const noexcept -> std::expected<EndpointStatus,PortFailure> {
            if (!host_.registry().valid(peer)) return port_detail::failure(PortError::stale_peer); return peers_[peer.slot].endpoint->status();
        }
        [[nodiscard]] auto request_handshake(PeerHandle peer,Clock::time_point now) -> std::expected<void,PortFailure> {
            auto checked=observe(now); if (!checked) return checked;
            if (!host_.registry().valid(peer)) return port_detail::failure(PortError::stale_peer);
            auto requested=peers_[peer.slot].endpoint->request_handshake(now); if (!requested) return port_detail::endpoint_failure(requested.error()); return {};
        }
        [[nodiscard]] auto route_peer(std::uint8_t family,std::span<std::uint8_t const> address) const noexcept -> std::optional<PeerHandle> {
            return routes_.lookup(family,address);
        }
        [[nodiscard]] auto enqueue_ip(std::span<std::uint8_t const> packet,Clock::time_point now) -> std::expected<PeerHandle,PortFailure> {
            auto checked=observe(now); if (!checked) return std::unexpected(checked.error());
            auto parsed=parse_inner_packet(packet); if (!parsed || parsed->packet.size()!=packet.size()) return port_detail::failure(PortError::configuration);
            auto peer=route_peer(parsed->family,std::span(parsed->destination).first(parsed->family==4 ? 4 : 16));
            if (!peer || !host_.registry().valid(*peer)) return port_detail::failure(PortError::no_route);
            return queue_ip(*peer, *parsed, now);
        }
        // The endpoint still checks its configured AllowedIPs. An explicit
        // exit can replace only a default, never a host or subnet route.
        [[nodiscard]] auto enqueue_ip_to(PeerHandle peer,std::span<std::uint8_t const> packet,Clock::time_point now)
            -> std::expected<PeerHandle,PortFailure> requires routing::ExitPolicy<OuterPolicy> {
            auto checked=observe(now); if (!checked) return std::unexpected(checked.error());
            if (!valid(peer)) return port_detail::failure(PortError::stale_peer);
            auto parsed=parse_inner_packet(packet); if (!parsed || parsed->packet.size()!=packet.size()) return port_detail::failure(PortError::configuration);
            auto address=std::span(parsed->destination).first(parsed->family==4 ? 4 : 16);
            if (!std::as_const(outer_).allows_exit(peer,parsed->family) || routes_.has_specific_route(parsed->family,address))
                return port_detail::failure(PortError::no_route);
            return queue_ip(peer, *parsed, now);
        }
        [[nodiscard]] auto consume_packet(auto&& consume) noexcept -> bool {
            prune_deliveries();
            if (!delivery_count_) return false;
            consume(std::as_const(deliveries_[delivery_head_]));
            discard_front();
            return true;
        }
        // The relay transport supplies an authenticated outer connection and
        // the sender's node key. WireGuard still verifies the inner message
        // and global source route, with no synthetic UDP roaming endpoint.
        [[nodiscard]] auto receive_relay(Key const& sender,std::span<const std::uint8_t> wire,Clock::time_point now)
            -> std::expected<void,PortFailure> requires requires(PeerHandle handle) { outer_.send_relay(handle,wire); } {
            auto checked=observe(now); if (!checked) return checked;
            if (!opened_) return port_detail::failure(PortError::not_open);
            if (wire.size()>PacketBytes || delivery_count_==PacketCapacity) return {};
            auto peer=keys_.view().find(sender);
            if (!peer || !host_.registry().valid(*peer)) return {};
            try {
                auto accepted = peers_[peer->slot].endpoint->receive_relay(wire, now, routes_.view(*peer, outer_));
                return received(*peer, std::move(accepted));
            } catch (std::bad_alloc const&) {
                return port_detail::failure(PortError::allocation);
            }
        }
        [[nodiscard]] auto valid(PeerHandle peer) const noexcept -> bool { return host_.registry().valid(peer); }
        [[nodiscard]] auto valid_output(Packet const& packet) const noexcept -> bool {
            return valid_output(packet.peer, packet.policy_epoch);
        }
        [[nodiscard]] auto valid_output(PeerHandle peer, std::uint64_t epoch) const noexcept -> bool {
            return !stopped_ && epoch == policy_epoch_ && host_.registry().valid(peer);
        }
        [[nodiscard]] auto poll(Clock::time_point now,std::chrono::system_clock::time_point wall) -> std::expected<PortProgress,PortFailure> {
            auto checked=observe(now); if (!checked) return std::unexpected(checked.error());
            if (!opened_) return port_detail::failure(PortError::not_open);
            if (now>=deadline_) { stop(); return port_detail::failure(PortError::timeout); }
            try {
                auto result = poll_step(now, wall);
                // The host reports AEAD allocation failure as a backend
                // failure. Drain outstanding work on either side of the ABI.
                if (!result && result.error().endpoint && result.error().endpoint->protocol == Error::backend)
                    stop();
                return result;
            } catch (std::bad_alloc const&) {
                stop();
                return port_detail::failure(PortError::allocation);
            }
        }
    private:
        auto poll_step(Clock::time_point now,std::chrono::system_clock::time_point wall) -> std::expected<PortProgress,PortFailure> {
            if (now-cookie_rotated_>=cookie_refresh_time) { auto rotated=rotate_cookie(now); if (!rotated) return std::unexpected(rotated.error()); }
            PortProgress progress{.next_poll=std::min(deadline_,port_detail::after(now,options_.tick))}; prune_deliveries();
            if (cookie_ && now>=cookie_->request.expires) {cookie_.reset();ingress_->cancel_cookie();}
            if (cookie_) flush_cookie(progress);
            for (std::size_t count=0;count<PacketCapacity;++count) {
                if (delivery_count_==PacketCapacity || (host_.queued_packets()==PacketCapacity && host_.status().packets==PacketCapacity)) { progress.read_paused=true; break; }
                // A single input can consume at most one candidate or one
                // delivery. Do not take a suffix we may have to leave unread.
                auto room=PacketCapacity-std::max({count,delivery_count_,host_.queued_packets()});
                auto datagram=port_detail::receive(outer_,input_,room,count==0);
                if (!datagram) return port_detail::failure(PortError::io,datagram.error());
                if (!*datagram) break; ++progress.received; ++metrics_.received;
                auto const& packet=**datagram;
                if (!packet.valid) { ++metrics_.dropped; continue; }
                static_assert(noexcept(outer_.allows(packet.source)));
                if (!outer_.allows(packet.source)) { ++metrics_.dropped; ++metrics_.source_rejects; continue; }
                auto wire=packet.wire;
                if constexpr (requires { outer_.receive_auxiliary(packet.source,wire,now); })
                    if (outer_.receive_auxiliary(packet.source,wire,now)) continue;
                PacketFields fields;
                auto type = message_type(wire, &fields);
                if (!type) { ++metrics_.dropped; continue; }
                auto cookie_required=options_.require_cookie;
                if(options_.auto_cookie && (*type==MessageType::initiation || *type==MessageType::response))
                    cookie_required|=handshake_pressure_.observe(now);
                if (*type==MessageType::initiation || (*type==MessageType::response && cookie_required)) {
                    std::optional<SelectedInitiation> selected;
                    auto action=port_detail::admit(identity_->services(), *ingress_,keys_.view(),metrics_,cookie_,wire,packet.source,
                        now,*type==MessageType::initiation,cookie_required,selected);
                    if (!action) return std::unexpected(action.error());
                    if (*action==port_detail::IngressAction::drop) continue;
                    if (*action==port_detail::IngressAction::challenge) {
                        if (!progress.write_blocked) flush_cookie(progress);
                        continue;
                    }
                    if (*action==port_detail::IngressAction::selected) {
                        auto peer=selected->peer();
                        if (!host_.registry().valid(peer)) { ++metrics_.dropped; continue; }
                        if constexpr (requires { outer_.allows_peer(peer,packet.source); })
                            if (!outer_.allows_peer(peer,packet.source)) { ++metrics_.source_rejects; continue; }
                        auto accepted=peers_[peer.slot].endpoint->receive_selected(std::move(*selected),keys_.view(),now,routes_.view(peer));
                        if (accepted && !cookie_) ingress_->cancel_cookie();
                        auto handled=received(peer,std::move(accepted));
                        if (!handled) return std::unexpected(handled.error());
                        continue;
                    }
                }
                if (!host_.enqueue_receiver(fields.receiver, wire, packet.source)) ++metrics_.dropped;
            }
            for (std::size_t count=0;count<PacketCapacity && delivery_count_<PacketCapacity;++count) {
                auto candidate=host_.take_view(); if (!candidate) break; ++progress.processed;
                auto peer=candidate->peer;
                if constexpr (requires { outer_.allows_peer(peer,candidate->source); })
                    if (!outer_.allows_peer(peer,candidate->source)) { ++metrics_.source_rejects; continue; }
                auto accepted=peers_[peer.slot].endpoint->receive(candidate->wire(),candidate->source,true,now,false,routes_.view(peer,outer_));
                if (accepted && candidate->wire()[0]==2 && !cookie_) ingress_->cancel_cookie();
                auto handled=received(peer,std::move(accepted)); if (!handled) return std::unexpected(handled.error());
            }
            port_detail::PeerBatch batch{identity_->services(), peers_,host_.registry().batch(),business_packets_,business_bytes_};
            auto stepped=batch.poll(next_peer_,now,wall);
            if (!stepped) return std::unexpected(stepped.error());
            auto flushed=flush(now,progress); if (!flushed) return std::unexpected(flushed.error());
            next_peer_=(next_peer_+1)%PeerCapacity;
            if (host_.queued_packets() && delivery_count_<PacketCapacity && host_.status().packets) progress.next_poll=now;
            if (cookie_) progress.next_poll=std::min(progress.next_poll,cookie_->request.expires);
            progress.read_paused|=delivery_count_==PacketCapacity; return progress;
        }
    public:
        [[nodiscard]] auto opened() const noexcept -> bool { return opened_; }
        [[nodiscard]] auto stopped() const noexcept -> bool { return stopped_; }
        [[nodiscard]] auto delivery_packets() const noexcept -> std::size_t { return delivery_count_; }
        [[nodiscard]] auto delivery_bytes() const noexcept -> std::size_t { return delivery_bytes_; }
        [[nodiscard]] auto business_packets() const noexcept -> std::size_t { return business_packets_; }
        [[nodiscard]] auto business_bytes() const noexcept -> std::size_t { return business_bytes_; }
        [[nodiscard]] auto status() noexcept -> PortStatus {
            prune_deliveries(); PortStatus result{.registry=host_.registry().status(),.ingress=host_.status(),.routes=routes_.status().prefixes,.keys=keys_.size(),
                .delivery_packets=delivery_count_,.delivery_bytes=delivery_bytes_,.pending_sends=std::size_t(cookie_.has_value()),
                .business_packets=business_packets_,.business_bytes=business_bytes_,.metrics=metrics_,.opened=opened_,.stopped=stopped_,
                .automatic_cookie_active=!stopped_ && options_.auto_cookie && observed_ && handshake_pressure_.active(*observed_)};
            for (auto const& slot:peers_) if (slot.endpoint) result.pending_sends+=slot.sending.has_value();
            return result;
        }
        auto stop() noexcept -> void {
            if (stopped_) return;
            stopped_=true;
            for (std::size_t position=0;position<PeerCapacity;++position) if (auto handle=slot_handle(position)) erase_peer_unchecked(*handle);
            host_.clear();
            while (delivery_count_) discard_front();
            cookie_.reset(); if (ingress_) ingress_->close(); identity_.reset();
            business_packets_=0; business_bytes_=0; opened_=false; stopped_=true;
        }
        [[nodiscard]] auto drained() noexcept -> bool { auto current=status(); return stopped_ && !current.registry.peers && !current.registry.indexes && !current.ingress.packets && !current.delivery_packets && !current.pending_sends && !current.routes && !current.keys && !current.business_packets; }
    };
}
