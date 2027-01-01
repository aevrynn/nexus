export module plugin.wireguard.port_types;
import std;
import plugin.wireguard.packet;
import plugin.wireguard.admission;
import plugin.wireguard.crypto;
import plugin.wireguard.endpoint;
import plugin.wireguard.host;
import plugin.wireguard.identity;
import plugin.wireguard.registry;
import plugin.wireguard.routing;

export namespace wireguard {
    enum class PortError { closed,not_open,already_open,clock,configuration,identity,entropy,allocation,io,stale_peer,route,host,endpoint,timeout,queue_full,no_route,policy_exhausted };
    struct PortFailure {
        PortError code;
        std::error_code system;
        std::optional<EndpointFailure> endpoint;
        std::optional<HostFailure> host;
        std::optional<routing::RouteError> route;
        std::optional<identity::Failure> identity;
    };
    struct PortOptions {
        std::size_t business_packets=64,business_bytes=1024*1024;
        std::chrono::milliseconds tick{10};
        bool require_cookie=false,auto_cookie=false;
    };
    struct PortMetrics {
        std::uint64_t received=0,sent=0,dropped=0,delivered=0,send_errors=0,authentication_rejects=0,replay_rejects=0,source_rejects=0,rate_limit_rejects=0;
    };
    struct PortStatus {
        RegistryStatus registry;
        HostQueueStatus ingress;
        std::size_t routes=0,keys=0,delivery_packets=0,delivery_bytes=0,pending_sends=0,business_packets=0,business_bytes=0;
        PortMetrics metrics;
        bool opened=false,stopped=false,automatic_cookie_active=false;
    };
    struct PortProgress {
        std::size_t received=0,sent=0,processed=0;
        bool read_paused=false,write_blocked=false;
        Clock::time_point next_poll;
        std::optional<std::error_code> send_error;
    };
    struct PortPacket {
        PeerHandle peer;
        std::vector<std::uint8_t> bytes;
        std::uint64_t serial=0;
        std::uint64_t policy_epoch=0;
    };
    namespace port_detail {
        struct Input {
            EndpointAddress source;
            Bytes wire;
            bool valid;
        };
        using InputResult = std::expected<std::optional<Input>,std::error_code>;
        inline auto input(EndpointAddress source,std::size_t count,bool valid,Bytes storage) noexcept -> Input {
            if (!valid || count>storage.size()) return {source,{},false};
            return {source,storage.first(count),true};
        }

        // A borrowed input survives only until the next receive. The port
        // processes it and takes ownership of any admitted candidate first.
        inline auto receive(auto& outer,std::span<std::uint8_t> storage,std::size_t room,bool initial)
            -> InputResult {
            if constexpr (requires { outer.receive_ready(storage,room,initial); }) {
                return outer.receive_ready(storage,room,initial);
            } else {
                auto datagram=outer.receive(storage);
                if (!datagram) return std::unexpected(datagram.error());
                if (!*datagram) return std::nullopt;
                auto const& packet=**datagram;
                return input(packet.source,packet.size,packet.valid,storage);
            }
        }

        // Counts only handshake-shaped UDP packets, not ordinary transport
        // traffic. This is a conservative pressure signal, not authentication
        // or an estimate of actual CPU load. Owned by a single port executor.
        class HandshakePressure {
            Clock::time_point updated_{}, until_{};
            std::chrono::nanoseconds tokens_{};
            bool started_{};
        public:
            [[nodiscard]] auto active(this HandshakePressure const& self, Clock::time_point now) noexcept -> bool {
                return now < self.until_;
            }
            auto observe(this HandshakePressure& self, Clock::time_point now) noexcept -> bool {
                using namespace std::chrono_literals;
                constexpr auto cost = 31'250'000ns;
                constexpr auto capacity = 32 * cost;
                if (self.started_ && now < self.updated_) return self.active(self.updated_);
                if (self.started_) self.tokens_ += std::min(capacity - self.tokens_, std::chrono::duration_cast<std::chrono::nanoseconds>(now - self.updated_));
                else self.tokens_ = capacity;
                self.started_ = true;
                self.updated_ = now;
                if (self.tokens_ >= cost) self.tokens_ -= cost;
                else self.until_ = now >= Clock::time_point::max() - 1s ? Clock::time_point::max() : now + 1s;
                return self.active(now);
            }
        };
        inline auto failure(PortError code,std::error_code system={}) -> std::unexpected<PortFailure> { return std::unexpected(PortFailure{.code=code,.system=system}); }
        inline auto endpoint_failure(EndpointFailure error) -> std::unexpected<PortFailure> { return std::unexpected(PortFailure{.code=PortError::endpoint,.endpoint=error}); }
        inline auto host_failure(HostFailure error) -> std::unexpected<PortFailure> { return std::unexpected(PortFailure{.code=PortError::host,.host=error}); }
        inline auto route_failure(routing::RouteError error) -> std::unexpected<PortFailure> { return std::unexpected(PortFailure{.code=PortError::route,.route=error}); }
        inline auto identity_failure(identity::Failure error) -> std::unexpected<PortFailure> { return std::unexpected(PortFailure{.code=PortError::identity,.identity=error}); }
        inline auto after(Clock::time_point now,Clock::duration delay) noexcept -> Clock::time_point {
            return now.time_since_epoch()>Clock::duration::max()-delay ? Clock::time_point::max() : now+delay;
        }
        struct PeerSlot { std::optional<PeerHandle> handle; std::optional<Endpoint> endpoint; std::optional<EndpointDatagram> sending; std::size_t pending_business_bytes=0; };
        [[nodiscard]] inline auto entropy(crypto::Services const& services, crypto::Output output) noexcept
            -> std::expected<void, PortFailure> {
            if (!crypto::random(services, output)) return failure(PortError::entropy);
            return {};
        }
        inline auto clear_sending(PeerSlot& slot,std::uint16_t& business_packets_,std::uint32_t& business_bytes_) noexcept -> void {
            if (slot.pending_business_bytes) {
                --business_packets_;
                business_bytes_-=static_cast<std::uint32_t>(slot.pending_business_bytes);
                slot.pending_business_bytes=0;
            }
            slot.sending.reset();
        }

        // Endpoints retain ciphertext and its serial until the socket
        // actually accepts it. No queue owns a second copy of a datagram.
        class DirectBatch {
            std::array<PeerSlot*,32> slots_;
            std::size_t count_=0;
        public:
            auto add(PeerSlot& slot) noexcept -> bool {
                slots_[count_++]=&slot;
                return count_==slots_.size();
            }
            auto flush(auto& outer,auto& complete) -> std::expected<bool,PortFailure> {
                auto pending=std::span(slots_).first(std::exchange(count_,0));
                while (!pending.empty()) {
                    if (pending.size()==1) {
                        auto& item=*pending.front()->sending;
                        return complete(*pending.front(),outer.send(item.destination,item.bytes));
                    }
                    auto result=outer.send_batch(pending);
                    if (result == -1) {
                        // A terminal error applies only to the head. Keep the
                        // following peers eligible, as on the scalar path.
                        auto done=complete(*pending.front(),std::unexpected(std::make_error_code(std::errc::io_error)));
                        if (!done || !*done) return done;
                        pending=pending.subspan(1);
                        continue;
                    }
                    if (result<0 || static_cast<std::size_t>(result)>pending.size()) return failure(PortError::io);
                    auto accepted=static_cast<std::size_t>(result);
                    for (auto* slot:pending.first(accepted)) {
                        auto done=complete(*slot,{});
                        if (!done) return done;
                    }
                    return accepted==pending.size();
                }
                return true;
            }
        };

        enum class IngressAction { drop, challenge, indexed, selected };
        // Admission is only entered for a handshake. Transport traffic goes
        // directly to the indexed queue without building a handshake result.
        [[gnu::noinline]] inline auto admit(crypto::Services const& services, IdentityIngress& ingress,PeerKeyView keys,PortMetrics& metrics,
            std::optional<admission::Reply>& cookie,std::span<const std::uint8_t> wire,EndpointAddress source,
            Clock::time_point now,bool initiation,bool required,std::optional<SelectedInitiation>& selected)
            -> std::expected<IngressAction,PortFailure> {
            auto reject=[&](identity::Failure error) -> std::expected<IngressAction,PortFailure> {
                ++metrics.dropped;
                if (error.code==identity::ErrorCode::rate_limited) ++metrics.rate_limit_rejects;
                if (error.protocol==Error::backend) return identity_failure(error);
                return IngressAction::drop;
            };
            admission::CookieRequest request;
            if (initiation) {
                auto result=ingress.receive(wire,source,true,now,keys,required,!cookie);
                if (!result) return reject(result.error());
                if (!result->cookie) {
                    selected.emplace(std::move(*result->selected));
                    return IngressAction::selected;
                }
                request=*result->cookie;
            } else {
                auto result=ingress.admit_response(wire,source,true,now,true,!cookie);
                if (!result) return reject(result.error());
                if (!result->cookie) return IngressAction::indexed;
                request=*result->cookie;
            }
            std::array<std::uint8_t,24> nonce{};
            auto filled=entropy(services, nonce);
            if (!filled) return std::unexpected(filled.error());
            auto reply=ingress.respond_cookie(request,nonce,now);
            if (!reply) return identity_failure(identity::Failure{identity::ErrorCode::admission,{},reply.error()});
            cookie=*reply;
            return IngressAction::challenge;
        }

        // A reservation is visible only after a fully encoded handshake has
        // installed its receiver index. Roll it back on every earlier exit.
        [[nodiscard]] inline auto prepare_handshake(crypto::Services const& services, RegistryBatch& registry,
                PeerHandle peer, Endpoint& endpoint, HandshakeRequest request, Clock::time_point now,
                std::chrono::system_clock::time_point wall)
            -> std::expected<std::optional<EndpointDatagram>, PortFailure> {
            SecretKey bytes;
            if (!crypto::random(services, bytes.writable())) return failure(PortError::entropy);
            crypto::X25519Private ephemeral(services, std::move(bytes));
            std::array<std::uint8_t, 4> seed;
            if (!crypto::random(services, seed)) return failure(PortError::entropy);
            auto index = registry.reserve(peer, request.ticket, load_le32(seed));
            if (!index) return host_failure(index.error());
            struct Lease {
                RegistryBatch& registry;
                IndexReservation reservation;
                bool committed = false;
                ~Lease() {
                    if (!committed) (void)registry.release(reservation);
                }
            } lease{registry, *index};

            auto encode = [&]() -> std::expected<EndpointDatagram, PortFailure> {
                if (request.reason == HandshakeReason::response) {
                    auto result = endpoint.respond(request, index->index, std::move(ephemeral), now, IndexMode::exact);
                    if (!result) return endpoint_failure(result.error());
                    return std::move(*result);
                }
                auto seconds = std::chrono::floor<std::chrono::seconds>(wall.time_since_epoch());
                if (seconds.count() < 0) return failure(PortError::clock);
                auto nanos = std::chrono::duration_cast<std::chrono::nanoseconds>(wall.time_since_epoch() - seconds);
                auto timestamp = make_timestamp(seconds.count(), static_cast<std::uint32_t>(nanos.count()));
                if (!timestamp) return failure(PortError::clock);
                constexpr auto threshold = (std::uint32_t{0} - 334) % 334;
                for (unsigned attempt = 0; attempt < 16; ++attempt) {
                    if (!crypto::random(services, seed)) return failure(PortError::entropy);
                    auto sample = load_le32(seed);
                    if (sample < threshold) continue;
                    auto jitter = std::chrono::milliseconds(sample % 334);
                    auto result = endpoint.initiate(request, index->index, std::move(ephemeral), *timestamp, jitter, now, IndexMode::exact);
                    if (!result) return endpoint_failure(result.error());
                    return std::move(*result);
                }
                return failure(PortError::entropy);
            };
            auto result = encode();
            auto synced = registry.sync(peer, endpoint);
            if (!synced) return host_failure(synced.error());
            if (!result) {
                auto const& error = result.error();
                if (error.endpoint && (error.endpoint->code == EndpointError::not_due ||
                                       error.endpoint->code == EndpointError::stale_attempt))
                    return std::nullopt;
                return std::unexpected(error);
            }
            lease.committed = true;
            return std::move(*result);
        }

        class PeerBatch {
            crypto::Services const& services_;
            std::span<PeerSlot> peers_;
            RegistryBatch registry_;
            std::uint16_t& business_packets_;
            std::uint32_t& business_bytes_;
            auto clear_sending(PeerSlot& slot) noexcept -> void {
                port_detail::clear_sending(slot,business_packets_,business_bytes_);
            }
            auto sync(PeerHandle peer) noexcept -> std::expected<void,PortFailure> {
                auto result=registry_.sync(peer,*peers_[peer.slot].endpoint);
                if (!result) return host_failure(result.error());
                return {};
            }
        public:
            PeerBatch(crypto::Services const& services, std::span<PeerSlot> peers, RegistryBatch registry,
                      std::uint16_t& packets, std::uint32_t& bytes) noexcept
                : services_(services), peers_(peers), registry_(registry), business_packets_(packets), business_bytes_(bytes) {}
            [[gnu::noinline]] auto poll(std::size_t next_peer_,Clock::time_point now,std::chrono::system_clock::time_point wall)
                -> std::expected<void,PortFailure> {
                for (std::size_t i=0;i<peers_.size();++i) {
                    auto position=next_peer_+i;
                    if (position>=peers_.size()) position-=peers_.size();
                    auto& slot=peers_[position];
                    if (!slot.endpoint) continue;
                    auto handle=slot.handle; if (!handle || !registry_.valid(*handle)) return port_detail::failure(PortError::stale_peer);
                    auto packets_before=slot.endpoint->queued_packets(),bytes_before=slot.endpoint->queued_bytes();
                    auto output=slot.endpoint->poll(now);
                    auto packets_after=slot.endpoint->queued_packets(),bytes_after=slot.endpoint->queued_bytes();
                    business_packets_-=static_cast<std::uint16_t>(packets_before-packets_after);
                    business_bytes_-=static_cast<std::uint32_t>(bytes_before-bytes_after);
                    if (!output) {
                        if (slot.sending && !slot.endpoint->output_valid(slot.sending->serial)) clear_sending(slot);
                        if (output.error().code==EndpointError::source) continue;
                        return port_detail::endpoint_failure(output.error());
                    }
                    auto synced=sync(*handle); if (!synced) return std::unexpected(synced.error());
                    if (slot.sending && !slot.endpoint->output_valid(slot.sending->serial)) clear_sending(slot);
                    if (output->handshake) {
                        auto prepared = prepare_handshake(services_, registry_, *handle, *slot.endpoint, *output->handshake, now, wall);
                        if (!prepared) return std::unexpected(prepared.error());
                        output->datagram = std::move(*prepared);
                    }
                    if (output->datagram) {
                        clear_sending(slot);
                        if (output->datagram->kind==OutboundKind::data) {
                            auto popped=bytes_before-bytes_after;
                            slot.pending_business_bytes=popped;
                            if (popped) { ++business_packets_; business_bytes_+=static_cast<std::uint32_t>(popped); }
                        }
                        slot.sending=std::move(*output->datagram);
                    }
                }
                return {};
            }
        };
    }
}
