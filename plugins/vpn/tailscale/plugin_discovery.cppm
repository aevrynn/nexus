// Tailscale Disco NAT-traversal & STUN path discovery module.
export module plugin.tailscale.discovery;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;
import plugin.tailscale.map_session;
import plugin.tailscale.control_messages;
import plugin.tailscale.peer_relay;
import plugin.sdk.box;
import plugin.tailscale.snapshot;
import plugin.tailscale.stun_queries;
import plugin.tailscale.wireguard_routes;

export namespace tailscale::discovery {
    using Clock = std::chrono::steady_clock;
    using Wall = std::chrono::system_clock;
    using Key = control_messages::DiscoKey;
    using Address = SocketAddress;
    using Transaction = stun::Transaction;
    using Bytes = std::span<const std::uint8_t>;
    inline constexpr std::array<std::uint8_t,6> magic{0x54,0x53,0xf0,0x9f,0x92,0xac};
    inline constexpr std::size_t header = magic.size() + Key{}.size() + box::nonce_size;
    inline constexpr std::uint8_t msg_ping = 0x01;
    inline constexpr std::uint8_t msg_pong = 0x02;
    inline constexpr std::uint8_t msg_call_me_maybe = 0x03;
    inline constexpr std::uint8_t msg_version = 0x00;
    inline constexpr std::size_t call_me_maybe_entry_size = 18;
    inline constexpr std::size_t max_call_me_maybe_endpoints = 32;
    inline constexpr std::size_t max_candidates = control_messages::max_endpoints;
    inline constexpr std::size_t max_plaintext_size = 1024;
    inline constexpr auto interval = std::chrono::seconds(1);
    inline constexpr auto lifetime = std::chrono::seconds(3);
    inline constexpr auto call_me_maybe_interval = std::chrono::seconds(5);

    struct AllowAll {
        constexpr auto operator()(Address const&) const noexcept -> bool { return true; }
    };

    struct NoRelay {
        constexpr auto operator()(Key const&, Bytes) const noexcept -> bool { return false; }
    };

    [[nodiscard]] inline auto valid_endpoint(Address const& ep) noexcept -> bool {
        std::size_t const width = ep.family == 4 ? 4u : ep.family == 6 ? 16u : 0u;
        return width != 0 && ep.port != 0 &&
               std::ranges::any_of(std::span(ep.address).first(width), [](auto b) { return b != 0; });
    }

    [[nodiscard]] inline auto normalize_endpoint(Address const& ep) noexcept -> Address {
        Address out{ep.family, {}, ep.port};
        if (ep.family == 4) std::copy_n(ep.address.begin(), 4, out.address.begin());
        else if (ep.family == 6) out.address = ep.address;
        return out;
    }

    [[nodiscard]] inline auto is_disco_frame(Bytes packet) noexcept -> bool {
        return packet.size() >= header + box::tag_size + 2 &&
               std::ranges::equal(packet.first(magic.size()), magic);
    }

    using AdvertisedEndpoints = std::array<std::uint8_t,2+max_call_me_maybe_endpoints*call_me_maybe_entry_size>;

    [[nodiscard]] inline auto encode_call_me_maybe(AdvertisedEndpoints& out,std::span<Address const> local,
                                                   std::optional<Address> mapped) -> Bytes {
        inplace_vector<Address,max_call_me_maybe_endpoints> unique;
        auto include=[&](Address const& ep) {
            if (unique.size()==max_call_me_maybe_endpoints || !valid_endpoint(ep)) return;
            auto normalized=normalize_endpoint(ep);
            if (!std::ranges::contains(unique,normalized)) unique.push_back(normalized);
        };
        for (auto const& ep:local) include(ep);
        if (mapped) include(*mapped);
        out[0]=msg_call_me_maybe;
        out[1]=msg_version;
        auto* pos=out.data()+2;
        for (auto const& ep:unique) {
            if (!wire::disco_write_address(pos,call_me_maybe_entry_size,ep.family,ep.address.data(),ep.port)) return {};
            pos+=call_me_maybe_entry_size;
        }
        return {out.data(),pos};
    }

    [[nodiscard]] inline auto decode_call_me_maybe(Bytes payload)
        -> std::optional<inplace_vector<Address, max_call_me_maybe_endpoints>> {

        if (payload.size()<2 || ::tailscale::wire::disco_read(payload.data(),payload.size(),nullptr)!=msg_call_me_maybe)
            return std::nullopt;
        auto const body = payload.subspan(2);
        auto const count = body.size() / call_me_maybe_entry_size;
        if (count > max_call_me_maybe_endpoints) return std::nullopt;
        inplace_vector<Address, max_call_me_maybe_endpoints> out;
        for (std::size_t i = 0; i < count; ++i) {
            Address ep;
            auto entry=body.data()+i*call_me_maybe_entry_size;
            if (::tailscale::wire::disco_address(entry,call_me_maybe_entry_size,&ep.family,ep.address.data(),&ep.port) &&
                std::ranges::find(out,ep)==out.end()) out.push_back(ep);
        }
        return out;
    }

    struct PendingPing {
        Address target{};
        Transaction transaction{};
        Clock::time_point sent{};
        bool active = false;
    };

    struct RelayPath {
        peer_relay::Offer offer;
        box::SharedKey server_key;
        peer_relay::Bind bind;
        Clock::time_point expires, next;
        inplace_vector<Address,peer_relay::max_addresses> candidates;
        std::optional<Address> source;
        Transaction probe{};
        bool pending=false;
        bool ready=false;
        bool notify=false;
        std::optional<Key> allocator;
    };
    struct RelayAllocation {
        Key server;
        std::uint32_t generation;
        Clock::time_point expires;
    };

    struct Peer {
        Key node, key;
        box::SharedKey secret;
        inplace_vector<Address, max_candidates> candidates;
        inplace_vector<Address, max_candidates> control_candidates;
        std::optional<Address> verified;
        std::array<PendingPing, max_candidates> pending_pings{};
        std::size_t pending_cursor = 0;
        Clock::time_point next{}, expires{}, next_call_me_maybe{};
        std::optional<Clock::time_point> last_ping, last_cmm_rx;
        std::size_t cursor = 0;
        std::unique_ptr<RelayPath> relay;
        std::optional<RelayAllocation> allocation;
        Clock::time_point next_allocation{};
    };

    class Paths {
        Keys const& keys_;
        std::optional<crypto::X25519Private> identity_;
        std::optional<Key> local_;
        Key node_{};
        std::vector<Peer> peers_;
        std::optional<Address> stun_server_, mapped_;
        Clock::time_point next_stun_{}, mapping_expiry_{};
        stun::Queries<1> queries_;
        bool changed_ = false;
        bool relay_changed_ = false;
        std::size_t relay_count_{};
        struct RelayServer {
            Key node;
            std::uint16_t region;
        };
        std::vector<RelayServer> relay_servers_;
        Clock::time_point next_allocation_{};
        std::uint32_t allocation_generation_{};

        auto seal(std::span<std::uint8_t> wire, box::SharedKey const& key, Bytes body) const -> std::optional<std::size_t> {
            if (!local_ || body.size() > max_plaintext_size || wire.size() < header + body.size() + box::tag_size)
                return std::nullopt;
            std::ranges::copy(magic, wire.begin());
            std::ranges::copy(*local_, wire.begin() + magic.size());
            auto nonce = wire.subspan(magic.size() + local_->size(), box::nonce_size);
            if (!crypto::random_bytes(keys_,nonce)) return std::nullopt;
            auto length = key.seal_to(wire.subspan(header), nonce, body);
            if (!length) return std::nullopt;
            return header + *length;
        }

        template<class Send>
        auto send(Send& transmit, Peer const& peer, Address address, Bytes body) const -> bool {
            std::array<std::uint8_t, header + max_plaintext_size + box::tag_size> wire;
            auto n = seal(wire, peer.secret, body);
            return n && transmit(address, std::span(wire).first(*n));
        }

        template<class SendRelay>
        auto send_call_me_maybe(SendRelay& transmit_relay, Peer const& peer, Bytes body) const -> bool {
            std::array<std::uint8_t, header + max_plaintext_size + box::tag_size> wire;
            auto n = seal(wire, peer.secret, body);
            return n && transmit_relay(peer.node, std::span(wire).first(*n));
        }

        template<class Send>
        auto send_ping(Send& transmit, Peer& peer, Address target, Clock::time_point now) -> bool {
            Transaction tx{};
            if (!crypto::random_bytes(keys_,tx)) return false;
            std::array<std::uint8_t,46> ping;

            if (::tailscale::wire::disco_ping(ping.data(),ping.size(),tx.data(),node_.data())!=ping.size()) return false;
            if (!send(transmit, peer, target, ping)) return false;
            auto slot = std::ranges::find_if(peer.pending_pings, [&](auto const& p) {
                return !p.active || now >= p.sent + lifetime;
            });
            if (slot == peer.pending_pings.end()) {
                slot = peer.pending_pings.begin() + (peer.pending_cursor++ % peer.pending_pings.size());
            }
            *slot = PendingPing{target, tx, now, true};
            return true;
        }

        auto reset_relay(Peer& peer) noexcept -> void {
            if (!peer.relay) return;
            relay_changed_|=peer.relay->ready;
            peer.relay.reset();
            --relay_count_;
        }

        template<class Send>
        auto send_relay_disco(Send& send, Address address, std::uint32_t vni, bool control,
                             box::SharedKey const& key, Bytes body) const -> bool {
            constexpr auto prefix=peer_relay::header_size;
            std::array<std::uint8_t,prefix+header+box::tag_size+max_plaintext_size> packet;
            auto output=std::span(packet);
            auto length=seal(output.subspan(prefix),key,body);
            if (!length) return false;
            peer_relay::encode_header(packet.data(),{vni,peer_relay::disco_packet,control});
            return send(address,output.first(prefix+*length));
        }

        template<class Send>
        auto probe_relay(Peer& peer, Clock::time_point now, Send& transmit) -> void {
            auto& relay=*peer.relay;
            if (!relay.source) {
                for (auto const& ep:relay.candidates)
                    (void)send_relay_disco(transmit,ep,relay.offer.vni,true,relay.server_key,relay.bind);
                relay.next=now+interval;
                return;
            }
            auto cadence=relay.ready
                ? std::clamp(relay.offer.idle_timeout/3,std::chrono::nanoseconds(std::chrono::milliseconds(200)),
                             std::chrono::nanoseconds(std::chrono::seconds(5)))
                : std::chrono::nanoseconds(interval);
            relay.next=now+cadence;
            // Keep the same outstanding ID across retries so a slow answer can
            // still complete the probe. Each transmitted frame gets a new nonce.
            if (!relay.pending && !crypto::random_bytes(keys_,relay.probe)) return;
            std::array<std::uint8_t,46> ping;
            if (!wire::disco_ping(ping.data(),ping.size(),relay.probe.data(),node_.data())) return;
            relay.pending=send_relay_disco(transmit,*relay.source,relay.offer.vni,false,peer.secret,ping) ||
                          relay.pending;
        }

        template<class Send, class Allowed>
        auto accept_offer(Peer& peer, Bytes body, Clock::time_point now, Send& transmit, Allowed& allowed,
                          std::optional<Key> allocator={}) -> bool {
            auto offer=peer_relay::decode_offer(body,*local_,peer.key);
            if (!offer) return false;
            auto candidates=offer->addresses;
            erase_if(candidates,[&](auto const& address){return !valid_endpoint(address) || !allowed(address);});
            if (candidates.empty()) return false;
            if (auto const& prev=peer.relay; prev && now<prev->expires &&
                (prev->ready || (prev->offer.server==offer->server && prev->offer.order>=offer->order))) return true;
            auto secret=box::SharedKey::derive(keys_,identity_->view(),offer->server);
            std::array<std::uint8_t,4> random;
            if (!secret || !crypto::random_bytes(keys_,random)) return false;
            auto generation=peer_relay::read<std::uint32_t>(random.data());
            auto bind=peer_relay::encode_bind(*offer,peer.key,generation ? generation : 1);
            auto expires=now+offer->bind_timeout;
            auto next=std::make_unique<RelayPath>(
                RelayPath{std::move(*offer),std::move(*secret),bind,expires,now,std::move(candidates)});
            next->allocator=std::move(allocator);
            next->notify=next->allocator.has_value();
            reset_relay(peer);
            peer.relay=std::move(next);
            peer.allocation.reset();
            ++relay_count_;
            probe_relay(peer,now,transmit);
            return true;
        }

        template<class SendRelay>
        auto request_relay(Peer& peer,Clock::time_point now,std::uint16_t region,SendRelay& transmit) -> bool {
            auto candidate=std::ranges::find_if(relay_servers_,[&](auto const& server) {
                return server.region==region && server.node!=peer.node;
            });
            if (candidate==relay_servers_.end()) return false;
            auto server=std::ranges::find(peers_,candidate->node,&Peer::node);
            if (server==peers_.end()) return false;
            if (!++allocation_generation_) ++allocation_generation_;
            std::array<std::uint8_t,70> request{peer_relay::allocate,0};
            std::ranges::copy(*local_,request.begin()+2);
            std::ranges::copy(peer.key,request.begin()+34);
            peer_relay::write(request.data()+66,allocation_generation_);
            if (!send_call_me_maybe(transmit,*server,request)) return false;
            peer.allocation=RelayAllocation{server->node,allocation_generation_,now+std::chrono::seconds(10)};
            peer.next_allocation=now+std::chrono::seconds(15);
            next_allocation_=now+std::chrono::milliseconds(250);
            return true;
        }

    public:
        Paths(Keys const& keys, Bytes node, bool enabled, std::optional<Address> stun_server) : keys_(keys), stun_server_(stun_server) {
            auto key = crypto::X25519Private::from_bytes(keys_,node);
            if (key) if (auto public_key = key->public_key()) node_ = *public_key;
            Key secret;
            if (enabled && crypto::random_bytes(keys_,secret)) {
                auto identity = crypto::X25519Private::from_bytes(keys_,secret);
                crypto::cleanse(secret);
                if (identity) if (auto public_key = identity->public_key()) {
                    local_ = *public_key;
                    identity_.emplace(std::move(*identity));
                }
            }
        }

        auto public_key() const noexcept -> std::optional<Key> { return local_; }
        auto set_stun(Address server) noexcept -> void {
            if (server==stun_server_) return;
            stun_server_=server;
            queries_.clear();
            next_stun_={};
        }
        auto mapped_endpoint() const noexcept -> std::optional<Address> { return mapped_; }
        auto changed() noexcept -> bool { return std::exchange(changed_, false); }
        auto relay_changed() noexcept -> bool { return std::exchange(relay_changed_,false); }
        auto reset_relays() noexcept -> void {
            for (auto& peer:peers_) {
                reset_relay(peer);
                peer.allocation.reset();
                peer.next_allocation={};
            }
        }
        auto clear() noexcept -> void {
            peers_.clear(); changed_ = false;
            relay_count_=0; relay_changed_=false;
            relay_servers_.clear(); next_allocation_={};
            queries_.clear(); mapped_.reset(); next_stun_ = mapping_expiry_ = {};
        }

        auto install(map_session::State const& state) -> void {
            if (!identity_) return;
            std::vector<Peer> next;
            relay_servers_.clear();
            next.reserve(std::min(peers_.size(), state.peers().size()));
            auto now = Wall::now();
            auto const* self=state.self();
            for (auto const& remote : state.peers()) {
                if (!remote.discovery || !wireguard_routes::usable(remote, now) ||
                    std::ranges::count(state.peers(), remote.discovery, [](auto const& x) noexcept -> auto const& { return x.discovery; }) != 1) continue;
                Key node;
                std::ranges::copy(remote.key.view(), node.begin());
                inplace_vector<Address, max_candidates> addresses;
                for (auto const& endpoint : remote.endpoints)
                    addresses.push_back(normalize_endpoint({endpoint.family, endpoint.address, endpoint.port}));
                auto same = std::ranges::find_if(peers_, [&](auto const& previous) {
                    return previous.node == node && previous.key == *remote.discovery && previous.control_candidates == addresses;
                });
                if (same != peers_.end()) next.push_back(std::move(*same));
                else {
                    auto secret = box::SharedKey::derive(keys_, identity_->view(), *remote.discovery);
                    if (!secret) continue;
                    next.push_back(Peer{node, *remote.discovery, std::move(*secret), addresses, addresses});
                }
                if (self && remote.home_derp>0 && state.allows_relay_target(remote,*self))
                    relay_servers_.push_back({node,static_cast<std::uint16_t>(remote.home_derp)});
            }
            peers_ = std::move(next);
            relay_count_=std::ranges::count_if(peers_,[](auto const& peer){return bool(peer.relay);});
            for (auto& peer:peers_) {
                if (peer.allocation && !std::ranges::contains(relay_servers_,peer.allocation->server,&RelayServer::node))
                    peer.allocation.reset();
                if (peer.relay && peer.relay->allocator &&
                    !std::ranges::contains(relay_servers_,*peer.relay->allocator,&RelayServer::node))
                    reset_relay(peer);
            }
            changed_ = false;
        }

        auto verified(Key const& node) const noexcept -> std::optional<Address> {
            auto peer = std::ranges::find(peers_, node, [](auto const& x) noexcept -> auto const& { return x.node; });
            return peer == peers_.end() ? std::nullopt : peer->verified;
        }

        auto candidates(Key const& node) const -> inplace_vector<Address, max_candidates> {
            auto peer = std::ranges::find(peers_, node, [](auto const& x) noexcept -> auto const& { return x.node; });
            return peer == peers_.end() ? inplace_vector<Address, max_candidates>{} : peer->candidates;
        }

        auto relay_target(Key const& node) const noexcept -> std::optional<peer_relay::Target> {
            if (!relay_count_) return {};
            auto peer=std::ranges::find(peers_,node,&Peer::node);
            if (peer==peers_.end() || !peer->relay || !peer->relay->ready) return {};
            return peer_relay::Target{*peer->relay->source,peer->relay->offer.vni};
        }

        auto reject_relay(Key const& node) noexcept -> void {
            auto peer=std::ranges::find(peers_,node,&Peer::node);
            if (peer!=peers_.end()) reset_relay(*peer);
        }

        template<class Send, class Deliver>
        auto receive_peer_relay(Address source,Bytes packet,Clock::time_point now,Send transmit,Deliver deliver) -> bool {
            auto frame=peer_relay::decode_header(packet);
            if (!frame) return false;
            if (!relay_count_) return true;
            auto payload=packet.subspan(peer_relay::header_size);
            auto sender=frame->protocol==peer_relay::disco_packet && is_disco_frame(payload)
                ? payload.subspan(magic.size(),Key{}.size()) : Bytes{};
            if (frame->protocol==peer_relay::disco_packet && sender.empty()) return true;
            auto peer=std::ranges::find_if(peers_,[&](Peer const& p) {
                if (!p.relay || p.relay->offer.vni!=frame->vni || now>=p.relay->expires) return false;
                auto const& path=*p.relay;
                if (path.source ? *path.source!=source : !std::ranges::contains(path.candidates,source))
                    return false;
                return sender.empty() || std::ranges::equal(sender,frame->control ? path.offer.server : p.key);
            });
            if (peer==peers_.end()) return true;
            auto& relay=*peer->relay;
            if (frame->protocol==peer_relay::wireguard_packet) {
                if (relay.ready) deliver(peer->node,payload);
                return true;
            }
            if (payload.size()>header+box::tag_size+max_plaintext_size) return true;
            std::array<std::uint8_t,max_plaintext_size> plain;
            auto const& key=frame->control ? relay.server_key : peer->secret;
            auto length=key.open_to(plain,payload.subspan(header-box::nonce_size,box::nonce_size),payload.subspan(header));
            if (!length || *length<2 || plain[1]!=msg_version) return true;
            if (frame->control) {
                if (plain[0]!=peer_relay::bind_challenge || *length!=peer_relay::bind_size ||
                    relay.ready || !std::ranges::equal(std::span(plain).subspan(2,40),std::span(relay.bind).subspan(2,40)))
                    return true;
                plain[0]=peer_relay::bind_answer;
                if (send_relay_disco(transmit,source,frame->vni,true,relay.server_key,std::span(plain).first(*length))) {
                    relay.source=source;
                    probe_relay(*peer,now,transmit);
                }
                return true;
            }
            if (!relay.source || *length<14) return true;
            auto type=wire::disco_read(plain.data(),*length,peer->node.data());
            auto id=std::span(plain).subspan(2,Transaction{}.size());
            if (type==msg_pong && relay.pending && std::ranges::equal(id,relay.probe)) {
                relay.pending=false;
                relay_changed_|=!std::exchange(relay.ready,true);
                relay.expires=now+relay.offer.idle_timeout;
            } else if (type==msg_ping) {
                std::array<std::uint8_t,32> pong;
                if (wire::disco_pong(pong.data(),pong.size(),id.data(),source.family,source.address.data(),source.port)==pong.size())
                    (void)send_relay_disco(transmit,source,frame->vni,false,peer->secret,pong);
                if (!relay.ready && now>=relay.next) probe_relay(*peer,now,transmit);
            }
            return true;
        }

        [[nodiscard]] auto would_keep_verified(snapshot::Peer const& remote, std::span<snapshot::Peer const> peers, Wall::time_point now) const noexcept -> bool {
            if (!identity_ || !remote.discovery || !wireguard_routes::usable(remote, now) ||
                std::ranges::count(peers, remote.discovery, [](auto const& x) noexcept -> auto const& { return x.discovery; }) != 1) return false;
            Key node;
            std::ranges::copy(remote.key.view(), node.begin());
            inplace_vector<Address, max_candidates> addresses;
            for (auto const& endpoint : remote.endpoints)
                addresses.push_back(normalize_endpoint({endpoint.family, endpoint.address, endpoint.port}));
            auto same = std::ranges::find_if(peers_, [&](auto const& previous) {
                return previous.node == node && previous.key == *remote.discovery && previous.control_candidates == addresses;
            });
            return same != peers_.end() && same->verified.has_value();
        }

        template<class Send, class Allowed = AllowAll>
        auto receive_relay(std::span<std::uint8_t const,32> peer_node, Bytes packet, Clock::time_point now,
                           Send transmit, Allowed allowed = {}) -> bool {
            if (!local_ || !is_disco_frame(packet) || packet.size() > header + box::tag_size + max_plaintext_size)
                return false;
            auto peer = std::ranges::find_if(peers_, [&](auto const& value) { return std::ranges::equal(value.node,peer_node); });
            if (peer == peers_.end()) return false;
            auto sender_disco = packet.subspan(magic.size(), local_->size());
            if (!std::ranges::equal(sender_disco, peer->key)) return false;
            std::array<std::uint8_t, max_plaintext_size> plaintext;
            auto length = peer->secret.open_to(
                plaintext, packet.subspan(header - box::nonce_size, box::nonce_size), packet.subspan(header));
            if (!length) return false;
            if (*length>=6 && plaintext[0]==peer_relay::allocated && plaintext[1]==msg_version) {
                auto generation=peer_relay::read<std::uint32_t>(plaintext.data()+2);
                auto target=std::ranges::find_if(peers_,[&](Peer const& candidate) {
                    auto const& request=candidate.allocation;
                    return request && request->generation==generation && request->server==peer->node &&
                        now<request->expires;
                });
                return target!=peers_.end() && accept_offer(*target,std::span(plaintext).subspan(6,*length-6),
                                                            now,transmit,allowed,peer->node);
            }
            if (*length>=2 && plaintext[0]==peer_relay::invitation && plaintext[1]==msg_version)
                return accept_offer(*peer,std::span(plaintext).subspan(2,*length-2),now,transmit,allowed);
            auto endpoints = decode_call_me_maybe(std::span(plaintext).first(*length));
            if (!endpoints) return false;
            inplace_vector<Address, max_candidates> to_ping;
            if (endpoints->empty()) {
                for (auto const& ep : peer->candidates)
                    if (valid_endpoint(ep) && allowed(ep) && to_ping.size() < max_candidates) to_ping.push_back(ep);
            } else {
                for (auto const& ep : *endpoints) {
                    if (!valid_endpoint(ep) || !allowed(ep)) continue;
                    auto norm = normalize_endpoint(ep);
                    bool const present = std::ranges::find(peer->candidates, norm) != peer->candidates.end();
                    if (!present) {
                        if (peer->candidates.size() >= max_candidates) continue;
                        peer->candidates.push_back(norm);
                    }
                    if (to_ping.size() < max_candidates && std::ranges::find(to_ping, norm) == to_ping.end())
                        to_ping.push_back(norm);
                }
            }
            bool const can_ping = !peer->last_cmm_rx || now >= *peer->last_cmm_rx + std::chrono::milliseconds(200);
            if (can_ping && !to_ping.empty()) {
                peer->last_cmm_rx = now;
                for (auto const& ep : to_ping) (void)send_ping(transmit, *peer, ep, now);
                peer->next = now + interval;
            }
            return true;
        }

        template<class Send, class Allowed = AllowAll>
        auto receive(Address source, Bytes packet, Clock::time_point now,
                     Send transmit, Allowed allowed = {}) -> bool {
            if (stun_server_ && source == *stun_server_ && stun::parse_message(packet)) {
                if (auto result = queries_.accept(packet, source, now)) {
                    if (mapped_ && *mapped_ != result->mapped) {
                        // A NAT remap invalidates probes sent from the previous
                        // address. Retest live paths before their normal expiry.
                        reset_relays();
                        for (auto& peer : peers_) {
                            for (auto& ping : peer.pending_pings) ping.active = false;
                            peer.next = peer.next_call_me_maybe = now;
                        }
                    }
                    mapped_ = result->mapped;
                    mapping_expiry_ = now + std::chrono::seconds(9);
                }
                return true;
            }
            if (!local_ || packet.size() < header + box::tag_size + 14 ||
                !std::ranges::equal(packet.first(magic.size()), magic)) return false;
            if (packet.size() > header + box::tag_size + max_plaintext_size) return true;
            auto key = packet.subspan(magic.size(), local_->size());
            auto peer = std::ranges::find_if(peers_, [&](auto const& value) { return std::ranges::equal(key, value.key); });
            if (peer == peers_.end()) return true;
            std::array<std::uint8_t, max_plaintext_size> plaintext;
            auto length = peer->secret.open_to(
                plaintext, packet.subspan(header - box::nonce_size, box::nonce_size), packet.subspan(header));

            if (!length || *length<14) return true;
            auto type=::tailscale::wire::disco_read(plaintext.data(),*length,peer->node.data());
            auto transaction = std::span(plaintext).subspan(2, 12);
            auto const norm_source = normalize_endpoint(source);
            if (type == msg_pong) {
                for (auto& pending : peer->pending_pings) {
                    if (pending.active && pending.target == norm_source && now < pending.sent + lifetime &&
                        std::ranges::equal(transaction, pending.transaction)) {
                        pending.active = false;
                        if (peer->verified != norm_source) changed_ = true;
                        peer->verified = norm_source;
                        peer->expires = now + lifetime;
                        break;
                    }
                }
            } else if (type == msg_ping &&
                       (!peer->last_ping || now >= *peer->last_ping + std::chrono::milliseconds(200))) {
                if (!valid_endpoint(norm_source) || !allowed(norm_source)) return true;
                peer->last_ping = now;
                std::array<std::uint8_t,32> pong;
                if (::tailscale::wire::disco_pong(pong.data(),pong.size(),transaction.data(),norm_source.family,
                                       norm_source.address.data(),norm_source.port)!=pong.size()) return true;
                (void)send(transmit, *peer, norm_source, pong);
                bool const known = std::ranges::find(peer->candidates, norm_source) != peer->candidates.end();
                if (!known) {
                    if (peer->candidates.size() < max_candidates) {
                        peer->candidates.push_back(norm_source);
                        (void)send_ping(transmit, *peer, norm_source, now);
                    }
                } else if (!peer->verified) {
                    bool const recently_probed = std::ranges::any_of(peer->pending_pings, [&](auto const& p) {
                        return p.active && p.target == norm_source && now < p.sent + interval;
                    });
                    if (!recently_probed) (void)send_ping(transmit, *peer, norm_source, now);
                }
            }
            return true;
        }

        template<class Send, class SendRelay = NoRelay>
        auto poll(Clock::time_point now, Send transmit, SendRelay transmit_relay = {},
                  std::span<Address const> local_endpoints = {},
                  std::size_t relay_space=std::numeric_limits<std::size_t>::max(),std::uint16_t region=0) -> void {
            if (stun_server_ && now >= next_stun_) {
                Transaction transaction;
                next_stun_ = now + std::chrono::seconds(3);
                if (crypto::random_bytes(keys_,transaction)) {
                    if (auto query = queries_.reserve(transaction, *stun_server_, now, now + interval)) {
                        auto wire = stun::encode_request(transaction, "tailnode");
                        if (!transmit(*stun_server_, wire)) (void)queries_.cancel(*query);
                    }
                }
            }
            if (mapped_ && now >= mapping_expiry_) mapped_.reset();
            if (!local_) return;
            AdvertisedEndpoints storage;
            Bytes advertisement;
            for (auto& peer : peers_) {
                if (auto const& path=peer.relay) {
                    if (now>=path->expires) reset_relay(peer);
                    else if (now>=path->next) probe_relay(peer,now,transmit);
                }
                if (peer.verified && now >= peer.expires) { peer.verified.reset(); changed_ = true; }
                if constexpr (!std::same_as<std::remove_cvref_t<SendRelay>, NoRelay>) {
                    if (peer.allocation && now>=peer.allocation->expires) peer.allocation.reset();
                    if (relay_space && peer.relay && peer.relay->notify) {
                        peer_relay::Invitation invite;
                        auto message=peer_relay::encode_invitation(invite,peer.relay->offer,*local_,peer.key);
                        if (!message.empty() && send_call_me_maybe(transmit_relay,peer,message)) {
                            --relay_space;
                            peer.relay->notify=false;
                        }
                    } else if (relay_space && region && !relay_servers_.empty() && !peer.relay && !peer.allocation &&
                               !peer.verified && now>=peer.next_allocation && now>=next_allocation_ &&
                               request_relay(peer,now,region,transmit_relay)) {
                        --relay_space;
                    }
                    // Relay enqueue and polling are serialized. No need to
                    // generate a nonce or seal anything while disconnected
                    // or while backpressure prevents this advertisement.
                    if (relay_space && !peer.verified && now >= peer.next_call_me_maybe) {
                        if (advertisement.empty())
                            advertisement=encode_call_me_maybe(storage,local_endpoints,mapped_);
                        if (!advertisement.empty() && send_call_me_maybe(transmit_relay,peer,advertisement)) {
                            --relay_space;
                            peer.next_call_me_maybe = now + call_me_maybe_interval;
                        }
                    }
                }
                if (peer.candidates.empty() || now < peer.next) continue;
                auto target = peer.verified ? *peer.verified : peer.candidates[peer.cursor++ % peer.candidates.size()];
                peer.next = now + interval;
                (void)send_ping(transmit, peer, target, now);
            }
        }
    };
}
