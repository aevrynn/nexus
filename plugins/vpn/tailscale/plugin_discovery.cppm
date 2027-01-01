// Tailscale Disco NAT-traversal & STUN path discovery module.
export module plugin.tailscale.discovery;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;
import plugin.tailscale.map_session;
import plugin.tailscale.control_messages;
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

        auto seal(std::span<std::uint8_t> wire, Peer const& peer, Bytes body) const -> std::optional<std::size_t> {
            if (!local_ || body.size() > max_plaintext_size || wire.size() < header + body.size() + box::tag_size)
                return std::nullopt;
            std::ranges::copy(magic, wire.begin());
            std::ranges::copy(*local_, wire.begin() + magic.size());
            auto nonce = wire.subspan(magic.size() + local_->size(), box::nonce_size);
            if (!crypto::random_bytes(keys_,nonce)) return std::nullopt;
            auto length = peer.secret.seal_to(wire.subspan(header), nonce, body);
            if (!length) return std::nullopt;
            return header + *length;
        }

        template<class Send>
        auto send(Send& transmit, Peer const& peer, Address address, Bytes body) const -> bool {
            std::array<std::uint8_t, header + max_plaintext_size + box::tag_size> wire;
            auto n = seal(wire, peer, body);
            return n && transmit(address, std::span(wire).first(*n));
        }

        template<class SendRelay>
        auto send_call_me_maybe(SendRelay& transmit_relay, Peer const& peer, Bytes body) const -> bool {
            std::array<std::uint8_t, header + max_plaintext_size + box::tag_size> wire;
            auto n = seal(wire, peer, body);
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
        auto clear() noexcept -> void {
            peers_.clear(); changed_ = false;
            queries_.clear(); mapped_.reset(); next_stun_ = mapping_expiry_ = {};
        }

        auto install(map_session::State const& state) -> void {
            if (!identity_) return;
            std::vector<Peer> next;
            next.reserve(std::min(peers_.size(), state.peers().size()));
            auto now = Wall::now();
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
                if (same != peers_.end()) { next.push_back(std::move(*same)); continue; }
                auto secret = box::SharedKey::derive(keys_, identity_->view(), *remote.discovery);
                if (secret) next.push_back(Peer{node, *remote.discovery, std::move(*secret), addresses, addresses});
            }
            peers_ = std::move(next);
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
                  std::size_t relay_space=std::numeric_limits<std::size_t>::max()) -> void {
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
                if (peer.verified && now >= peer.expires) { peer.verified.reset(); changed_ = true; }
                if constexpr (!std::same_as<std::remove_cvref_t<SendRelay>, NoRelay>) {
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
