// OpenVPN server IPv4/IPv6 lease pool, constant-time user store, and shared config.
export module relay.endpoints.openvpn_server_pool;
import std;
import containers.flat_hash_map;
import containers.flat_hash_set;
import containers.swiss_group;
import config.endpoint_types;
import crypto;
import platform.ip_address;
import tls.profiles;
import tls.mtls;
import openvpn.types;
import openvpn.control;
import openvpn.tls_crypt;

export namespace relay::endpoints::ovpn_srv_detail {
    struct ServerUser {
        std::string username;
        std::string password;

        ServerUser() = default;
        ServerUser(std::string u, std::string p) : username(std::move(u)), password(std::move(p)) {}
        ~ServerUser() {
            if (!password.empty()) {
                crypto::cleanse(std::span<std::uint8_t>(
                    reinterpret_cast<std::uint8_t*>(password.data()), password.size()));
            }
        }
        ServerUser(ServerUser const&) = default;
        auto operator=(ServerUser const&) -> ServerUser& = default;
        ServerUser(ServerUser&& o) noexcept : username(std::move(o.username)), password(std::move(o.password)) {}
        auto operator=(ServerUser&& o) noexcept -> ServerUser& {
            if (this != &o) {
                if (!password.empty()) {
                    crypto::cleanse(std::span<std::uint8_t>(
                        reinterpret_cast<std::uint8_t*>(password.data()), password.size()));
                }
                username = std::move(o.username);
                password = std::move(o.password);
            }
            return *this;
        }
    };

    struct ClientLease {
        std::uint32_t peer_id = 0;
        std::optional<std::array<std::uint8_t, 4>> v4;
        std::optional<std::array<std::uint8_t, 4>> netmask_v4;
        std::optional<std::array<std::uint8_t, 4>> gateway_v4;
        std::optional<std::array<std::uint8_t, 16>> v6;
        std::optional<std::uint32_t> v6_host_id;
        std::uint8_t prefix_v6 = 64;
        std::optional<std::array<std::uint8_t, 16>> gateway_v6;
    };

    inline auto read_be32(std::array<std::uint8_t, 4> const& b) noexcept -> std::uint32_t {
        return (std::uint32_t(b[0]) << 24) | (std::uint32_t(b[1]) << 16) |
               (std::uint32_t(b[2]) << 8) | std::uint32_t(b[3]);
    }

    inline auto write_be32(std::uint32_t v) noexcept -> std::array<std::uint8_t, 4> {
        return {static_cast<std::uint8_t>(v >> 24), static_cast<std::uint8_t>(v >> 16),
                static_cast<std::uint8_t>(v >> 8), static_cast<std::uint8_t>(v)};
    }

    inline auto parse_route_cidr(std::string_view cidr,
                                 std::vector<openvpn::RouteV4>& v4_out,
                                 std::vector<openvpn::RouteV6>& v6_out) -> bool {
        auto slash = cidr.find('/');
        if (slash == std::string_view::npos) return false;
        auto ip = platform::parse_ip_address(cidr.substr(0, slash));
        if (!ip) return false;
        unsigned pfx = 0;
        auto pstr = cidr.substr(slash + 1);
        auto [end, ec] = std::from_chars(pstr.data(), pstr.data() + pstr.size(), pfx);
        if (ec != std::errc{} || end != pstr.data() + pstr.size()) return false;
        if (ip->size == 4) {
            if (pfx > 32) return false;
            std::array<std::uint8_t, 4> net{};
            std::ranges::copy(ip->view(), net.begin());
            std::uint32_t mask = pfx == 0 ? 0u : (~std::uint32_t{0} << (32u - pfx));
            v4_out.push_back({write_be32(read_be32(net) & mask), write_be32(mask), std::nullopt});
            return true;
        }
        if (pfx > 128) return false;
        std::array<std::uint8_t, 16> net{};
        std::ranges::copy(ip->view(), net.begin());
        v6_out.push_back({net, static_cast<std::uint8_t>(pfx), std::nullopt});
        return true;
    }

    class IpLeasePool {
        struct Ip16Hash {
            using is_avalanching = void;
            [[nodiscard]] auto operator()(std::array<std::uint8_t, 16> const& a) const noexcept -> std::size_t {
                return static_cast<std::size_t>(containers::fast_hash_bytes(
                    std::span<std::uint8_t const>{a.data(), a.size()}));
            }
        };
        mutable std::unique_ptr<std::mutex> mutex_ = std::make_unique<std::mutex>();
        bool has_v4_ = false;
        std::uint32_t v4_net_ = 0, v4_mask_ = 0, v4_bcast_ = 0, v4_gw_ = 0;
        containers::FlatHashSet<std::uint32_t> leased_v4_;
        containers::FlatHashMap<std::uint32_t, std::uint32_t> v4_to_peer_;

        bool has_v6_ = false;
        std::array<std::uint8_t, 16> v6_net_{};
        std::array<std::uint8_t, 16> v6_gw_{};
        std::uint8_t v6_prefix_ = 64;
        containers::FlatHashSet<std::uint32_t> leased_v6_ids_;
        containers::FlatHashMap<std::array<std::uint8_t, 16>, std::uint32_t, Ip16Hash> v6_to_peer_;

        std::uint32_t max_clients_ = 256;
        std::uint32_t next_peer_id_ = 1;
        containers::FlatHashSet<std::uint32_t> active_peers_;

    public:
        [[nodiscard]] auto init(std::span<std::string const> cidrs, std::uint32_t max_clients)
            -> std::expected<void, std::string> {
            max_clients_ = std::max<std::uint32_t>(1, max_clients);
            for (auto const& cidr : cidrs) {
                auto slash = cidr.find('/');
                if (slash == std::string::npos) return std::unexpected("OpenVPN server address requires CIDR: " + cidr);
                auto ip = platform::parse_ip_address(std::string_view(cidr).substr(0, slash));
                if (!ip) return std::unexpected("invalid OpenVPN server address IP: " + cidr);
                unsigned pfx = 0;
                auto pstr = std::string_view(cidr).substr(slash + 1);
                auto [end, ec] = std::from_chars(pstr.data(), pstr.data() + pstr.size(), pfx);
                if (ec != std::errc{} || end != pstr.data() + pstr.size())
                    return std::unexpected("invalid OpenVPN server address prefix: " + cidr);
                if (ip->size == 4) {
                    if (pfx < 8 || pfx > 30) return std::unexpected("OpenVPN server IPv4 pool prefix must be /8../30");
                    std::array<std::uint8_t, 4> b{};
                    std::ranges::copy(ip->view(), b.begin());
                    std::uint32_t raw = read_be32(b);
                    v4_mask_ = ~std::uint32_t{0} << (32u - pfx);
                    v4_net_ = raw & v4_mask_;
                    v4_bcast_ = v4_net_ | ~v4_mask_;
                    v4_gw_ = (raw > v4_net_ && raw < v4_bcast_) ? raw : (v4_net_ + 1u);
                    has_v4_ = true;
                } else {
                    if (pfx < 1 || pfx > 127) return std::unexpected("OpenVPN server IPv6 pool prefix must be /1../127");
                    std::array<std::uint8_t, 16> raw{};
                    std::ranges::copy(ip->view(), raw.begin());
                    v6_net_ = raw;
                    for (std::size_t bit = pfx; bit < 128; ++bit) {
                        v6_net_[bit / 8] &= static_cast<std::uint8_t>(~(1u << (7u - (bit % 8))));
                    }
                    v6_gw_ = raw;
                    if (pfx <= 126 && v6_gw_ == v6_net_) v6_gw_[15] |= 1u;
                    v6_prefix_ = static_cast<std::uint8_t>(pfx);
                    has_v6_ = true;
                }
            }
            if (!has_v4_ && !has_v6_) return std::unexpected("OpenVPN server requires at least one IPv4 or IPv6 pool");
            return {};
        }

        [[nodiscard]] auto has_v6() const noexcept -> bool { return has_v6_; }

        [[nodiscard]] auto allocate() -> std::optional<ClientLease> {
            std::lock_guard lock(*mutex_);
            if (active_peers_.size() >= max_clients_) return std::nullopt;
            std::uint32_t pid = 0;
            for (std::uint32_t tries = 0; tries < 0x00fffffeu; ++tries) {
                std::uint32_t cand = next_peer_id_;
                next_peer_id_ = (next_peer_id_ >= 0x00fffffeu) ? 1u : (next_peer_id_ + 1u);
                if (!active_peers_.contains(cand)) { pid = cand; break; }
            }
            if (pid == 0) return std::nullopt;

            ClientLease lease{.peer_id = pid};
            if (has_v4_) {
                std::optional<std::uint32_t> picked;
                for (std::uint32_t addr = v4_net_ + 1u; addr < v4_bcast_; ++addr) {
                    if (addr == v4_gw_ || leased_v4_.contains(addr)) continue;
                    picked = addr;
                    break;
                }
                if (!picked) return std::nullopt;
                lease.v4 = write_be32(*picked);
                lease.netmask_v4 = write_be32(v4_mask_);
                lease.gateway_v4 = write_be32(v4_gw_);
            }
            std::optional<std::uint32_t> picked_v6_id;
            if (has_v6_) {
                unsigned const host_bits = 128u - v6_prefix_;
                std::uint64_t const max_host = (host_bits >= 32u)
                    ? 0xfffffffeull : ((std::uint64_t{1} << host_bits) - 1ull);
                std::uint64_t const search_cap = std::min<std::uint64_t>(
                    max_host, std::max<std::uint64_t>(static_cast<std::uint64_t>(max_clients_) + 8u, 4u));
                std::uint64_t const start_id = (v6_prefix_ == 127u) ? 0ull : 1ull;
                for (std::uint64_t id = start_id; id <= search_cap; ++id) {
                    auto const id32 = static_cast<std::uint32_t>(id);
                    if (leased_v6_ids_.contains(id32)) continue;
                    auto addr = v6_net_;
                    addr[12] |= static_cast<std::uint8_t>((id32 >> 24) & 0xffu);
                    addr[13] |= static_cast<std::uint8_t>((id32 >> 16) & 0xffu);
                    addr[14] |= static_cast<std::uint8_t>((id32 >> 8) & 0xffu);
                    addr[15] |= static_cast<std::uint8_t>(id32 & 0xffu);
                    if (addr == v6_gw_ || v6_to_peer_.contains(addr)) continue;
                    picked_v6_id = id32;
                    lease.v6 = addr;
                    lease.v6_host_id = id32;
                    lease.prefix_v6 = v6_prefix_;
                    lease.gateway_v6 = v6_gw_;
                    break;
                }
                if (!picked_v6_id) return std::nullopt;
            }
            active_peers_.reserve(active_peers_.size() + 1);
            if (lease.v4) {
                leased_v4_.reserve(leased_v4_.size() + 1);
                v4_to_peer_.reserve(v4_to_peer_.size() + 1);
            }
            if (lease.v6 && picked_v6_id) {
                leased_v6_ids_.reserve(leased_v6_ids_.size() + 1);
                v6_to_peer_.reserve(v6_to_peer_.size() + 1);
            }
            try {
                active_peers_.insert(pid);
                if (lease.v4) {
                    auto u = read_be32(*lease.v4);
                    leased_v4_.insert(u);
                    v4_to_peer_[u] = pid;
                }
                if (lease.v6 && picked_v6_id) {
                    leased_v6_ids_.insert(*picked_v6_id);
                    v6_to_peer_[*lease.v6] = pid;
                }
            } catch (...) {
                active_peers_.erase(pid);
                if (lease.v4) {
                    auto u = read_be32(*lease.v4);
                    leased_v4_.erase(u);
                    v4_to_peer_.erase(u);
                }
                if (lease.v6 && picked_v6_id) {
                    leased_v6_ids_.erase(*picked_v6_id);
                    v6_to_peer_.erase(*lease.v6);
                }
                throw;
            }
            return lease;
        }

        auto release(ClientLease const& lease) -> void {
            std::lock_guard lock(*mutex_);
            active_peers_.erase(lease.peer_id);
            if (lease.v4) {
                auto u = read_be32(*lease.v4);
                leased_v4_.erase(u);
                v4_to_peer_.erase(u);
            }
            if (lease.v6) v6_to_peer_.erase(*lease.v6);
            if (lease.v6_host_id) leased_v6_ids_.erase(*lease.v6_host_id);
        }

        [[nodiscard]] auto active_count() const -> std::size_t {
            std::lock_guard lock(*mutex_);
            return active_peers_.size();
        }
        [[nodiscard]] auto has_peer(std::uint32_t peer_id) const -> bool {
            std::lock_guard lock(*mutex_);
            return active_peers_.contains(peer_id);
        }

        [[nodiscard]] auto lookup_destination_peer(std::span<std::uint8_t const> packet) const noexcept
            -> std::optional<std::uint32_t> {
            std::lock_guard lock(*mutex_);
            return lookup_locked(packet);
        }

        auto lookup_destinations(std::span<std::span<std::uint8_t const> const> packets,
                                 std::span<std::uint32_t> peers) const noexcept -> void {
            std::lock_guard lock(*mutex_);
            for (std::size_t i = 0; i < packets.size(); ++i)
                peers[i] = lookup_locked(packets[i]).value_or(0);
        }

    private:
        [[nodiscard]] auto lookup_locked(std::span<std::uint8_t const> ip_packet) const noexcept
            -> std::optional<std::uint32_t> {
            if (ip_packet.empty()) return std::nullopt;
            auto const ver = ip_packet[0] >> 4;
            if (ver == 4 && ip_packet.size() >= 20) {
                std::size_t const ihl = static_cast<std::size_t>(ip_packet[0] & 0x0fu) * 4u;
                std::size_t const total = (std::size_t(ip_packet[2]) << 8) | ip_packet[3];
                if (ihl < 20 || total < ihl || total > ip_packet.size()) return std::nullopt;
                std::array<std::uint8_t, 4> dst{ip_packet[16], ip_packet[17], ip_packet[18], ip_packet[19]};
                if (auto it = v4_to_peer_.find(read_be32(dst)); it != v4_to_peer_.end()) return it->second;
            } else if (ver == 6 && ip_packet.size() >= 40) {
                std::size_t const payload = (std::size_t(ip_packet[4]) << 8) | ip_packet[5];
                if (40u + payload > ip_packet.size()) return std::nullopt;
                std::array<std::uint8_t, 16> dst{};
                std::copy_n(ip_packet.begin() + 24, 16, dst.begin());
                if (auto it = v6_to_peer_.find(dst); it != v6_to_peer_.end()) return it->second;
            }
            return std::nullopt;
        }
    };

    struct ServerSharedConfig {
        config::OpenVpnServerEndpoint cfg;
        tls::ServerCredential server_cred;
        tls::ServerClientAuthConfig client_auth;
        std::optional<std::array<std::uint8_t, 256>> static_key;
        std::optional<openvpn::TlsCryptV2ServerKey> v2_server_key;
        std::vector<ServerUser> users;
        std::vector<openvpn::Cipher> data_ciphers;
        std::vector<openvpn::RouteV4> push_routes_v4;
        std::vector<openvpn::RouteV6> push_routes_v6;
        std::uint16_t mss_v4_cap = 0;
        bool issue_auth_token = true;

        explicit ServerSharedConfig(tls::ServerCredential cred) noexcept : server_cred(std::move(cred)) {}
        ServerSharedConfig(ServerSharedConfig&&) noexcept = default;
        auto operator=(ServerSharedConfig&&) noexcept -> ServerSharedConfig& = default;
        ServerSharedConfig(ServerSharedConfig const&) = delete;
        auto operator=(ServerSharedConfig const&) -> ServerSharedConfig& = delete;

        ~ServerSharedConfig() {
            if (static_key) crypto::cleanse(*static_key);
        }

        [[nodiscard]] static auto constant_time_str_eq(std::string_view a, std::string_view b) noexcept -> bool {
            auto da = crypto::digest(crypto::Hash::sha256, {reinterpret_cast<std::uint8_t const*>(a.data()), a.size()});
            auto db = crypto::digest(crypto::Hash::sha256, {reinterpret_cast<std::uint8_t const*>(b.data()), b.size()});
            return da && db && crypto::constant_time_equal(*da, *db);
        }

        [[nodiscard]] auto verify_user_pass(std::string_view user, std::string_view pass) const noexcept -> bool {
            if (users.empty()) return true;
            std::uint8_t matched = 0;
            for (auto const& u : users) {
                std::uint8_t ok_u = constant_time_str_eq(user, u.username) ? 1u : 0u;
                std::uint8_t ok_p = constant_time_str_eq(pass, u.password) ? 1u : 0u;
                matched |= static_cast<std::uint8_t>(ok_u & ok_p);
            }
            return matched != 0;
        }
    };

    struct SessionOutcome {
        std::vector<std::vector<std::uint8_t>> tx_wire;
        std::optional<std::vector<std::uint8_t>> rx_ip;
        bool just_established = false;
        bool rekey_promoted = false;
        bool rekey_used_auth_token = false;
        bool received_exit_notify = false;
        bool authenticated_rx = false;
        bool closed = false;
    };

    struct ServerEndpointKey {
        bool v6 = false;
        std::array<std::uint8_t, 16> addr{};
        std::uint16_t port = 0;
        auto operator<=>(ServerEndpointKey const&) const = default;
    };

    [[nodiscard]] auto build_server_handshake_config(ServerSharedConfig const& shared,
                                                     std::optional<ClientLease> const& lease,
                                                     std::string_view auth_token_secret,
                                                     std::string_view auth_token_user_plain,
                                                     bool include_auth_token) -> openvpn::ServerHandshakeConfig;
    [[nodiscard]] auto is_initial_client_reset(std::span<std::uint8_t const> wire,
                                               config::OpenVpnTlsAuthMode mode) noexcept -> bool;
    [[nodiscard]] auto validate_leased_inner_ip(std::span<std::uint8_t const> pkt,
                                                ClientLease const& lease) noexcept -> std::optional<std::size_t>;
    [[nodiscard]] auto load_server_shared_config(config::OpenVpnServerEndpoint cfg, bool issue_auth_token)
        -> std::expected<std::pair<ServerSharedConfig, IpLeasePool>, std::string>;
}
