export module plugin.tailscale.types;
import std;

export namespace tailscale {
    enum MapResult : int {
        wire_unchanged=0, wire_full=1, wire_delta=2,
        wire_inactive=-1, wire_stale=-2, wire_requires_full=-3, wire_invalid=-4
    };
    struct MapEpoch {
        std::uint64_t connection, stream, frame;
        std::int64_t self_id;
        std::uint8_t node[32], active;
    };
    struct MapUpdate {
        std::uint64_t connection, stream, frame;
        const std::uint8_t *node, *self; /* 32 bytes. nullptr self means omitted. */
        std::int64_t self_id;
        std::size_t peers, changed, removed;
        std::uint8_t mode, keep_alive;
    };
    /* Registration metadata and control
     * stream recovery remain scoped to one machine / node identity. */
    enum ControlResult : int {
        wire_authorized, wire_pending, wire_expired, wire_denied, wire_unsupported,
        wire_reconnect=0, wire_register_again=1, wire_stop=2, wire_proceed=3, wire_login=4
    };
    struct ControlRecovery {
        std::uint32_t delay_ms;
        std::uint8_t reauth_pending;
    };
    /* Exit selectors match one stable node before path availability is considered.
     * supplied key/addresses are 32/16 bytes. Zero id means unresolved. */
    struct ExitSelector {
        const std::uint8_t *key;
        const char *name;
        std::size_t name_len;
        const std::uint8_t *address;
        std::uint8_t family;
    };
    struct ExitCandidate {
        std::int64_t id;
        const std::uint8_t *key;
        const char *name;
        std::size_t name_len;
        std::uint8_t usable, offers_exit, address_match;
    };
    enum RouteAction : int {
        wire_route_skip=0, wire_route_peer=1, wire_route_default=2,
        wire_route_explicit=4, wire_path_direct=1, wire_path_relay=2
    };
    enum MapError : int { wire_duplicate=-5, wire_capacity=-6 };
    struct MapIdentity {
        std::int64_t id;
        const std::uint8_t *key; /* 32 bytes */
    };
    struct MapProjection {
        std::size_t index;
        std::uint8_t incoming;
    };
    /* One sorted group per region. Negative RTT means not measured. */
    struct RelayOption {
        std::int64_t rtt_us, age_us, retry_us;
        double score;
        std::size_t slot;
        std::uint16_t region;
        std::uint8_t avoid;
    };
    struct RelayPolicy {
        std::int64_t ttl_us, min_delta_us, dwell_us, elapsed_us;
        double ratio;
        std::uint16_t home;
    };
    struct RoutePrefix {
        std::uint8_t address[16], family, bits;
    };
    struct RoutePeer {
        ExitCandidate peer;
        std::int64_t home;
        const RoutePrefix *addresses, *allowed;
        std::size_t address_count, allowed_count;
        std::uint8_t direct;
        /* Output path and per-prefix wire_route_* flags. */
        std::uint8_t path, *actions;
        bool peer_relay=false;
    };
    struct RouteNetworkInput {
        const RoutePrefix *local, *underlay, *advertised;
        std::size_t local_count, underlay_count, mandatory_count, advertised_count;
        const ExitSelector *primary, *views;
        std::size_t view_count;
        std::uint16_t mtu, region;
        std::uint8_t accept_routes, force_relay, allow_lan;
    };
    struct RouteOutput {
        RoutePrefix *tun;
        std::size_t capacity, count;
        std::int64_t selected, *views;
        RoutePrefix lan[6];
        std::size_t lan_count;
    };
    enum RouteError : int { wire_conflict=-7, wire_no_exit=-8 };
    enum DnsRoute : int { wire_dns_none, wire_dns_local, wire_dns_split, wire_dns_default, wire_dns_fallback };
    struct DnsRule {
        const char *suffix; /* normalized lowercase, no trailing dot */
        std::size_t length;
        std::uint8_t kind, exit_capable;
    };
    struct DnsMatch {
        std::size_t slot;
        std::uint8_t kind, exit_only;
    };
    enum MessageKind : int { wire_register, wire_map_stream, wire_map_endpoints, wire_bad_address=-9, wire_bad_disco=-10 };
    struct JsonText {
        auto view(this JsonText value) noexcept -> std::string_view {
            return value.size ? std::string_view(value.data, value.size) : std::string_view{};
        }
        const char *data;
        std::size_t size;
    };
    struct MessageEndpoint {
        std::uint8_t address[16], family;
        std::uint16_t port;
    };
    /* Projected route bindings. Both input arrays are unique by node ID
     * and public key (validated by project). Prefix records are packed as
     * family, 16 address bytes, bits. All buffers are borrowed for one call. */
    struct RouteBinding {
        MapIdentity peer;
        const std::uint8_t *prefixes;
        std::size_t count;
        const std::uint8_t *address; /* 16 bytes, nullptr for relay only */
        std::uint16_t port;
        std::uint8_t family, managed, primary, exit4, exit6;
    };
    enum PeerAction : int { wire_erase, wire_keep, wire_repath };
    struct PeerChange {
        std::size_t target; /* desired index, std::size_t(-1) on erase */
        std::uint8_t action;
    };
    struct Reconcile {
        const RouteBinding *live, *desired;
        std::size_t live_count, desired_count;
        PeerChange *changes; /* one per live peer */
        std::size_t *index; /* scratch, at least twice desired_count slots */
        std::size_t slots;
        std::int64_t *views; /* plan_routes IDs in, one-based desired indices out, zero if offline */
        std::size_t view_count;
    };
    struct ControlMessage {
        std::span<std::uint8_t const,32> node;
        std::array<std::uint8_t,32> const* disco{};
        std::span<RoutePrefix const> routes;
        std::span<MessageEndpoint const> endpoints;
        std::string_view hostname,os,client,auth;
        std::uint8_t kind;
        bool ephemeral{};
    };
    /* TS2021 exchange operates on framing, role and monotonic clock ticks only.
     * VERIFY is provisional. Acknowledge verification only after AEAD
     * authentication and key installation. TAKEN is terminal. */
    enum HandshakeStep : int {
        wire_initial, wire_wait, wire_ready, wire_taken, wire_failed, wire_closed, wire_verify,
        wire_client_hello=0, wire_server_hello, wire_client_finish, wire_verified, wire_take,
        wire_timeout=-11, wire_hint=-12, wire_frame=-13, wire_shutdown=-14
    };
    struct Exchange {
        std::int64_t last, deadline;
        std::uint16_t version;
        std::uint8_t state, server;
    };
    enum ControlEvent : int {
        wire_open=0, wire_registration_reply, wire_update_reply, wire_map_failure, wire_map_installed
    };
    struct ControlAuthority {
        ControlRecovery recovery;
        std::uint64_t connection;
        std::uint8_t node[32], registered;
    };
    /* Borrowed, validated JSON tokens. Each call consumes one complete object.
     * Keys are unescaped, values trimmed. Unknown or duplicate fields fail closed. */
    struct JsonMember {
        JsonText key, value;
    };
    struct MapFields {
        JsonText session, sequence, time, node, peers, changed, removed, derp, dns, domain, filter, filters;
        std::uint8_t mode, keep_alive, dns_only;
    };
    struct NodeFields {
        JsonText name, stable_id, expiry, disco, tags, certs, addresses, allowed, endpoints;
        std::int64_t id;
        std::uint16_t home;
        std::uint8_t key[32], discovery[32], has_discovery, authorized, expired, capability;
    };
    enum FieldError : int { wire_unknown=-15, wire_security=-16, wire_identity=-17, wire_json=-18, wire_limit=-19 };
    struct JsonCursor {
        JsonText input;
        std::uint8_t started;
    };
    struct RegisterFields {
        JsonText error, auth_url, user, login;
        std::uint8_t authorized, state;
    };
    enum MapLimit : int { wire_peers=64, wire_prefixes=32, wire_endpoints=16 };
    struct MapNode {
        NodeFields fields;
        JsonText original;
        std::int64_t expiry_seconds;
        std::uint8_t has_expiry, address_count, allowed_count, endpoint_count;
        RoutePrefix addresses[wire_prefixes], allowed[wire_prefixes];
        MessageEndpoint endpoints[wire_endpoints];
    };
    struct MapFrame {
        MapFields fields;
        std::uint8_t has_self, peer_count, changed_count, removed_count;
        MapNode self, peers[wire_peers], changed[wire_peers];
        std::int64_t removed[wire_peers];
    };
    /* The address parser handles only numeric IP or IP:port syntax.
     * Returns 1 on success. Never retains the supplied text or result. */
    using ParseAddress = int (*)(JsonText, int with_port, MessageEndpoint *);
    enum DerpEvent : int {
        wire_derp_key, wire_derp_info, wire_derp_ready, wire_derp_failed, wire_derp_closed, wire_derp_check,
        wire_derp_ignore=0, wire_derp_packet=1, wire_derp_pong=2, wire_derp_close=3
    };
    enum DnsFields : int {
        wire_dns_proxy, wire_dns_domain, wire_dns_cert, wire_dns_record, wire_dns_resolver,
        wire_dns_legacy, wire_dns_backup, wire_dns_route, wire_dns_route_server
    };
    struct DnsItem {
        JsonText name, type, value; /* unquoted JSON strings, still escaped */
        std::uint8_t kind, flag;
    };
    /* The receiver stages all records in a fresh snapshot, discarding the batch
     * on any error. A ROUTE starts a group even if it has no ROUTE_SERVER. */
    using DnsEmit = int (*)(void *, const DnsItem *, std::size_t count);
    struct DerpLogin {
        std::int64_t last, deadline;
        std::uint8_t server[32], state;
        std::uint8_t client_info[64], client_info_size;
    };
    struct DerpBucket {
        std::uint64_t bytes_per_second, burst;
        double tokens;
        std::int64_t last_ns;
        std::uint8_t started;
    };
    struct RelayServer {
        JsonText host, cert;
        std::uint16_t region, port;
        std::uint8_t stun_only, insecure, v4, v6; /* 0 unspecified, 1 disabled, 2 present */
        std::uint8_t ipv4[4], ipv6[16];
    };
    struct RelayPin {
        JsonText host;
        const std::uint8_t *address;
        std::uint16_t region, port;
        std::uint8_t family, authorized;
    };
    struct RelayRetry {
        std::uint64_t generation;
        std::size_t failures;
        std::uint32_t delay_ms;
    };
    inline constexpr auto ascii_fold(unsigned char c) noexcept -> unsigned char {
        return c >= 'A' && c <= 'Z' ? static_cast<unsigned char>(c+32) : c;
    }

    inline constexpr auto nibble(unsigned char c) noexcept -> int {
        if (c >= '0' && c <= '9') return c-'0';
        c=ascii_fold(c);
        return c >= 'a' && c <= 'f' ? c-'a'+10 : -1;
    }

    inline constexpr auto be16(std::uint8_t const* p) noexcept -> std::uint16_t {
        return static_cast<std::uint16_t>((std::uint16_t{p[0]} << 8) | p[1]);
    }

    inline constexpr auto put16(std::uint8_t* p, std::uint16_t value) noexcept -> void {
        p[0]=static_cast<std::uint8_t>(value >> 8);
        p[1]=static_cast<std::uint8_t>(value);
    }
}
