// Traffic tracking metadata and active connection registry declarations.
export module relay:traffic_interface;
import std;
import net.datagram_frame;
import net.udp_socket;
import :types;

namespace relay {
    export struct TrafficBytes {
        std::uint64_t direct_upload = 0, direct_download = 0;
        std::uint64_t proxy_upload = 0, proxy_download = 0;
        [[nodiscard]] constexpr auto upload() const noexcept -> std::uint64_t { return direct_upload + proxy_upload; }
        [[nodiscard]] constexpr auto download() const noexcept -> std::uint64_t { return direct_download + proxy_download; }
        constexpr auto operator+=(TrafficBytes const& o) noexcept -> TrafficBytes& {
            direct_upload += o.direct_upload;
            direct_download += o.direct_download;
            proxy_upload += o.proxy_upload;
            proxy_download += o.proxy_download;
            return *this;
        }
    };
    export struct TrafficTotals {
        TrafficBytes bytes;
        std::size_t active_sessions = 0;
    };
    export enum class TrafficProtocol {
        socks5, http_connect, http_forward, socks_udp, trojan, shadowsocks, vless,
        grpc_vless, anytls, snell, hysteria2, tuic,
        trojan_udp, shadowsocks_uot, anytls_uot, snell_udp, hysteria2_udp, tun_tcp, tun_udp, tuic_udp, shadowsocks_udp, xudp, masque_udp, masque_ip, redirect, tproxy, tproxy_udp, fixed_tcp,
        http3_connect, http3_udp, plugin, plugin_udp
    };
    export [[nodiscard]] auto traffic_protocol_name(TrafficProtocol) noexcept -> std::string_view;
    export enum class ConnectPath { dialing, direct, tunnel, datagrams };
    export enum class TrafficCloseRequest { queued, missing, unavailable };
    export struct TransparentDatagram {
        net::UdpEndpoint original_destination;
        std::uint32_t ingress_ifindex = 0;
    };
    export enum class TrafficRouteMode { indexed, ordered };
    export struct TrafficRoute {
        TrafficRouteMode mode;
        std::size_t outbound;
        std::optional<std::size_t> rule;
        std::optional<std::size_t> predicate;
        net::UdpEndpoint target;
        auto operator==(TrafficRoute const&) const -> bool = default;
    };
    export struct GroupDialFailure {
        std::string group_tag;
        std::size_t outbound = 0;
    };
    export class GroupRuntimeHooks {
        static constexpr std::size_t kGroupChunkShift = 7;
        static constexpr std::size_t kGroupChunkSize = std::size_t{1} << kGroupChunkShift;
        static constexpr std::size_t kMaxGroupChunks = 512;
        static constexpr std::size_t kMaxFailures = 4096;
        struct GroupChunk { std::array<std::atomic<std::int64_t>, kGroupChunkSize> ts{}; };
        std::array<std::atomic<GroupChunk*>, kMaxGroupChunks> chunks_{};
        mutable std::mutex mutex_;
        std::deque<GroupDialFailure> failures_;
        void (*wake_)() noexcept = nullptr;
    public:
        explicit GroupRuntimeHooks(void (*wake)() noexcept = nullptr) noexcept : wake_(wake) {}
        GroupRuntimeHooks(GroupRuntimeHooks const&) = delete;
        auto operator=(GroupRuntimeHooks const&) -> GroupRuntimeHooks& = delete;
        ~GroupRuntimeHooks();
        auto mark_active(std::size_t group_index) noexcept -> void;
        [[nodiscard]] auto last_active_ms(std::size_t group_index) const noexcept -> std::int64_t;
        auto record_dial_failure(std::string_view group_tag, std::size_t outbound) noexcept -> void;
        auto drain_dial_failures(std::vector<GroupDialFailure>& out) -> void;
    };
    export struct ActiveConnection {
        std::uint64_t id = 0;
        std::optional<net::UdpEndpoint> source;
        std::uint16_t destination_port = 0;
        Clock::time_point started;
        TrafficProtocol protocol = TrafficProtocol::socks5;
        ConnectPath path = ConnectPath::dialing;
        TrafficBytes bytes;
        bool can_close = false;
        std::optional<std::uint32_t> source_uid;
        std::string process_path;
        std::string inbound_name;
        std::string group_tag;
        std::optional<TransparentDatagram> transparent_datagram;
        std::uint64_t route_generation = 0;
        std::optional<TrafficRoute> route;
        // A byte-count observation, not an application protocol state.
        [[nodiscard]] auto upload_only() const noexcept -> bool {
            return (protocol == TrafficProtocol::redirect || protocol == TrafficProtocol::tun_tcp ||
                    protocol == TrafficProtocol::tproxy) && route && bytes.upload() && !bytes.download();
        }
    };
    export struct TrafficSnapshot {
        TrafficBytes bytes;
        std::vector<ActiveConnection> active;
    };
    // Bind on the control thread. Workers keep the immutable index table for
    // their listener generation, even after a reload reorders the same tags.
    export class OutboundTraffic {
        struct Bytes {
            std::atomic<std::uint64_t> upload{}, download{};
        };
        // Direct traffic from every worker shares one tag. Spread writes across
        // cache lines without multiplying storage for every configured proxy.
        struct alignas(64) Lane : Bytes {};
        using Lanes = std::array<Lane, 32>;
        struct Counter : Bytes {
            std::unique_ptr<Lanes> lanes;
            explicit Counter(bool direct) {
                if (direct) lanes = std::make_unique<Lanes>();
            }
            auto writer() noexcept -> Bytes& {
                if (!lanes) return *this;
                static std::atomic<std::size_t> next{0};
                thread_local auto const index = next.fetch_add(1, std::memory_order_relaxed) % std::tuple_size_v<Lanes>;
                return (*lanes)[index];
            }
        };
        std::map<std::string, std::shared_ptr<Counter>> totals_;
    public:
        using Table = std::vector<std::shared_ptr<Counter>>;
        using Binding = std::shared_ptr<Table const>;

        auto bind(std::span<std::string const> names) -> Binding {
            auto table = std::make_shared<Table>();
            table->reserve(names.size());
            for (auto const& name : names) {
                // Block never forwards bytes. Reserve its slot for unknown routes.
                auto& counter = totals_[table->size() == 1 ? std::string{} : name];
                if (!counter) counter = std::make_shared<Counter>(table->empty());
                table->push_back(counter);
            }
            return table;
        }
        auto snapshot(auto&& emit) const -> void {
            for (auto const& [tag, counter] : totals_) {
                auto up = counter->upload.load(std::memory_order_relaxed);
                auto down = counter->download.load(std::memory_order_relaxed);
                if (counter->lanes) {
                    for (auto const& lane : *counter->lanes) {
                        up += lane.upload.load(std::memory_order_relaxed);
                        down += lane.download.load(std::memory_order_relaxed);
                    }
                }
                if (up || down) emit(tag, up, down);
            }
        }
        static auto count(Table const& table, std::size_t index, bool upstream, std::size_t bytes) noexcept -> void {
            if (!bytes || table.size() < 2) return;
            auto& row = table[index < table.size() ? index : 1]->writer();
            (upstream ? row.upload : row.download).fetch_add(bytes, std::memory_order_relaxed);
        }
    };

    // Invoked under the registry lock. The receiver must only signal its worker.
    export struct TrafficCloseWake {
        void* context=nullptr;
        void (*notify)(void*) noexcept=nullptr;
    };

    export class TrafficRegistry {
    public:
        OutboundTraffic::Binding outbounds;
        struct Slot {
            ActiveConnection connection;
            std::size_t active_index = 0;
            std::atomic<ConnectPath> path{ConnectPath::dialing};
            std::atomic_bool close_requested{false};
            TrafficCloseWake wake;
            auto request_close() noexcept -> void {
                close_requested.store(true,std::memory_order_relaxed);
                if (wake.notify) wake.notify(wake.context);
            }
            std::atomic<std::uint64_t> direct_upload{0}, direct_download{0}, proxy_upload{0}, proxy_download{0};
            auto bytes() const noexcept -> TrafficBytes;
            // The registry lock protects metadata, workers update path and bytes independently.
            auto snapshot() const -> ActiveConnection {
                auto row = connection;
                row.path = path.load(std::memory_order_relaxed);
                row.bytes = bytes();
                return row;
            }
        };
        explicit TrafficRegistry(std::size_t = 0);
        auto add(ActiveConnection, TrafficCloseWake = {}) -> Slot*;
        auto remove(Slot&) noexcept -> void;
        auto record_route(Slot&, TrafficRoute, ConnectPath, std::string_view group_tag = {}) noexcept -> void;
        auto record_group(Slot&, std::string_view group_tag) noexcept -> void;
        auto attach_child(std::shared_ptr<TrafficRegistry> child) -> void;
        auto detach_child(TrafficRegistry const* child) noexcept -> void;
        auto totals_snapshot() const -> TrafficTotals;
        auto snapshot() const -> TrafficSnapshot;
        [[nodiscard]] auto find_connection(std::uint64_t id) const -> std::optional<ActiveConnection> {
            std::vector<std::shared_ptr<TrafficRegistry>> children;
            {
                std::lock_guard lock(mutex_);
                for (auto const* slot : active_)
                    if (slot->connection.id == id) return slot->snapshot();
                children = children_;
            }
            // No parent lock while querying workers. IDs are unique across registries.
            for (auto const& child : children)
                if (auto row = child->find_connection(id)) return row;
            return std::nullopt;
        }
        auto request_close(std::uint64_t id) -> TrafficCloseRequest;
        auto close_group_sessions(std::string_view group_tag, std::optional<std::size_t> outbound = {}) -> std::size_t {
            if (group_tag.empty() && !outbound) return 0;
            return close_matching(group_tag, outbound);
        }
        auto close_all_sessions() -> std::size_t { return close_matching({}, {}); }
        auto set_close_wake(void* ctx, void (*fn)(void*) noexcept) noexcept -> void;
    private:
        auto close_matching(std::string_view group_tag, std::optional<std::size_t> outbound) -> std::size_t;
        static constexpr std::size_t kSlotChunkSize = 64;
        struct SlotChunk { std::array<Slot, kSlotChunkSize> slots; };
        mutable std::mutex mutex_;
        std::vector<std::unique_ptr<SlotChunk>> chunks_;
        std::vector<Slot*> free_, active_;
        std::vector<std::shared_ptr<TrafficRegistry>> children_;
        TrafficBytes finished_;
        std::uint64_t topology_epoch_ = 0;
        void* close_wake_ctx_ = nullptr;
        void (*close_wake_fn_)(void*) noexcept = nullptr;
    };

    export class TrafficRegistration {
        friend class Server;
        friend struct Session;
        TrafficRegistry* registry_ = nullptr;
        TrafficRegistry::Slot* slot_ = nullptr;
        explicit TrafficRegistration(TrafficRegistry* registry) noexcept : registry_(registry) {}
        auto begin(std::optional<net::UdpEndpoint>, std::uint16_t, TrafficProtocol, Clock::time_point,
            bool can_close = false, std::optional<std::uint32_t> source_uid = {}, std::string_view process_path = {},
            std::optional<TransparentDatagram> transparent_datagram = {}, std::uint64_t route_generation = 0,
            std::string_view inbound_name = {}, TrafficCloseWake = {}) -> void;
        auto reset() noexcept -> void;
    public:
        TrafficRegistration() = default;
        TrafficRegistration(TrafficRegistration&&) noexcept;
        auto operator=(TrafficRegistration&&) noexcept -> TrafficRegistration&;
        TrafficRegistration(TrafficRegistration const&) = delete;
        auto operator=(TrafficRegistration const&) -> TrafficRegistration& = delete;
        ~TrafficRegistration();
        [[nodiscard]] auto id() const noexcept -> std::uint64_t { return slot_ ? slot_->connection.id : 0; }
        // Only the owning executor may borrow this immutable metadata. Do not copy
        // process paths, sample counters during forwarding, or retain the result.
        [[nodiscard]] auto upload_only_connection() const noexcept -> ActiveConnection const* {
            if (!slot_) return nullptr;
            auto const& s = *slot_;
            if (s.direct_download.load(std::memory_order_relaxed) || s.proxy_download.load(std::memory_order_relaxed) ||
                !(s.direct_upload.load(std::memory_order_relaxed) || s.proxy_upload.load(std::memory_order_relaxed)))
                return nullptr;
            return s.connection.route ? &s.connection : nullptr;
        }
        [[nodiscard]] auto close_requested() const noexcept -> bool {
            return slot_ && slot_->close_requested.load(std::memory_order_relaxed);
        }
        auto select_path(ConnectPath path) noexcept -> void {
            if (slot_) slot_->path.store(path, std::memory_order_relaxed);
        }
        auto count(bool upstream, std::size_t bytes, bool is_proxy, std::optional<std::size_t> outbound = {}) noexcept -> void {
            if (slot_ && bytes) {
                auto& counter = is_proxy
                    ? (upstream ? slot_->proxy_upload : slot_->proxy_download)
                    : (upstream ? slot_->direct_upload : slot_->direct_download);
                counter.fetch_add(bytes, std::memory_order_relaxed);
                if (auto const& table = registry_->outbounds) {
                    std::size_t index = 0;
                    if (is_proxy) {
                        if (outbound) index = *outbound;
                        else if (auto const& route = slot_->connection.route) index = route->outbound;
                        if (!index) index = 1;
                    }
                    OutboundTraffic::count(*table, index, upstream, bytes);
                }
            }
        }
    };
}
