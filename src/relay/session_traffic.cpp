// Connection endpoint inspection, protocol naming, and TrafficRegistry implementation.
module relay;
import std;
import corosio;
import net.datagram_frame;
import net.udp_route;
import platform.network_state;
import rules;

namespace relay {
    namespace {
        auto cached_network_metadata(platform::network::Monitor const& monitor) noexcept
            -> std::shared_ptr<NetworkMetadataSnapshot const> {
            struct CacheEntry { std::uint64_t monitor_id = 0, version = 0; std::shared_ptr<NetworkMetadataSnapshot const> metadata; };
            thread_local CacheEntry cache{};
            auto const mid = monitor.id(), ver = monitor.version();
            if (ver == 0) return {};
            if (cache.monitor_id == mid && cache.version == ver) return cache.metadata;
            auto snap = monitor.get();
            if (!snap) {
                if (auto const ver2 = monitor.version(); ver2 == ver) cache = {mid, ver, {}};
                return {};
            }
            try {
                auto built = std::make_shared<NetworkMetadataSnapshot>();
                if (snap->default_network_type) {
                    using P = platform::network::NetworkType; using R = rules::NetworkType;
                    switch (*snap->default_network_type) {
                    case P::wifi: built->network_type = R::wifi; break;
                    case P::cellular: built->network_type = R::cellular; break;
                    case P::ethernet: built->network_type = R::ethernet; break;
                    case P::other: built->network_type = R::other; break;
                    }
                }
                built->network_is_expensive = snap->network_is_expensive;
                built->network_is_constrained = snap->network_is_constrained;
                if (snap->wifi_ssid && !snap->wifi_ssid->empty()) built->wifi_ssid = *snap->wifi_ssid;
                built->wifi_bssid = snap->wifi_bssid;
                built->gateways = snap->gateway_macs;
                auto addrs = snap->default_interface_addresses();
                built->default_interface_addresses.reserve(addrs.size());
                for (auto const& [bytes, size] : addrs) built->default_interface_addresses.push_back({bytes, size});
                bool const has_any = built->network_type || built->network_is_expensive || built->network_is_constrained ||
                    built->gateways[0] || built->gateways[1] || !built->wifi_ssid.empty() || built->wifi_bssid || !built->default_interface_addresses.empty();
                auto result = has_any ? std::shared_ptr<NetworkMetadataSnapshot const>(std::move(built))
                                      : std::shared_ptr<NetworkMetadataSnapshot const>{};
                if (monitor.version() == ver) cache = {mid, ver, result};
                return result;
            } catch (...) { return {}; }
        }

        auto next_traffic_id() noexcept -> std::uint64_t {
            static constexpr std::uint64_t kBlockSize = 256;
            static std::atomic<std::uint64_t> global_traffic_id{1};
            thread_local std::uint64_t tl_next_id = 0;
            thread_local std::uint64_t tl_end_id = 0;
            if (tl_next_id == tl_end_id) {
                tl_next_id = global_traffic_id.fetch_add(kBlockSize, std::memory_order_relaxed);
                tl_end_id = tl_next_id + kBlockSize;
            }
            return tl_next_id++;
        }
    }

    auto traffic_protocol_name(TrafficProtocol protocol) noexcept -> std::string_view {
        switch (protocol) {
        case TrafficProtocol::socks5: return "socks5"; case TrafficProtocol::http_connect: return "http-connect";
        case TrafficProtocol::http_forward: return "http-forward"; case TrafficProtocol::socks_udp: return "socks5-udp";
        case TrafficProtocol::plugin: return "plugin"; case TrafficProtocol::plugin_udp: return "plugin-udp";
        case TrafficProtocol::trojan: return "trojan"; case TrafficProtocol::shadowsocks: return "ss2022";
        case TrafficProtocol::vless: return "vless"; case TrafficProtocol::grpc_vless: return "grpc-vless";
        case TrafficProtocol::anytls: return "anytls"; case TrafficProtocol::snell: return "snell";
        case TrafficProtocol::shadowtls: return "shadowtls"; case TrafficProtocol::hysteria2: return "hysteria2";
        case TrafficProtocol::tuic: return "tuic"; case TrafficProtocol::trojan_udp: return "trojan-udp";
        case TrafficProtocol::shadowsocks_uot: return "ss2022-uot"; case TrafficProtocol::anytls_uot: return "anytls-uot";
        case TrafficProtocol::snell_udp: return "snell-udp"; case TrafficProtocol::hysteria2_udp: return "hysteria2-udp";
        case TrafficProtocol::tun_tcp: return "tun-tcp"; case TrafficProtocol::tun_udp: return "tun-udp";
        case TrafficProtocol::tuic_udp: return "tuic-udp"; case TrafficProtocol::shadowsocks_udp: return "ss2022-udp";
        case TrafficProtocol::xudp: return "xudp"; case TrafficProtocol::masque_udp: return "masque-udp";
        case TrafficProtocol::masque_ip: return "masque-ip"; case TrafficProtocol::redirect: return "redirect";
        case TrafficProtocol::tproxy: return "tproxy"; case TrafficProtocol::tproxy_udp: return "tproxy-udp";
        case TrafficProtocol::fixed_tcp: return "fixed-tcp"; case TrafficProtocol::naive: return "naive";
        case TrafficProtocol::http3_connect: return "http3-connect"; case TrafficProtocol::http3_udp: return "http3-udp";
        }
        return {};
    }

    auto TrafficRegistry::Slot::bytes() const noexcept -> TrafficBytes {
        return {
            direct_upload.load(std::memory_order_relaxed),
            direct_download.load(std::memory_order_relaxed),
            proxy_upload.load(std::memory_order_relaxed),
            proxy_download.load(std::memory_order_relaxed)
        };
    }

    TrafficRegistry::TrafficRegistry(std::size_t) {}

    auto TrafficRegistry::add(ActiveConnection connection, TrafficCloseWake wake) -> Slot* {
        std::lock_guard lock(mutex_);
        if (free_.empty()) {
            if (chunks_.size() >= std::numeric_limits<std::size_t>::max() / kSlotChunkSize) return nullptr;
            auto const total_slots = (chunks_.size() + 1) * kSlotChunkSize;
            try {
                auto chunk = std::make_unique<SlotChunk>();
                if (chunks_.size() == chunks_.capacity())
                    chunks_.reserve(std::max<std::size_t>(16, chunks_.capacity() * 2));
                // Keep remove() allocation-free, without copying both pointer
                // arrays on every new chunk during a connection burst.
                if (total_slots > active_.capacity() || total_slots > free_.capacity()) {
                    auto capacity = std::bit_ceil(total_slots);
                    free_.reserve(capacity);
                    active_.reserve(capacity);
                }
                for (std::size_t i = kSlotChunkSize; i > 0; --i) free_.push_back(&chunk->slots[i - 1]);
                chunks_.push_back(std::move(chunk));
            } catch (std::bad_alloc const&) {
                return nullptr;
            }
        }
        auto* slot = free_.back();
        free_.pop_back();
        active_.push_back(slot);
        slot->wake = wake;
        slot->active_index = active_.size() - 1;
        connection.id = next_traffic_id();
        slot->connection = std::move(connection);
        slot->path.store(ConnectPath::dialing, std::memory_order_relaxed);
        slot->close_requested.store(false, std::memory_order_relaxed);
        slot->direct_upload.store(0, std::memory_order_relaxed);
        slot->direct_download.store(0, std::memory_order_relaxed);
        slot->proxy_upload.store(0, std::memory_order_relaxed);
        slot->proxy_download.store(0, std::memory_order_relaxed);
        return slot;
    }

    GroupRuntimeHooks::~GroupRuntimeHooks() {
        for (auto& chunk : chunks_) delete chunk.load(std::memory_order_relaxed);
    }

    auto GroupRuntimeHooks::mark_active(std::size_t group_index) noexcept -> void {
        auto const chunk_idx = group_index >> kGroupChunkShift;
        if (chunk_idx >= kMaxGroupChunks) return;
        auto* chunk = chunks_[chunk_idx].load(std::memory_order_acquire);
        if (!chunk) {
            auto* fresh = new (std::nothrow) GroupChunk{};
            if (!fresh) return;
            GroupChunk* expected = nullptr;
            if (!chunks_[chunk_idx].compare_exchange_strong(expected, fresh,
                    std::memory_order_acq_rel, std::memory_order_acquire)) {
                delete fresh;
                chunk = expected;
            } else {
                chunk = fresh;
            }
        }
        auto now = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now().time_since_epoch()).count();
        chunk->ts[group_index & (kGroupChunkSize - 1)].store(now, std::memory_order_relaxed);
    }

    auto GroupRuntimeHooks::last_active_ms(std::size_t group_index) const noexcept -> std::int64_t {
        auto const chunk_idx = group_index >> kGroupChunkShift;
        if (chunk_idx >= kMaxGroupChunks) return 0;
        auto const* chunk = chunks_[chunk_idx].load(std::memory_order_acquire);
        return chunk ? chunk->ts[group_index & (kGroupChunkSize - 1)].load(std::memory_order_relaxed) : 0;
    }

    auto GroupRuntimeHooks::record_dial_failure(std::string_view group_tag, std::size_t outbound) noexcept -> void {
        try {
            {
                std::lock_guard lock(mutex_);
                if (failures_.size() >= kMaxFailures) failures_.pop_front();
                failures_.push_back({std::string(group_tag), outbound});
            }
            if (wake_) wake_();
        } catch (...) {}
    }

    auto GroupRuntimeHooks::drain_dial_failures(std::vector<GroupDialFailure>& out) -> void {
        std::lock_guard lock(mutex_);
        while (!failures_.empty()) {
            out.push_back(std::move(failures_.front()));
            failures_.pop_front();
        }
    }

    auto TrafficRegistry::remove(Slot& slot) noexcept -> void {
        std::lock_guard lock(mutex_);
        slot.wake = {};
        finished_ += slot.bytes();
        slot.connection.process_path = std::string{};
        slot.connection.inbound_name = std::string{};
        slot.connection.group_tag = std::string{};
        auto* last = active_.back();
        active_[slot.active_index] = last;
        last->active_index = slot.active_index;
        active_.pop_back();
        free_.push_back(&slot);
    }

    auto TrafficRegistry::record_route(Slot& slot, TrafficRoute route, ConnectPath path,
        std::string_view group_tag) noexcept -> void {
        // The slot's executor is the sole writer and snapshots read under the lock.
        if (slot.connection.route == route && slot.path.load(std::memory_order_relaxed) == path &&
            (group_tag.empty() || slot.connection.group_tag == group_tag)) return;
        std::lock_guard lock(mutex_);
        slot.connection.route = route;
        if (!group_tag.empty()) {
            try { slot.connection.group_tag.assign(group_tag); } catch (...) {}
        }
        slot.path.store(path, std::memory_order_relaxed);
    }

    auto TrafficRegistry::record_group(Slot& slot, std::string_view group_tag) noexcept -> void {
        if (group_tag.empty()) return;
        std::lock_guard lock(mutex_);
        try { slot.connection.group_tag.assign(group_tag); } catch (...) {}
    }

    auto TrafficRegistry::attach_child(std::shared_ptr<TrafficRegistry> child) -> void {
        if (!child || child.get() == this) return;
        std::lock_guard lock(mutex_);
        if (std::ranges::any_of(children_, [&](auto const& c) { return c.get() == child.get(); })) return;
        child->outbounds = outbounds;
        children_.push_back(std::move(child));
        ++topology_epoch_;
    }

    auto TrafficRegistry::detach_child(TrafficRegistry const* child) noexcept -> void {
        if (!child || child == this) return;
        std::shared_ptr<TrafficRegistry> removed;
        {
            std::lock_guard lock(mutex_);
            auto it = std::ranges::find_if(children_, [child](auto const& c) { return c.get() == child; });
            if (it == children_.end()) return;
            removed = *it;
            {
                std::lock_guard child_lock(removed->mutex_);
                finished_ += std::exchange(removed->finished_, {});
            }
            children_.erase(it);
            ++topology_epoch_;
        }
    }

    auto TrafficRegistry::totals_snapshot() const -> TrafficTotals {
        for (;;) {
            TrafficTotals result;
            std::vector<std::shared_ptr<TrafficRegistry>> children;
            std::uint64_t epoch = 0;
            {
                std::lock_guard lock(mutex_);
                epoch = topology_epoch_;
                result.bytes = finished_;
                result.active_sessions = active_.size();
                for (auto const* slot : active_) result.bytes += slot->bytes();
                children = children_;
            }
            if (children.empty()) return result;
            for (auto const& child : children) {
                auto part = child->totals_snapshot();
                result.bytes += part.bytes;
                result.active_sessions += part.active_sessions;
            }
            std::lock_guard lock(mutex_);
            if (topology_epoch_ == epoch) return result;
        }
    }

    auto TrafficRegistry::snapshot() const -> TrafficSnapshot {
        for (;;) {
            TrafficSnapshot result;
            std::vector<std::shared_ptr<TrafficRegistry>> children;
            std::uint64_t epoch = 0;
            {
                std::lock_guard lock(mutex_);
                epoch = topology_epoch_;
                result.active.reserve(active_.size());
                result.bytes = finished_;
                for (auto const* slot : active_) {
                    result.bytes += result.active.emplace_back(slot->snapshot()).bytes;
                }
                children = children_;
            }
            if (children.empty()) return result;
            for (auto const& child : children) {
                auto part = child->snapshot();
                result.bytes += part.bytes;
                result.active.insert(result.active.end(),
                    std::make_move_iterator(part.active.begin()), std::make_move_iterator(part.active.end()));
            }
            std::lock_guard lock(mutex_);
            if (topology_epoch_ == epoch) return result;
        }
    }

    auto TrafficRegistry::set_close_wake(void* ctx, void (*fn)(void*) noexcept) noexcept -> void {
        std::lock_guard lock(mutex_);
        close_wake_ctx_ = ctx; close_wake_fn_ = fn;
    }

    auto TrafficRegistry::request_close(std::uint64_t id) -> TrafficCloseRequest {
        std::vector<std::shared_ptr<TrafficRegistry>> children;
        {
            std::lock_guard lock(mutex_);
            if (auto slot = std::ranges::find(active_, id, [](auto const* row) { return row->connection.id; }); slot != active_.end()) {
                if (!(*slot)->connection.can_close) return TrafficCloseRequest::unavailable;
                (*slot)->request_close();
                if (close_wake_fn_) close_wake_fn_(close_wake_ctx_);
                return TrafficCloseRequest::queued;
            }
            children = children_;
        }
        for (auto const& child : children)
            if (auto status = child->request_close(id); status != TrafficCloseRequest::missing) return status;
        return TrafficCloseRequest::missing;
    }

    auto TrafficRegistry::close_group_sessions(std::string_view group_tag, std::optional<std::size_t> outbound)
        -> std::size_t {
        std::size_t closed = 0;
        std::vector<std::shared_ptr<TrafficRegistry>> children;
        {
            std::lock_guard lock(mutex_);
            for (auto* slot : active_) {
                if (!slot->connection.can_close) continue;
                bool match = !group_tag.empty()
                    ? (slot->connection.group_tag == group_tag && (!outbound || (slot->connection.route && slot->connection.route->outbound == *outbound)))
                    : (outbound && slot->connection.route && slot->connection.route->outbound == *outbound);
                if (match) { slot->request_close(); ++closed; }
            }
            if (closed > 0 && close_wake_fn_) close_wake_fn_(close_wake_ctx_);
            children = children_;
        }
        for (auto const& child : children) closed += child->close_group_sessions(group_tag, outbound);
        return closed;
    }

    TrafficRegistration::TrafficRegistration(TrafficRegistration&& other) noexcept
        : registry_(std::exchange(other.registry_, nullptr)), slot_(std::exchange(other.slot_, nullptr)) {}

    auto TrafficRegistration::operator=(TrafficRegistration&& other) noexcept -> TrafficRegistration& {
        if (this != &other) {
            reset();
            registry_ = std::exchange(other.registry_, nullptr);
            slot_ = std::exchange(other.slot_, nullptr);
        }
        return *this;
    }

    TrafficRegistration::~TrafficRegistration() {
        reset();
    }

    auto TrafficRegistration::begin(std::optional<net::UdpEndpoint> source, std::uint16_t port,
        TrafficProtocol protocol, Clock::time_point started, bool can_close, std::optional<std::uint32_t> source_uid,
        std::string_view process_path, std::optional<TransparentDatagram> transparent_datagram, std::uint64_t route_generation,
        std::string_view inbound_name, TrafficCloseWake wake) -> void {
        if (registry_ && !slot_)
            slot_ = registry_->add({.source = source, .destination_port = port, .started = started, .protocol = protocol,
                .can_close = can_close, .source_uid = source_uid, .process_path = std::string(process_path),
                .inbound_name = std::string(inbound_name), .transparent_datagram = transparent_datagram,
                .route_generation = route_generation}, wake);
    }

    auto TrafficRegistration::reset() noexcept -> void {
        if (slot_) registry_->remove(*std::exchange(slot_, nullptr));
    }

    auto Session::populate_network_metadata() noexcept -> void {
        if (!network_monitor) return;
        network_metadata = cached_network_metadata(*network_monitor);
    }

    auto Session::begin_traffic(TrafficProtocol protocol, std::uint16_t port,
        std::optional<TransparentDatagram> transparent_datagram) -> void {
        if (!traffic.registry_ && transport_owner) traffic.registry_ = transport_owner->traffic.registry_;
        if (traffic.registry_)
            traffic.begin(source_endpoint(*this, true), port, protocol, started, registry != nullptr, source_uid, process_path_view(),
                transparent_datagram, route_snapshot ? route_snapshot->generation : 1, inbound.value_or(std::string_view{}));
    }

    auto Session::set_traffic_group(std::string_view tag) noexcept -> void {
        group_tag = tag;
        if (traffic.slot_) traffic.registry_->record_group(*traffic.slot_, tag);
    }

    auto Session::record_traffic_route(TrafficRoute route, ConnectPath path) noexcept -> void {
        std::string_view resolved_group = group_tag;
        if (route_snapshot && route_snapshot->group_tags) {
            if (auto gidx = route_snapshot->group_tags->resolve(
                    route.mode == TrafficRouteMode::ordered, route.rule, route.outbound)) {
                resolved_group = route_snapshot->group_tags->name(*gidx);
                group_tag = resolved_group;
                if (group_hooks) group_hooks->mark_active(*gidx);
            }
        }
        if (traffic.slot_) traffic.registry_->record_route(*traffic.slot_, route, path, resolved_group);
    }

    auto Session::record_dial_failure(TrafficRoute const& route) noexcept -> void {
        if (!group_hooks || route.outbound < 2) return;
        std::string_view tag = group_tag;
        if (route_snapshot && route_snapshot->group_tags) {
            if (auto gidx = route_snapshot->group_tags->resolve(
                    route.mode == TrafficRouteMode::ordered, route.rule, route.outbound)) {
                tag = route_snapshot->group_tags->name(*gidx);
            }
        }
        group_hooks->record_dial_failure(tag, route.outbound);
    }

    auto Session::record_dial_failure(std::size_t outbound) noexcept -> void {
        if (!group_hooks || outbound < 2) return;
        std::string_view tag = group_tag;
        if (tag.empty() && route_snapshot && route_snapshot->group_tags) {
            if (auto gidx = route_snapshot->group_tags->resolve(false, {}, outbound))
                tag = route_snapshot->group_tags->name(*gidx);
        }
        group_hooks->record_dial_failure(tag, outbound);
    }

    auto Session::record_datagram_route(bool ordered, net::UdpSelection const& selection) noexcept -> void {
        record_traffic_route({ordered ? TrafficRouteMode::ordered : TrafficRouteMode::indexed,
            selection.outbound, selection.rule, selection.predicate, selection.target}, ConnectPath::datagrams);
    }

    auto Session::register_child_traffic() -> void {
        if (!transport_owner || !transport_owner->traffic.registry_ || !transport_owner->registry) return;
        auto& sessions = *transport_owner->registry;
        sessions.push_back(this);
        registry_index = sessions.size() - 1;
        registry = &sessions;
    }

    auto Session::end_traffic() noexcept -> void {
        traffic.reset();
    }

    auto Session::track_child_traffic(TrafficProtocol protocol, ConnectPath path, std::uint16_t port, bool can_close, TrafficCloseWake wake) -> TrafficRegistration {
        auto* registry = traffic.registry_;
        if (!registry && transport_owner) registry = transport_owner->traffic.registry_;
        TrafficRegistration child(registry);
        if (registry) child.begin(source_endpoint(*this, true), port, protocol, Clock::now(), can_close, {}, {}, {}, 0, {}, wake);
        child.select_path(path);
        return child;
    }

    auto Server::enable_traffic_stats(std::size_t packet_slots, OutboundTraffic::Binding outbounds) -> bool {
        if (running || !workers.empty() || !sessions.empty()) return false;
        auto const lim = quota.limit();
        traffic_slot_limit = packet_slots > std::numeric_limits<std::size_t>::max() - lim
            ? std::numeric_limits<std::size_t>::max()
            : lim + packet_slots;
        if (!traffic) traffic = std::make_shared<TrafficRegistry>(traffic_slot_limit);
        if (outbounds) traffic->outbounds = std::move(outbounds);
        return true;
    }

    auto Server::track_traffic(TrafficProtocol protocol, ConnectPath path, std::optional<net::UdpEndpoint> source,
        std::uint16_t port, bool can_close) const -> TrafficRegistration {
        TrafficRegistration registration(traffic.get());
        registration.begin(source, port, protocol, Clock::now(), can_close);
        registration.select_path(path);
        return registration;
    }

    auto Server::set_find_process(bool enabled) noexcept -> void {
        find_process_enabled = enabled;
        for (auto& w : workers) w->set_find_process(enabled);
    }

    auto Server::set_group_hooks(std::shared_ptr<GroupRuntimeHooks> hooks) noexcept -> void {
        group_hooks = std::move(hooks);
        for (auto& w : workers) w->set_group_hooks(group_hooks);
    }

    auto Server::set_traffic_close_wake(void* ctx, void (*fn)(void*) noexcept) noexcept -> void {
        if (traffic) traffic->set_close_wake(ctx, fn);
    }
    auto Server::close_group_sessions(std::string_view group_tag, std::optional<std::size_t> outbound) -> std::size_t {
        std::size_t closed = traffic ? traffic->close_group_sessions(group_tag, outbound) : 0;
        if (workers.empty()) { if (closed > 0) process_traffic_closes(); return closed; }
        if (closed > 0) for (auto const& worker : workers) worker->context.stop();
        return closed;
    }
    auto Server::request_traffic_close(std::uint64_t id) -> TrafficCloseRequest {
        auto status = traffic ? traffic->request_close(id) : TrafficCloseRequest::missing;
        if (status == TrafficCloseRequest::queued) {
            if (workers.empty()) process_traffic_closes();
            else for (auto const& worker : workers) worker->context.stop();
        }
        return status;
    }
    auto Server::traffic_totals() const -> TrafficTotals { return traffic ? traffic->totals_snapshot() : TrafficTotals{}; }
    auto Server::find_connection(std::uint64_t id) const -> std::optional<ActiveConnection> {
        return traffic ? traffic->find_connection(id) : std::nullopt;
    }
    auto Server::traffic_snapshot() const -> TrafficSnapshot { return traffic ? traffic->snapshot() : TrafficSnapshot{}; }
}
