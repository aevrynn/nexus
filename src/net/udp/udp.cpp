module udp;
import std;
import containers.swiss_group;
import functional;
import utility;

namespace udp {
    namespace {
        auto next_pow2(std::size_t n) noexcept -> std::size_t {
            std::size_t p = 16;
            while (p < n) p <<= 1;
            return p;
        }
    }

    template <typename Endpoint>
    BasicFlowTable<Endpoint>::BasicFlowTable(Mapping mapping, Filtering filtering, Limits limits, RetirementHandler retirement)
        : mapping_(mapping), filtering_(filtering), limits_(limits), retirement_(retirement) {
        if (limits_.flows > 0 && limits_.flows <= kMaxFlows) {
            slots_.resize(limits_.flows);
            auto const bsz = next_pow2(limits_.flows * 2);
            local_mask_ = bsz - 1;
            local_buckets_.assign(bsz, LocalBucket{});
        }
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::hash_endpoint(Endpoint const& ep) noexcept -> std::size_t {
        return static_cast<std::size_t>(containers::mul_mix64(
            containers::fast_hash_bytes(std::span<std::uint8_t const>(ep.address)),
            containers::fast_hash_u64(ep.port)));
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::lookup_slot(FlowId id) noexcept -> Flow* {
        auto idx = slot_index(id);
        if (idx >= slots_.size()) return nullptr;
        auto& slot = slots_[idx];
        return (slot.used && slot.id == id) ? &slot : nullptr;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::local_find_head(Endpoint const& local, std::size_t hash) const noexcept -> std::uint32_t {
        if (local_buckets_.empty() || !active_count_) return kNull;
        for (std::size_t pos = hash & local_mask_; ; pos = (pos + 1) & local_mask_) {
            auto const& b = local_buckets_[pos];
            if (b.head == kNull) return kNull;
            if (b.hash == hash && slots_[b.head].local == local) return b.head;
        }
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::local_insert(std::uint32_t idx) noexcept -> void {
        auto const h = slots_[idx].local_hash;
        auto const& local = slots_[idx].local;
        for (std::size_t pos = h & local_mask_; ; pos = (pos + 1) & local_mask_) {
            auto& b = local_buckets_[pos];
            if (b.head == kNull) {
                b = {idx, h};
                slots_[idx].local_next = kNull;
                return;
            }
            if (b.hash == h && slots_[b.head].local == local) {
                slots_[idx].local_next = b.head;
                b.head = idx;
                return;
            }
        }
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::local_erase(std::uint32_t idx) noexcept -> void {
        auto const h = slots_[idx].local_hash;
        auto const& local = slots_[idx].local;
        std::size_t pos = h & local_mask_;
        for (; ; pos = (pos + 1) & local_mask_) {
            auto const& b = local_buckets_[pos];
            if (b.head == kNull) return;
            if (b.hash == h && slots_[b.head].local == local) break;
        }
        if (local_buckets_[pos].head == idx) {
            auto nxt = slots_[idx].local_next;
            slots_[idx].local_next = kNull;
            if (nxt != kNull) { local_buckets_[pos].head = nxt; return; }
            std::size_t hole = pos;
            for (std::size_t scan = (hole + 1) & local_mask_; local_buckets_[scan].head != kNull; scan = (scan + 1) & local_mask_) {
                auto ideal = local_buckets_[scan].hash & local_mask_;
                if (((scan - ideal) & local_mask_) >= ((scan - hole) & local_mask_)) {
                    local_buckets_[hole] = local_buckets_[scan];
                    hole = scan;
                }
            }
            local_buckets_[hole] = {};
            return;
        }
        for (auto prev = local_buckets_[pos].head; prev != kNull; prev = slots_[prev].local_next) {
            if (slots_[prev].local_next == idx) {
                slots_[prev].local_next = slots_[idx].local_next;
                slots_[idx].local_next = kNull;
                return;
            }
        }
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::lru_unlink(std::uint32_t idx) noexcept -> void {
        auto p = slots_[idx].lru_prev, n = slots_[idx].lru_next;
        if (p != kNull) slots_[p].lru_next = n; else lru_head_ = n;
        if (n != kNull) slots_[n].lru_prev = p; else lru_tail_ = p;
        slots_[idx].lru_prev = slots_[idx].lru_next = kNull;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::lru_link_tail(std::uint32_t idx) noexcept -> void {
        slots_[idx].lru_prev = lru_tail_;
        slots_[idx].lru_next = kNull;
        if (lru_tail_ != kNull) slots_[lru_tail_].lru_next = idx; else lru_head_ = idx;
        lru_tail_ = idx;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::heap_swap(std::size_t i, std::size_t j) noexcept -> void {
        auto const a = custom_heap_[i], b = custom_heap_[j];
        custom_heap_[i] = b;
        custom_heap_[j] = a;
        slots_[b].heap_pos = static_cast<std::uint32_t>(i);
        slots_[a].heap_pos = static_cast<std::uint32_t>(j);
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::heap_sift_up(std::size_t i) noexcept -> void {
        while (i > 0) {
            auto const p = (i - 1) / 2;
            if (custom_expiry(slots_[custom_heap_[i]]) >= custom_expiry(slots_[custom_heap_[p]])) break;
            heap_swap(i, p);
            i = p;
        }
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::heap_sift_down(std::size_t i) noexcept -> void {
        auto const n = custom_heap_.size();
        for (;;) {
            auto const l = 2 * i + 1, r = l + 1;
            auto best = i;
            if (l < n && custom_expiry(slots_[custom_heap_[l]]) < custom_expiry(slots_[custom_heap_[best]])) best = l;
            if (r < n && custom_expiry(slots_[custom_heap_[r]]) < custom_expiry(slots_[custom_heap_[best]])) best = r;
            if (best == i) break;
            heap_swap(i, best);
            i = best;
        }
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::heap_remove(std::uint32_t idx) noexcept -> void {
        auto const pos = slots_[idx].heap_pos;
        if (pos == kNull || pos >= custom_heap_.size()) return;
        auto const last = custom_heap_.back();
        custom_heap_.pop_back();
        slots_[idx].heap_pos = kNull;
        if (pos < custom_heap_.size()) {
            custom_heap_[pos] = last;
            slots_[last].heap_pos = pos;
            heap_sift_up(pos);
            heap_sift_down(slots_[last].heap_pos);
        }
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::heap_upsert(std::uint32_t idx) noexcept -> bool {
        auto const pos = slots_[idx].heap_pos;
        if (pos != kNull && pos < custom_heap_.size()) {
            heap_sift_up(pos);
            heap_sift_down(slots_[idx].heap_pos);
            return true;
        }
        try {
            slots_[idx].heap_pos = static_cast<std::uint32_t>(custom_heap_.size());
            custom_heap_.push_back(idx);
        } catch (...) {
            slots_[idx].heap_pos = kNull;
            return false;
        }
        heap_sift_up(slots_[idx].heap_pos);
        return true;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::lru_touch(std::uint32_t idx) noexcept -> void {
        if (slots_[idx].idle_override_ms) {
            // A touch can only move this deadline later.
            heap_sift_down(slots_[idx].heap_pos);
            return;
        }
        if (idx == lru_tail_) return;
        lru_unlink(idx);
        lru_link_tail(idx);
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::erase_slot(std::uint32_t idx) noexcept -> void {
        auto& flow = slots_[idx];
        local_erase(idx);
        if (flow.idle_override_ms) heap_remove(idx);
        else lru_unlink(idx);
        flow.id = 0;
        flow.used = false;
        flow.sent = false;
        flow.idle_override_ms = 0;
        flow.heap_pos = kNull;
        flow.pending.reset();
        flow.inline_peers.clear();
        std::vector<Endpoint>{}.swap(flow.extra_peers);
        flow.next_free = free_head_;
        free_head_ = idx;
        --active_count_;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::advance(std::uint64_t now) -> std::expected<std::size_t, Error> {
        if (limits_.idle_ms == 0 || limits_.flows > kMaxFlows) return std::unexpected(Error::invalid_config);
        if (initialized_ && now < now_) return std::unexpected(Error::time_reversed);
        initialized_ = true;
        now_ = now;
        std::size_t removed = 0;
        while (lru_head_ != kNull && now - slots_[lru_head_].touched >= limits_.idle_ms) {
            auto cur = lru_head_;
            if (retirement_.notify) retirement_.notify(retirement_.context, slots_[cur].id);
            erase_slot(cur);
            ++removed;
        }
        while (!custom_heap_.empty()) {
            auto const cur = custom_heap_.front();
            if (now - slots_[cur].touched < slots_[cur].idle_override_ms) break;
            if (retirement_.notify) retirement_.notify(retirement_.context, slots_[cur].id);
            erase_slot(cur);
            ++removed;
        }
        return removed;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::set_flow_idle_ms(FlowId id, std::uint64_t idle_ms) noexcept -> bool {
        if (!idle_ms) return false;
        auto* flow = lookup_slot(id);
        if (!flow) return false;
        auto const idx = slot_index(id);
        auto const prev_override = flow->idle_override_ms;
        flow->idle_override_ms = idle_ms;
        if (!heap_upsert(idx)) {
            flow->idle_override_ms = prev_override;
            return false;
        }
        if (prev_override == 0) lru_unlink(idx);
        return true;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::compatible(Flow const& flow, Endpoint remote) const -> bool {
        if (mapping_ == Mapping::endpoint_independent) return true;
        if (flow.mapped_remote.address != remote.address) return false;
        return mapping_ == Mapping::address_dependent || flow.mapped_remote.port == remote.port;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::open_unchecked(Endpoint local, Endpoint remote, std::uint64_t now) -> std::expected<FlowId, Error> {
        auto const h = hash_endpoint(local);
        for (auto cur = local_find_head(local, h); cur != kNull; cur = slots_[cur].local_next) {
            if (compatible(slots_[cur], remote)) return slots_[cur].id;
        }
        if (active_count_ >= limits_.flows) return std::unexpected(Error::capacity);
        if (next_gen_ > kMaxGen) return std::unexpected(Error::id_exhausted);
        std::uint32_t idx = 0;
        if (free_head_ != kNull) {
            idx = free_head_;
            free_head_ = slots_[idx].next_free;
            slots_[idx].next_free = kNull;
        } else {
            idx = next_alloc_++;
        }
        auto id = (next_gen_++ << kSlotBits) | idx;
        auto& flow = slots_[idx];
        flow.id = id;
        flow.local_hash = h;
        flow.local = local;
        flow.mapped_remote = remote;
        flow.touched = now;
        flow.idle_override_ms = 0;
        flow.heap_pos = kNull;
        flow.sent = false;
        flow.pending.reset();
        flow.inline_peers.clear();
        flow.extra_peers.clear();
        flow.used = true;
        lru_link_tail(idx);
        local_insert(idx);
        ++active_count_;
        return id;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::open(Endpoint local, Endpoint remote, std::uint64_t now) -> std::expected<FlowId, Error> {
        if (auto result = advance(now); !result) return std::unexpected(result.error());
        return open_unchecked(local, remote, now);
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::open_send(Endpoint local, Endpoint remote, std::uint64_t now)
        -> std::expected<std::pair<FlowId, std::uint64_t>, Error> {
        if (auto result = advance(now); !result) return std::unexpected(result.error());
        auto previous = active_count_;
        auto id = open_unchecked(local, remote, now);
        if (!id) return std::unexpected(id.error());
        bool created = active_count_ != previous;
        utility::scope_exit rollback([&] {
            if (created) (void)close(*id, now);
        });
        auto token = begin_send_unchecked(*id, remote);
        if (!token) return std::unexpected(token.error());
        rollback.release();
        return std::pair{*id, *token};
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::begin_send_unchecked(FlowId id, Endpoint remote) -> std::expected<std::uint64_t, Error> {
        auto* flow = lookup_slot(id);
        if (!flow) return std::unexpected(Error::no_flow);
        if (!compatible(*flow, remote)) return std::unexpected(Error::remote_mismatch);
        if (flow->pending) return std::unexpected(Error::send_in_progress);
        auto key = remote;
        if (filtering_ == Filtering::address_dependent) key.port = 0;
        // Only one send can be pending per flow. No other send can add this peer.
        bool const authorize = filtering_ != Filtering::endpoint_independent && !flow->has_peer(key);
        if (authorize) {
            if (flow->peer_count() >= limits_.peers_per_flow) return std::unexpected(Error::peer_limit);
            flow->reserve_one_peer();
        }
        if (next_send_ == 0) return std::unexpected(Error::id_exhausted);
        auto token = next_send_++;
        flow->pending.emplace(token, key, authorize);
        return token;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::begin_send(FlowId id, Endpoint remote, std::uint64_t now) -> std::expected<std::uint64_t, Error> {
        if (auto result = advance(now); !result) return std::unexpected(result.error());
        return begin_send_unchecked(id, remote);
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::finish_send(FlowId id, std::uint64_t token, bool success, std::uint64_t now) -> std::expected<void, Error> {
        if (auto result = advance(now); !result) return std::unexpected(result.error());
        auto* flow = lookup_slot(id);
        if (!flow || !flow->pending || flow->pending->token != token) return std::unexpected(Error::stale_send);
        if (success && flow->pending->authorize) flow->add_peer(flow->pending->peer);
        flow->pending.reset();
        if (!success) return std::unexpected(Error::send_failed);
        flow->sent = true;
        if (!flow->idle_override_ms || flow->touched != now) {
            flow->touched = now;
            lru_touch(slot_index(id));
        }
        return {};
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::transmit(FlowId id, Endpoint remote, std::uint64_t now,
                             functional::function_ref<bool()> sender) -> std::expected<void, Error> {
        auto token = begin_send(id, remote, now);
        if (!token) return std::unexpected(token.error());
        utility::scope_exit rollback([&] { (void)finish_send(id, *token, false, now); });
        auto sent = sender();
        auto result = finish_send(id, *token, sent, now);
        rollback.release();
        return result;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::close(FlowId id, std::uint64_t now) -> std::expected<void, Error> {
        if (auto result = advance(now); !result) return std::unexpected(result.error());
        auto* flow = lookup_slot(id);
        if (!flow) return std::unexpected(Error::no_flow);
        if (retirement_.notify) retirement_.notify(retirement_.context, flow->id);
        erase_slot(slot_index(id));
        return {};
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::clear(std::uint64_t now) -> std::expected<std::size_t, Error> {
        auto expired = advance(now);
        if (!expired) return std::unexpected(expired.error());
        auto count = *expired + active_count_;
        while (lru_head_ != kNull) {
            auto cur = lru_head_;
            if (retirement_.notify) retirement_.notify(retirement_.context, slots_[cur].id);
            erase_slot(cur);
        }
        while (!custom_heap_.empty()) {
            auto cur = custom_heap_.front();
            if (retirement_.notify) retirement_.notify(retirement_.context, slots_[cur].id);
            erase_slot(cur);
        }
        return count;
    }

    template <typename Endpoint>
    auto BasicFlowTable<Endpoint>::accept_reply(FlowId id, Endpoint remote, std::uint64_t now) -> std::expected<Endpoint, Error> {
        if (auto result = advance(now); !result) return std::unexpected(result.error());
        auto* flow = lookup_slot(id);
        if (!flow) return std::unexpected(Error::no_flow);
        auto key = remote;
        if (filtering_ == Filtering::address_dependent) key.port = 0;
        if (!flow->sent || (filtering_ != Filtering::endpoint_independent && !flow->has_peer(key)))
            return std::unexpected(Error::forbidden);
        if (!flow->idle_override_ms || flow->touched != now) {
            flow->touched = now;
            lru_touch(slot_index(id));
        }
        return flow->local;
    }

    template class BasicFlowTable<Endpoint4>;
    template class BasicFlowTable<Endpoint6>;
}
