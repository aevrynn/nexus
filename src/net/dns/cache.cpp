module dns.cache;
import std;
import containers.cache_index;
import dns.message;

namespace dns {
    namespace {
        auto normalize(CacheKey& key) -> bool {
            if (key.type!=1 && key.type!=28) return false;
            return canonicalize_name(key.name);
        }
        auto same(CacheKey const& a, CacheKey const& b) -> bool {
            return a.view==b.view && a.type==b.type && a.name==b.name;
        }
        auto same(CacheKey const& a, CacheKeyView b) noexcept -> bool {
            return a.view==b.view && a.type==b.type && a.name==b.name;
        }
        auto valid_answer(AddressAnswer const& answer, std::uint16_t type) -> bool {
            if (answer.addresses.empty() || answer.addresses.size()>128 || answer.chain.size()>16 ||
                answer.canonical_name.size()>254 || !answer.ttl) return false;
            for (auto const& name : answer.chain) if (name.size()>254) return false;
            for (auto const& address : answer.addresses) if (address.size!=(type==1 ? 4 : 16)) return false;
            return true;
        }
        auto evict_deadline(std::uint64_t expires, bool negative, std::uint64_t stale_window_ms) noexcept -> std::uint64_t {
            if (negative || !stale_window_ms) return expires;
            if (stale_window_ms > std::numeric_limits<std::uint64_t>::max() - expires)
                return std::numeric_limits<std::uint64_t>::max();
            return expires + stale_window_ms;
        }
        struct MinExpiry {
            auto operator()(auto const& a, auto const& b) const noexcept -> bool {
                return a.evict_at > b.evict_at;
            }
        };
    }
    auto AddressCache::compact_expiry_heap() -> void {
        expiry_heap_.clear();
        expiry_heap_.reserve(entries_.size());
        entries_.for_each_slot([this](std::uint32_t slot, Entry const& entry) {
            expiry_heap_.push_back(ExpiryNode{
                evict_deadline(entry.expires, entry.negative.has_value(), stale_window_ms_),
                slot, entry.revision
            });
        });
        std::ranges::make_heap(expiry_heap_, MinExpiry{});
    }
    auto AddressCache::push_expiry(std::uint64_t evict_at, std::uint32_t slot, std::uint64_t revision) -> void {
        expiry_heap_.push_back(ExpiryNode{evict_at, slot, revision});
        std::ranges::push_heap(expiry_heap_, MinExpiry{});
        if (expiry_heap_.size() > std::max<std::size_t>(entries_.size() * 2 + 64, 256))
            compact_expiry_heap();
    }
    auto AddressCache::advance(std::uint64_t now) -> std::expected<void,CacheError> {
        if (initialized_ && now<now_) return std::unexpected(CacheError::time_reversed);
        now_=now; initialized_=true;
        while (!expiry_heap_.empty() && expiry_heap_.front().evict_at <= now) {
            std::ranges::pop_heap(expiry_heap_, MinExpiry{});
            auto node = expiry_heap_.back();
            expiry_heap_.pop_back();
            if (!entries_.has_slot(node.slot)) continue;
            auto const& entry = entries_.at(node.slot);
            if (entry.revision != node.revision) continue;
            if (now >= entry.expires && (entry.negative || now - entry.expires >= stale_window_ms_))
                entries_.erase(node.slot);
        }
        return {};
    }
    auto AddressCache::lookup_state(CacheKeyView key, std::uint64_t now, bool want_stale)
        -> std::expected<AddressLookupResult,CacheError> {
        if (key.type!=1 && key.type!=28) return std::unexpected(CacheError::invalid_key);
        std::array<char, 255> buf;
        auto canonical = detail::canonicalize_name_into(key.name, buf);
        if (!canonical) return std::unexpected(CacheError::invalid_key);
        CacheKeyView norm{key.view, *canonical, key.type};
        auto const hash = key_hash(norm);
        if (shared_) {
            std::shared_lock lock(mutex_);
            now = ordered(now);
            auto idx = entries_.find(hash, [&](Entry const& item) { return same(item.key, norm); });
            if (!idx) return AddressLookupResult{};
            auto const& entry = entries_.at(*idx);
            if (entry.negative) {
                if (now >= entry.expires || (entry.expires - now) / 1000 == 0) return AddressLookupResult{};
                entries_.touch(*idx);
                return AddressLookupResult{*entry.negative};
            }
            if (now < entry.expires) {
                auto remaining = (entry.expires - now) / 1000;
                if (!remaining) return AddressLookupResult{};
                entries_.touch(*idx);
                auto answer = entry.answer;
                answer.ttl = static_cast<std::uint32_t>(remaining);
                return AddressLookupResult{std::move(answer)};
            }
            if (want_stale) {
                auto age = now - entry.expires;
                if (age < stale_window_ms_ && stale_window_ms_ - age >= 1000) {
                    entries_.touch(*idx);
                    auto answer = entry.answer;
                    answer.ttl = 1;
                    return AddressLookupResult{StaleAddressAnswer{std::move(answer), age}};
                }
            }
            return AddressLookupResult{};
        }
        std::unique_lock lock(mutex_);
        if (auto result = advance(now); !result) return std::unexpected(result.error());
        auto idx = entries_.find(hash, [&](Entry const& item) { return same(item.key, norm); });
        if (!idx) return AddressLookupResult{};
        auto const& entry = entries_.at(*idx);
        if (entry.negative) {
            if (now >= entry.expires || (entry.expires - now) / 1000 == 0) { entries_.erase(*idx); return AddressLookupResult{}; }
            entries_.touch(*idx);
            return AddressLookupResult{*entry.negative};
        }
        if (now < entry.expires) {
            auto remaining = (entry.expires - now) / 1000;
            if (!remaining) {
                if (!stale_window_ms_) entries_.erase(*idx);
                return AddressLookupResult{};
            }
            entries_.touch(*idx);
            auto answer = entry.answer;
            answer.ttl = static_cast<std::uint32_t>(remaining);
            return AddressLookupResult{std::move(answer)};
        }
        if (want_stale) {
            auto age = now - entry.expires;
            if (age < stale_window_ms_ && stale_window_ms_ - age >= 1000) {
                entries_.touch(*idx);
                auto answer = entry.answer;
                answer.ttl = 1;
                return AddressLookupResult{StaleAddressAnswer{std::move(answer), age}};
            }
        }
        return AddressLookupResult{};
    }
    auto AddressCache::lookup(CacheKey key, std::uint64_t now)
        -> std::expected<std::optional<AddressAnswer>,CacheError> {
        if (!normalize(key)) return std::unexpected(CacheError::invalid_key);
        auto const hash = key_hash(key);
        if (shared_) {
            std::shared_lock lock(mutex_);
            now=ordered(now);
            auto idx=entries_.find(hash,[&](Entry const& item) { return same(item.key,key); });
            if (!idx) return std::optional<AddressAnswer>{};
            auto const& entry=entries_.at(*idx);
            if (entry.negative || now>=entry.expires || (entry.expires-now)/1000==0)
                return std::optional<AddressAnswer>{};
            entries_.touch(*idx);
            auto answer=entry.answer;
            answer.ttl=static_cast<std::uint32_t>((entry.expires-now)/1000);
            return std::optional<AddressAnswer>(std::move(answer));
        }
        std::unique_lock lock(mutex_);
        if (auto result=advance(now); !result) return std::unexpected(result.error());
        auto idx=entries_.find(hash,[&](Entry const& item) { return same(item.key,key); });
        if (!idx) return std::optional<AddressAnswer>{};
        auto const& entry=entries_.at(*idx);
        if (entry.negative || now>=entry.expires) return std::optional<AddressAnswer>{};
        auto remaining=(entry.expires-now)/1000;
        if (!remaining) {
            if (!stale_window_ms_) entries_.erase(*idx);
            return std::optional<AddressAnswer>{};
        }
        entries_.touch(*idx);
        auto answer=entry.answer;
        answer.ttl=static_cast<std::uint32_t>(remaining);
        return std::optional<AddressAnswer>(std::move(answer));
    }
    auto AddressCache::lookup_stale(CacheKey key, std::uint64_t now)
        -> std::expected<std::optional<StaleAddressAnswer>,CacheError> {
        if (!normalize(key)) return std::unexpected(CacheError::invalid_key);
        auto const hash = key_hash(key);
        std::unique_lock lock(mutex_); now=ordered(now);
        if (auto result=advance(now); !result) return std::unexpected(result.error());
        auto idx=entries_.find(hash,[&](Entry const& item) { return same(item.key,key); });
        if (!idx) return std::optional<StaleAddressAnswer>{};
        auto const& entry=entries_.at(*idx);
        if (entry.negative || now<entry.expires) return std::optional<StaleAddressAnswer>{};
        auto age=now-entry.expires;
        if (stale_window_ms_-age<1000) return std::optional<StaleAddressAnswer>{};
        entries_.touch(*idx);
        auto answer=entry.answer; answer.ttl=1;
        return std::optional<StaleAddressAnswer>(StaleAddressAnswer{std::move(answer),age});
    }
    auto AddressCache::lookup_negative(CacheKey key, std::uint64_t now)
        -> std::expected<std::optional<NegativeKind>,CacheError> {
        if (!normalize(key)) return std::unexpected(CacheError::invalid_key);
        auto const hash = key_hash(key);
        if (shared_) {
            std::shared_lock lock(mutex_); now=ordered(now);
            auto idx=entries_.find(hash,[&](Entry const& item) { return same(item.key,key); });
            if (!idx) return std::optional<NegativeKind>{};
            auto const& entry=entries_.at(*idx);
            if (!entry.negative || now>=entry.expires || (entry.expires-now)/1000==0)
                return std::optional<NegativeKind>{};
            entries_.touch(*idx);
            return entry.negative;
        }
        std::unique_lock lock(mutex_);
        if (auto result=advance(now); !result) return std::unexpected(result.error());
        auto idx=entries_.find(hash,[&](Entry const& item) { return same(item.key,key); });
        if (!idx) return std::optional<NegativeKind>{};
        auto const& entry=entries_.at(*idx);
        if (!entry.negative) return std::optional<NegativeKind>{};
        if ((entry.expires-now)/1000==0) { entries_.erase(*idx); return std::optional<NegativeKind>{}; }
        entries_.touch(*idx);
        return entry.negative;
    }
    auto AddressCache::begin_query(CacheKey key) -> std::expected<CacheToken,CacheError> {
        if (!normalize(key)) return std::unexpected(CacheError::invalid_key);
        auto const hash = key_hash(key);
        std::unique_lock lock(mutex_);
        if (pending_.size()>=max_pending_) return std::unexpected(CacheError::query_limit);
        if (next_query_==std::numeric_limits<std::uint64_t>::max()) return std::unexpected(CacheError::generation_exhausted);
        if (!detail::compact_key_storage(key)) return std::unexpected(CacheError::invalid_key);
        auto query=next_query_+1;
        pending_.emplace(query,hash,Pending{std::move(key),query,{}});
        next_query_=query;
        return CacheToken{generation_,query};
    }
    auto AddressCache::refresh_current(Pending const& pending) const -> bool {
        if (!pending.refresh_revision) return true;
        auto idx=entries_.find(key_hash(pending.key),[&](Entry const& item) { return same(item.key,pending.key); });
        return idx && !entries_.at(*idx).negative && entries_.at(*idx).revision==*pending.refresh_revision;
    }
    auto AddressCache::begin_refresh(CacheKey key, std::uint64_t now, std::size_t max_registered_refreshes)
        -> std::expected<std::optional<CacheToken>,CacheError> {
        if (!normalize(key)) return std::unexpected(CacheError::invalid_key);
        auto const hash = key_hash(key);
        std::unique_lock lock(mutex_); now=ordered(now);
        if (auto result=advance(now); !result) return std::unexpected(result.error());
        auto idx=entries_.find(hash,[&](Entry const& item) { return same(item.key,key); });
        if (!idx) return std::optional<CacheToken>{};
        auto const& entry=entries_.at(*idx);
        if (entry.negative || now<entry.expires || stale_window_ms_-(now-entry.expires)<1000)
            return std::optional<CacheToken>{};
        if (pending_.has_key(hash,[&](Pending const& item) { return same(item.key,key); })) return std::optional<CacheToken>{};
        if (refresh_count_>=max_registered_refreshes) return std::optional<CacheToken>{};
        if (pending_.size()>=max_pending_) return std::unexpected(CacheError::query_limit);
        if (next_query_==std::numeric_limits<std::uint64_t>::max()) return std::unexpected(CacheError::generation_exhausted);
        if (!detail::compact_key_storage(key)) return std::unexpected(CacheError::invalid_key);
        auto query=next_query_+1;
        pending_.emplace(query,hash,Pending{std::move(key),query,entry.revision});
        ++refresh_count_;
        next_query_=query;
        return std::optional<CacheToken>{CacheToken{generation_,query}};
    }
    auto AddressCache::cancel_query(CacheToken token) -> std::expected<void,CacheError> {
        std::unique_lock lock(mutex_);
        if (token.generation!=generation_) return std::unexpected(CacheError::stale_generation);
        auto pending=pending_.find_query(token.query);
        if (!pending) return std::unexpected(CacheError::stale_query);
        if (pending_.at(*pending).refresh_revision) --refresh_count_;
        pending_.erase(*pending);
        return {};
    }
    auto AddressCache::publish(CacheKey key, AddressAnswer answer, std::uint64_t now, CacheToken token)
        -> std::expected<void,CacheError> {
        if (!normalize(key)) return std::unexpected(CacheError::invalid_key);
        if (!valid_answer(answer,key.type)) return std::unexpected(CacheError::invalid_answer);
        auto const hash = key_hash(key);
        std::unique_lock lock(mutex_); now=ordered(now);
        if (initialized_ && now<now_) return std::unexpected(CacheError::time_reversed);
        if (token.generation!=generation_) return std::unexpected(CacheError::stale_generation);
        auto pending=pending_.find_query(token.query);
        if (!pending || !same(pending_.at(*pending).key,key)) return std::unexpected(CacheError::stale_query);
        if (!capacity_) return std::unexpected(CacheError::disabled);
        auto duration=std::uint64_t(*answer.ttl)*1000;
        if (duration>std::numeric_limits<std::uint64_t>::max()-now) return std::unexpected(CacheError::invalid_answer);
        if (duration && !detail::compact_answer_storage(answer)) return std::unexpected(CacheError::invalid_answer);
        if (auto result=advance(now); !result) return result;
        if (!refresh_current(pending_.at(*pending))) return std::unexpected(CacheError::stale_query);
        if (duration==0) {
            if (auto idx=entries_.find(hash,[&](Entry const& entry) { return same(entry.key,key); }))
                entries_.erase(*idx);
        } else {
            Entry replacement{key,std::move(answer),{},now+duration,token.query};
            if (!detail::compact_key_storage(replacement.key)) return std::unexpected(CacheError::invalid_key);
            auto deadline = evict_deadline(replacement.expires, false, stale_window_ms_);
            auto slot = entries_.upsert(hash, [&](Entry const& entry) { return same(entry.key,key); },
                std::move(replacement), [this,now](Entry const& entry) {
                    return now>=entry.expires && (entry.negative || now-entry.expires>=stale_window_ms_);
                });
            push_expiry(deadline, slot, token.query);
        }
        pending_.erase_key_if(hash,
            [&](std::uint64_t q, Pending const& item) { return q<=token.query && same(item.key,key); },
            [this](Pending const& item) { if (item.refresh_revision) --refresh_count_; });
        return {};
    }
    auto AddressCache::publish_negative(CacheKey key, NegativeKind kind, std::uint32_t ttl,
                                        std::uint64_t now, CacheToken token) -> std::expected<void,CacheError> {
        if (!normalize(key)) return std::unexpected(CacheError::invalid_key);
        auto const hash = key_hash(key);
        std::unique_lock lock(mutex_); now=ordered(now);
        if (initialized_ && now<now_) return std::unexpected(CacheError::time_reversed);
        if (token.generation!=generation_) return std::unexpected(CacheError::stale_generation);
        auto pending=pending_.find_query(token.query);
        if (!pending || !same(pending_.at(*pending).key,key)) return std::unexpected(CacheError::stale_query);
        if (!capacity_) return std::unexpected(CacheError::disabled);
        auto duration=std::uint64_t(ttl)*1000;
        if (duration>std::numeric_limits<std::uint64_t>::max()-now) return std::unexpected(CacheError::invalid_answer);
        if (auto result=advance(now); !result) return result;
        if (!refresh_current(pending_.at(*pending))) return std::unexpected(CacheError::stale_query);
        if (!duration) {
            if (auto idx=entries_.find(hash,[&](Entry const& entry) { return same(entry.key,key); }))
                entries_.erase(*idx);
        } else {
            Entry replacement{key,{},kind,now+duration,token.query};
            if (!detail::compact_key_storage(replacement.key)) return std::unexpected(CacheError::invalid_key);
            auto deadline = evict_deadline(replacement.expires, true, stale_window_ms_);
            auto slot = entries_.upsert(hash, [&](Entry const& entry) { return same(entry.key,key); },
                std::move(replacement), [this,now](Entry const& entry) {
                    return now>=entry.expires && (entry.negative || now-entry.expires>=stale_window_ms_);
                });
            push_expiry(deadline, slot, token.query);
        }
        pending_.erase_key_if(hash,
            [&](std::uint64_t q, Pending const& item) { return q<=token.query && same(item.key,key); },
            [this](Pending const& item) { if (item.refresh_revision) --refresh_count_; });
        return {};
    }
    auto AddressCache::invalidate(CacheKey key, std::uint64_t now, CacheToken token)
        -> std::expected<void,CacheError> {
        if (!normalize(key)) return std::unexpected(CacheError::invalid_key);
        auto const hash = key_hash(key);
        std::unique_lock lock(mutex_); now=ordered(now);
        if (initialized_ && now<now_) return std::unexpected(CacheError::time_reversed);
        if (token.generation!=generation_) return std::unexpected(CacheError::stale_generation);
        auto pending=pending_.find_query(token.query);
        if (!pending || !same(pending_.at(*pending).key,key)) return std::unexpected(CacheError::stale_query);
        if (auto result=advance(now); !result) return result;
        if (!refresh_current(pending_.at(*pending))) return std::unexpected(CacheError::stale_query);
        if (auto idx=entries_.find(hash,[&](Entry const& entry) { return same(entry.key,key); }))
            entries_.erase(*idx);
        pending_.erase_key_if(hash,
            [&](std::uint64_t q, Pending const& item) { return q<=token.query && same(item.key,key); },
            [this](Pending const& item) { if (item.refresh_revision) --refresh_count_; });
        return {};
    }
    auto AddressCache::clear(std::uint64_t now) -> std::expected<void,CacheError> {
        std::unique_lock lock(mutex_); now=ordered(now);
        if (initialized_ && now<now_) return std::unexpected(CacheError::time_reversed);
        if (generation_==std::numeric_limits<std::uint64_t>::max()) return std::unexpected(CacheError::generation_exhausted);
        now_=now; initialized_=true; ++generation_; visible_generation_.store(generation_,std::memory_order_release); next_query_=0; entries_.clear(); expiry_heap_.clear(); pending_.clear(); refresh_count_=0;
        return {};
    }
}
