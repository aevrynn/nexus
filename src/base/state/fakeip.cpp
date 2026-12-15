module state.fakeip;
import std;
import crypto;
import functional;
import utility;
import state.fakeip_disk;
import state.lock;
import state.file;

namespace state {
    auto FakeIpStore::StableRowStore::size() const noexcept -> std::size_t { return size_; }
    auto FakeIpStore::StableRowStore::operator[](std::size_t idx) const noexcept -> FakeIpRow const& {
        return (*chunks_[idx/kChunk])[idx%kChunk];
    }
    auto FakeIpStore::StableRowStore::ptr(std::size_t idx) const noexcept -> FakeIpRow const* {
        return &(*chunks_[idx/kChunk])[idx%kChunk];
    }
    auto FakeIpStore::StableRowStore::reserve(std::size_t n) -> void { chunks_.reserve((n+kChunk-1)/kChunk); }
    auto FakeIpStore::StableRowStore::push_back(FakeIpRow&& row) -> std::uint32_t {
        if (size_>=std::numeric_limits<std::uint32_t>::max()) throw std::bad_alloc{};
        auto pos=size_%kChunk;
        if (pos==0) {
            auto block=std::make_unique<std::array<FakeIpRow,kChunk>>();
            if (chunks_.size()==chunks_.capacity())
                chunks_.reserve(std::max<std::size_t>(16,chunks_.capacity()*2));
            chunks_.push_back(std::move(block));
        }
        (*chunks_[size_/kChunk])[pos]=std::move(row);
        return static_cast<std::uint32_t>(size_++);
    }
    auto FakeIpStore::StableRowStore::pop_to(std::size_t new_size) noexcept -> void {
        while (size_>new_size) {
            --size_;
            (*chunks_[size_/kChunk])[size_%kChunk]={};
        }
        auto need_chunks=(size_+kChunk-1)/kChunk;
        while (chunks_.size()>need_chunks) chunks_.pop_back();
    }

    FakeIpStore::ForwardIndex::ForwardIndex() noexcept {
        if (!crypto::random_bytes(hash_key_)) {
            auto mix64=[](std::uint64_t x) noexcept {
                x=(x^(x>>30))*0xbf58476d1ce4e5b9ull;
                x=(x^(x>>27))*0x94d049bb133111ebull;
                return x^(x>>31);
            };
            auto t=static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
            std::uint64_t k[2]{mix64(t^reinterpret_cast<std::uintptr_t>(this)),mix64(t^0x9e3779b97f4a7c15ull)};
            std::memcpy(hash_key_.data(),k,16);
        }
    }
    FakeIpStore::ForwardIndex::~ForwardIndex() { crypto::cleanse(hash_key_); }

    auto FakeIpStore::ForwardIndex::hash_key(std::uint64_t view, std::string_view domain) const noexcept -> std::size_t {
        utility::SipHash24 h(hash_key_);
        h.mix(view);
        h.mix_bytes(domain);
        return static_cast<std::size_t>(h.finish());
    }

    auto FakeIpStore::ForwardIndex::find(StableRowStore const& rows, std::uint64_t view, std::string_view domain) const noexcept
        -> std::optional<std::uint32_t> {
        if (slots_.empty()) return std::nullopt;
        auto const mask=slots_.size()-1;
        auto slot=hash_key(view,domain)&mask;
        for (;;) {
            auto idx=slots_[slot];
            if (idx==kEmpty) return std::nullopt;
            auto const& r=rows[idx];
            if (r.view==view && r.domain==domain) return idx;
            slot=(slot+1)&mask;
        }
    }

    auto FakeIpStore::ForwardIndex::rehash(StableRowStore const& rows, std::size_t new_cap) -> void {
        std::vector<std::uint32_t> next(new_cap,kEmpty);
        auto const mask=new_cap-1;
        for (auto idx:slots_) {
            if (idx==kEmpty) continue;
            auto const& r=rows[idx];
            auto slot=hash_key(r.view,r.domain)&mask;
            while (next[slot]!=kEmpty) slot=(slot+1)&mask;
            next[slot]=idx;
        }
        slots_.swap(next);
    }

    auto FakeIpStore::ForwardIndex::reserve(StableRowStore const& rows, std::size_t expected) -> void {
        if (!expected) return;
        auto needed=std::bit_ceil(std::max<std::size_t>(64,(expected*10+6)/7));
        if (needed>slots_.size()) rehash(rows,needed);
    }

    auto FakeIpStore::ForwardIndex::insert(StableRowStore const& rows, std::uint32_t idx) -> void {
        if (slots_.empty() || (count_+1)*10>=slots_.size()*7)
            rehash(rows,std::max<std::size_t>(64,slots_.size()*2));
        auto const& r=rows[idx];
        auto const mask=slots_.size()-1;
        auto slot=hash_key(r.view,r.domain)&mask;
        while (slots_[slot]!=kEmpty) {
            if (slots_[slot]==idx) return;
            slot=(slot+1)&mask;
        }
        slots_[slot]=idx;
        ++count_;
    }

    auto FakeIpStore::ForwardIndex::erase_index(StableRowStore const& rows, std::uint32_t idx) noexcept -> void {
        if (slots_.empty()) return;
        auto const& r=rows[idx];
        auto const mask=slots_.size()-1;
        auto slot=hash_key(r.view,r.domain)&mask;
        while (slots_[slot]!=kEmpty && slots_[slot]!=idx) slot=(slot+1)&mask;
        if (slots_[slot]==kEmpty) return;
        auto hole=slot;
        for (;;) {
            slot=(slot+1)&mask;
            auto moved=slots_[slot];
            if (moved==kEmpty) { slots_[hole]=kEmpty; --count_; return; }
            auto const& mr=rows[moved];
            auto home=hash_key(mr.view,mr.domain)&mask;
            if (((hole-home)&mask)<((slot-home)&mask)) {
                slots_[hole]=moved;
                hole=slot;
            }
        }
    }

    FakeIpStore::FakeIpStore(InstanceLock locked, FakeIpScope spec, FakeIpMeta header, CrashMode crash, File file,
                             FakeIpReplay replay, std::size_t wal_threshold)
        : directory_(std::move(locked)),scope_(std::move(spec)),meta_(header),wal_identity_(header),mode_(crash),
          wal_(std::move(file)),wal_bytes_(replay.wal_bytes),
          wal_limit_(wal_threshold),pool_capacity_(std::uint64_t(scope_.alloc_last)-scope_.alloc_first+1),
          cursor_(meta_.reserved) {
        if (!replay.rows.empty()) {
            rows_.reserve(replay.rows.size());
            forward_.reserve(rows_,replay.rows.size());
            for (auto& row:replay.rows) {
                auto idx=rows_.push_back(std::move(row));
                forward_.insert(rows_,idx);
            }
            persisted_count_=rows_.size();
            cursor_=std::max(cursor_,std::uint64_t(rows_[persisted_count_-1].address)-scope_.alloc_first+1);
        }
        batch_ptrs_.reserve(128);
    }

    FakeIpStore::~FakeIpStore() { stop_worker(); }

    auto FakeIpStore::stop_worker() noexcept -> std::optional<StateError> {
        std::thread to_join;
        {
            std::lock_guard lock(mutex_);
            stopping_=true;
            to_join=std::move(worker_);
        }
        changed_.notify_all();
        flushed_.notify_all();
        if (to_join.joinable()) to_join.join();
        std::lock_guard lock(mutex_);
        if (mode_==CrashMode::per_mapping && last_error_ && persisted_count_>0 && wal_bytes_>=wal_limit_) {
            if (auto err=compact_locked()) last_error_=*err;
            else last_error_.reset();
        }
        return last_error_;
    }

    auto FakeIpStore::append_and_sync_batch(std::size_t base_seq, std::span<FakeIpRow const* const> ptrs,
        std::size_t pre_wal_bytes, bool& synced) -> std::expected<std::size_t,StateError> {
        synced=false;
        struct WalRollback {
            NativeHandle wal;
            std::size_t pre_wal_bytes;
            bool committed=false;
            ~WalRollback() {
                if (!committed) (void)truncate_handle(wal,pre_wal_bytes,Stage::sync_stage);
            }
        } guard{wal_.get(),pre_wal_bytes};
        std::size_t appended=0;
        for (std::size_t i=0;i<ptrs.size();++i) {
            auto result=append_fakeip(wal_.get(),wal_identity_,base_seq+i+1,*ptrs[i]);
            if (!result) return std::unexpected(result.error());
            appended+=*result;
        }
        if (auto ok=sync_handle(wal_.get(),Stage::sync_stage); !ok) return std::unexpected(ok.error());
        guard.committed=true;
        synced=true;
        return appended;
    }

    auto FakeIpStore::compact_locked() noexcept -> std::optional<StateError> {
        try {
            all_ptrs_.clear();
            all_ptrs_.reserve(persisted_count_);
            for (std::size_t i=0;i<persisted_count_;++i) all_ptrs_.push_back(rows_.ptr(i));
            auto compacted=compact_fakeip(directory_,wal_identity_,wal_.get(),all_ptrs_,pool_capacity_);
            all_ptrs_.clear(); all_ptrs_.shrink_to_fit();
            if (!compacted) return compacted.error();
            wal_bytes_=0;
            return std::nullopt;
        } catch (std::bad_alloc const&) {
            all_ptrs_.clear(); all_ptrs_.shrink_to_fit();
            return StateError{Stage::capacity};
        }
    }

    auto FakeIpStore::drive() -> void {
        std::unique_lock lock(mutex_);
        struct ExitGuard {
            FakeIpStore& self; std::unique_lock<std::mutex>& lk;
            ~ExitGuard() {
                if (!lk.owns_lock()) lk.lock();
                self.flushing_=false; self.worker_running_=false; self.flushed_.notify_all();
            }
        } on_exit{*this,lock};
        auto run_compact=[&]() -> std::optional<StateError> {
            try {
                all_ptrs_.clear(); all_ptrs_.reserve(persisted_count_);
                for (std::size_t i=0;i<persisted_count_;++i) all_ptrs_.push_back(rows_.ptr(i));
            } catch (std::bad_alloc const&) { return StateError{Stage::capacity}; }
            lock.unlock();
            auto compacted=std::expected<void,StateError>(std::unexpected(StateError{Stage::capacity}));
            try { compacted=compact_fakeip(directory_,wal_identity_,wal_.get(),all_ptrs_,pool_capacity_); }
            catch (std::bad_alloc const&) {}
            lock.lock();
            if (!compacted) return compacted.error();
            wal_bytes_=0;
            return std::nullopt;
        };
        constexpr std::uint32_t kMinBackoffMs=250, kMaxBackoffMs=1000;
        std::uint32_t retry_backoff_ms=0;
        bool stop_retried=false;
        for (;;) {
            auto needs_compact=[&] { return persisted_count_>0 && wal_bytes_>=wal_limit_; };
            if (pending_count_==0 && !(last_error_ && needs_compact())) {
                changed_.wait(lock,[&]{return stopping_ || flush_requested_ || pending_count_>0;});
            }
            if (pending_count_==0 && !(last_error_ && needs_compact())) {
                flush_requested_=false; flushing_=false; flushed_.notify_all();
                if (stopping_) return;
                continue;
            }
            if (stopping_ && stop_retried) {
                flush_requested_=false; flushing_=false; flushed_.notify_all();
                return;
            }
            if (retry_backoff_ms>0) {
                if (!stopping_ && !flush_requested_) {
                    changed_.wait_for(lock,std::chrono::milliseconds(retry_backoff_ms),
                        [&]{return stopping_ || flush_requested_;});
                }
                if (stopping_ && stop_retried) return;
            } else if (pending_count_>0) {
                changed_.wait_for(lock,std::chrono::milliseconds(250),
                    [&]{return stopping_ || flush_requested_ || flush_waiters_>0 || pending_count_>=64;});
            }
            bool const attempting_stop=stopping_;
            flush_requested_=false;
            flushing_=true;
            std::optional<StateError> error;
            if (needs_compact()) error=run_compact();
            bool batch_synced=false;
            if (!error && pending_count_>0) {
                auto const batch_start=persisted_count_;
                auto const batch_len=pending_count_;
                bool prepared=false;
                try {
                    batch_ptrs_.clear(); batch_ptrs_.reserve(batch_len);
                    for (std::size_t i=0;i<batch_len;++i) batch_ptrs_.push_back(rows_.ptr(batch_start+i));
                    prepared=true;
                } catch (std::bad_alloc const&) {
                    error=StateError{Stage::capacity};
                }
                if (prepared) {
                    auto const pre_wal=wal_bytes_;
                    std::size_t appended=0;
                    flushing_count_=batch_len; pending_count_=0; lock.unlock();
                    try {
                        auto r=append_and_sync_batch(batch_start,batch_ptrs_,pre_wal,batch_synced);
                        if (!r) error=r.error();
                        else appended=*r;
                    } catch (std::bad_alloc const&) { error=StateError{Stage::capacity}; }
                    lock.lock();
                    if (batch_synced) {
                        wal_bytes_+=appended;
                        persisted_count_+=flushing_count_;
                        flushing_count_=0;
                    } else {
                        pending_count_+=flushing_count_;
                        flushing_count_=0;
                    }
                    if (batch_synced && !error && wal_bytes_>=wal_limit_) error=run_compact();
                }
            }
            flushing_=false;
            ++flush_epoch_;
            if (error) {
                last_error_=*error;
                retry_backoff_ms=retry_backoff_ms ? std::min(kMaxBackoffMs,retry_backoff_ms*2u) : kMinBackoffMs;
                if (attempting_stop) stop_retried=true;
            } else {
                last_error_.reset();
                retry_backoff_ms=0;
            }
            batch_ptrs_.clear(); all_ptrs_.clear(); all_ptrs_.shrink_to_fit();
            flushed_.notify_all();
            if (stopping_ && pending_count_==0 && (!error || stop_retried)) return;
        }
    }

    auto FakeIpStore::wal_limit() const noexcept -> std::size_t { return wal_limit_; }

    auto FakeIpStore::open(std::filesystem::path const& root, FakeIpScope scope, CrashMode mode,
                           std::optional<std::size_t> wal_limit)
        -> std::expected<std::unique_ptr<FakeIpStore>,StateError> {
        if (scope.first>scope.alloc_first || scope.alloc_first>scope.alloc_last || scope.alloc_last>scope.last ||
            std::uint64_t(scope.last)-scope.first>=fakeip_max_pool_size || scope.exclude_cidrs.size()>256)
            return std::unexpected(StateError{Stage::validate});
        std::ranges::sort(scope.exclude_cidrs);
        for (std::size_t i=0;i<scope.exclude_cidrs.size();++i) {
            auto [first,last]=scope.exclude_cidrs[i];
            if (first<scope.first || last>scope.last || first>last || (i && scope.exclude_cidrs[i-1].second>=first))
                return std::unexpected(StateError{Stage::validate});
        }
        auto cidr_cap=std::uint64_t(scope.last)-scope.first+1;
        auto effective_wal_limit=fakeip_wal_threshold(cidr_cap,wal_limit);
        auto lock=InstanceLock::open_child(root,"fakeip");
        if (!lock) return std::unexpected(lock.error());
        auto meta=fakeip_meta(*lock,scope);
        if (!meta) return std::unexpected(meta.error());
        auto wal=open_dir_append(lock->directory(),"fakeip.wal",Stage::open);
        if (!wal) return std::unexpected(wal.error());
        auto replay=replay_fakeip(*lock,scope,*meta,wal->get(),effective_wal_limit);
        if (!replay) return std::unexpected(replay.error());

        return std::unique_ptr<FakeIpStore>(new FakeIpStore(
            std::move(*lock),std::move(scope),*meta,mode,std::move(*wal),std::move(*replay),effective_wal_limit));
    }

    auto FakeIpStore::visit_recovered(functional::function_ref<bool(FakeIpRow const&)> visit) const -> bool {
        std::lock_guard lock(mutex_);
        if (started_) return false;
        for (std::size_t i=0;i<persisted_count_;++i)
            if (!visit(rows_[i])) return false;
        return true;
    }

    auto FakeIpStore::assign(std::string_view canonical, std::uint64_t view)
        -> std::expected<std::uint32_t,StateError> {
        std::lock_guard lock(mutex_);
        if (stopping_) return std::unexpected(StateError{Stage::worker});
        started_=true;
        if (!valid_fakeip_name(canonical)) return std::unexpected(StateError{Stage::validate});
        if (auto existing=forward_.find(rows_,view,canonical))
            return rows_[*existing].address;
        auto capacity=std::uint64_t(scope_.alloc_last)-scope_.alloc_first+1;
        if (cursor_<capacity) {
            auto address=static_cast<std::uint32_t>(scope_.alloc_first+cursor_);
            auto it=std::ranges::lower_bound(scope_.exclude_cidrs,address,{},&std::pair<std::uint32_t,std::uint32_t>::second);
            while (it!=scope_.exclude_cidrs.end() && cursor_<capacity) {
                auto cur_addr=scope_.alloc_first+cursor_;
                if (cur_addr<it->first) break;
                cursor_=std::uint64_t(it->second)-scope_.alloc_first+1;
                ++it;
            }
        }
        if (cursor_>=capacity || flushing_count_+pending_count_>=fakeip_pending_cap)
            return std::unexpected(StateError{Stage::capacity});
        if (mode_==CrashMode::range_reserve && cursor_>=meta_.reserved) {
            auto previous_meta=meta_;
            meta_.reserved=std::min(capacity,cursor_+fakeip_range);
            ++meta_.generation;
            auto reserved=save_fakeip_meta(directory_,scope_,meta_);
            if (!reserved) {
                if (reserved.error().replaced) meta_.reserved=previous_meta.reserved;
                else meta_=previous_meta;
                last_error_=reserved.error();
                return std::unexpected(reserved.error());
            }
            if (pending_count_==0 && flushing_count_==0 && !(persisted_count_>0 && wal_bytes_>=wal_limit_))
                last_error_.reset();
        }
        auto address=static_cast<std::uint32_t>(scope_.alloc_first+cursor_);
        std::uint32_t row_idx=0;
        try {
            row_idx=rows_.push_back(FakeIpRow{address,view,std::string(canonical)});
            forward_.insert(rows_,row_idx);
        } catch (std::bad_alloc const&) {
            if (rows_.size()>persisted_count_+flushing_count_+pending_count_)
                rows_.pop_to(persisted_count_+flushing_count_+pending_count_);
            return std::unexpected(StateError{Stage::capacity});
        }
        if (mode_==CrashMode::per_mapping) {
            bool synced=false;
            std::optional<StateError> err;
            if (persisted_count_>0 && wal_bytes_>=wal_limit_) err=compact_locked();
            if (err) {
                last_error_=*err;
                forward_.erase_index(rows_,row_idx);
                rows_.pop_to(row_idx);
                return std::unexpected(*err);
            }
            try {
                FakeIpRow const* ptr=rows_.ptr(row_idx);
                auto saved=append_and_sync_batch(persisted_count_,std::span(&ptr,1),wal_bytes_,synced);
                if (!synced) err=saved ? StateError{Stage::sync_stage} : saved.error();
                else if (saved) wal_bytes_+=*saved;
            } catch (std::bad_alloc const&) {
                err=StateError{Stage::capacity};
            }
            if (!synced) {
                last_error_=*err;
                forward_.erase_index(rows_,row_idx);
                rows_.pop_to(row_idx);
                return std::unexpected(*err);
            }
            ++persisted_count_;
            ++cursor_;
            if (wal_bytes_>=wal_limit_) {
                if (auto cerr=compact_locked()) last_error_=*cerr;
                else last_error_.reset();
            } else {
                last_error_.reset();
            }
            return address;
        } else {
            if (!worker_running_) {
                worker_running_=true;
                try {worker_=std::thread([this]{drive();});}
                catch (std::system_error const& error) {
                    worker_running_=false;
                    forward_.erase_index(rows_,row_idx);
                    rows_.pop_to(row_idx);
                    return std::unexpected(StateError{Stage::worker,error.code()});
                }
            }
            ++pending_count_;
            changed_.notify_one();
        }
        ++cursor_;
        return address;
    }

    auto FakeIpStore::flush() -> std::expected<void,StateError> {
        std::unique_lock lock(mutex_);
        if (mode_==CrashMode::per_mapping) {
            if (persisted_count_>0 && wal_bytes_>=wal_limit_) {
                if (auto err=compact_locked()) { last_error_=*err; return std::unexpected(*err); }
                last_error_.reset();
            }
            if (last_error_) return std::unexpected(*last_error_);
            return {};
        }
        auto const needs_compact=persisted_count_>0 && wal_bytes_>=wal_limit_;
        if (stopping_ || !worker_running_ || (pending_count_==0 && !flushing_ && !(last_error_ && needs_compact))) {
            if (last_error_) return std::unexpected(*last_error_);
            return {};
        }
        auto const start_epoch=flush_epoch_;
        ++flush_waiters_;
        struct WaiterGuard { std::size_t& waiters; ~WaiterGuard() { --waiters; } } waiter_guard{flush_waiters_};
        flush_requested_=true;
        changed_.notify_one();
        flushed_.wait(lock,[&]{
            if (!worker_running_) return true;
            if (!flushing_ && pending_count_==0 && !last_error_) return true;
            return flush_epoch_!=start_epoch && !flushing_ && last_error_.has_value();
        });
        if (last_error_) return std::unexpected(*last_error_);
        return {};
    }

    auto FakeIpStore::stop() -> std::expected<void,StateError> {
        if (auto err=stop_worker()) return std::unexpected(*err);
        return {};
    }
}
