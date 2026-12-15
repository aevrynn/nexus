module state.fakeip_disk;
import std;
import crypto;
import utility;
import state.serde;
import state.snapshot;
import state.file;

namespace state {
    namespace {
        constexpr Magic magic{'N','X','F','P','0','1'};
        constexpr std::size_t max_record=4+8+2+253;

        auto identity(FakeIpMeta const& meta) noexcept -> Fingerprint {
            return fingerprint(meta.owner);
        }

        auto encode_row(Bytes& bytes, FakeIpRow const& row) -> void {
            append_le(bytes,row.address,4);
            append_le(bytes,row.view,8);
            append_le(bytes,row.domain.size(),2);
            bytes.append_range(std::as_bytes(std::span(row.domain)));
        }

        struct FakeIpRowView {
            std::uint32_t address;
            std::uint64_t view;
            std::string_view domain;
        };

        auto decode_row_view(Reader& input) -> std::optional<FakeIpRowView> {
            auto addr=static_cast<std::uint32_t>(input.number(4));
            auto view=input.number(8);
            auto text=input.take(input.number(2));
            if (text.empty() || input.invalid) return {};
            auto domain=std::string_view(reinterpret_cast<char const*>(text.data()),text.size());
            if (!valid_fakeip_name(domain)) return {};
            return FakeIpRowView{addr,view,domain};
        }

        auto decode_row(Reader& input) -> std::optional<FakeIpRow> {
            auto view=decode_row_view(input);
            if (!view) return {};
            return FakeIpRow{view->address,view->view,std::string(view->domain)};
        }

        auto is_excluded(std::span<std::pair<std::uint32_t,std::uint32_t> const> cidrs, std::uint32_t addr) noexcept -> bool {
            auto it=std::ranges::lower_bound(cidrs,addr,{},&std::pair<std::uint32_t,std::uint32_t>::second);
            return it!=cidrs.end() && it->first<=addr;
        }

        struct ReplayIndex {
            static constexpr std::uint32_t kEmpty=std::numeric_limits<std::uint32_t>::max();
            std::vector<std::uint32_t> slots_;
            std::size_t count_=0;
            std::array<std::uint8_t,16> hash_key_{};

            ReplayIndex() noexcept {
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
            ~ReplayIndex() { crypto::cleanse(hash_key_); }
            ReplayIndex(ReplayIndex const&)=delete;
            auto operator=(ReplayIndex const&) -> ReplayIndex& = delete;

            auto hash_key(std::uint64_t view, std::string_view domain) const noexcept -> std::size_t {
                utility::SipHash24 h(hash_key_);
                h.mix(view);
                h.mix_bytes(domain);
                return static_cast<std::size_t>(h.finish());
            }

            auto rehash(std::vector<FakeIpRow> const& rows, std::size_t new_cap) -> void {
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

            auto reserve(std::vector<FakeIpRow> const& rows, std::size_t expected) -> void {
                auto needed=std::bit_ceil(std::max<std::size_t>(64,(expected*10+6)/7));
                if (needed>slots_.size()) rehash(rows,needed);
            }

            auto try_insert(std::vector<FakeIpRow> const& rows, std::uint32_t idx) -> bool {
                if (slots_.empty() || (count_+1)*10>=slots_.size()*7)
                    rehash(rows,std::max<std::size_t>(64,slots_.size()*2));
                auto const& target=rows[idx];
                auto const mask=slots_.size()-1;
                auto slot=hash_key(target.view,target.domain)&mask;
                while (slots_[slot]!=kEmpty) {
                    auto const& existing=rows[slots_[slot]];
                    if (existing.view==target.view && existing.domain==target.domain) return false;
                    slot=(slot+1)&mask;
                }
                slots_[slot]=idx;
                ++count_;
                return true;
            }
        };

        auto checkpoint(FakeIpMeta const& meta, std::uint64_t pool_rows) -> SnapshotSpec {
            auto bounded=std::clamp<std::uint64_t>(pool_rows,65536,fakeip_max_pool_size);
            auto max_bytes=bounded*max_record+8ull;
            return {"fakeip.ckpt",".ckpt.next",
                {.magic=magic,.tier=Tier::lease,.max_payload=max_bytes,.fingerprint=identity(meta)}};
        }

        template<class RowAccessor>
        auto compact_fakeip_impl(InstanceLock const& directory, FakeIpMeta const& meta, NativeHandle wal,
                                 std::size_t count, RowAccessor&& get_row, std::uint64_t pool_capacity)
            -> std::expected<void,StateError> {
            std::size_t total=8;
            for (std::size_t i=0;i<count;++i) {
                auto const& row=get_row(i);
                total+=14+row.domain.size();
            }
            Bytes payload;
            payload.reserve(total);
            append_le(payload,count,8);
            for (std::size_t i=0;i<count;++i) encode_row(payload,get_row(i));
            auto result=commit_snapshot(directory,checkpoint(meta,std::max<std::uint64_t>(pool_capacity,count)),count,0,payload);
            if (!result) {
                if (result.error().stage!=Stage::revision) return std::unexpected(result.error());
            } else if (result->error) return std::unexpected(*result->error);
            return truncate_handle(wal,0,Stage::sync_stage);
        }
    }

    auto replay_fakeip(InstanceLock const& directory, FakeIpScope const& scope, FakeIpMeta const& meta,
                       NativeHandle wal, std::size_t wal_limit) -> std::expected<FakeIpReplay,StateError> {
        auto pool_cap=std::uint64_t(scope.alloc_last)-scope.alloc_first+1;
        auto cidr_cap=std::uint64_t(scope.last)-scope.first+1;
        auto effective_limit=wal_limit ? std::clamp(wal_limit,fakeip_wal_limit_override_min,fakeip_wal_limit_max)
                                       : fakeip_wal_threshold(cidr_cap);
        auto saved=load_snapshot(directory,checkpoint(meta,pool_cap));
        if (!saved) return std::unexpected(saved.error());
        FakeIpReplay result;
        ReplayIndex keys;
        result.rows.reserve(static_cast<std::size_t>(std::min<std::uint64_t>(pool_cap,4096)));
        auto add=[&](FakeIpRow row) {
            if (row.address<scope.alloc_first || row.address>scope.alloc_last ||
                (!result.rows.empty() && row.address<=result.rows.back().address) ||
                is_excluded(scope.exclude_cidrs,row.address) ||
                result.rows.size()>=std::numeric_limits<std::uint32_t>::max()) return false;
            auto idx=static_cast<std::uint32_t>(result.rows.size());
            result.rows.push_back(std::move(row));
            return keys.try_insert(result.rows,idx);
        };
        auto invalid=std::unexpected(StateError{Stage::format});
        if (*saved) {
            if ((**saved).payload.size()<8) return invalid;
            Reader input{(**saved).payload};
            auto count=input.number(8);
            if (!count || count>pool_cap || count!=(**saved).header.revision ||
                count>((**saved).payload.size()-8)/15 ||
                count>std::numeric_limits<std::uint32_t>::max()) return invalid;
            result.rows.reserve(static_cast<std::size_t>(count));
            keys.reserve(result.rows,static_cast<std::size_t>(count));
            for (std::uint64_t i=0;i<count;++i) {
                auto row=decode_row(input);
                if (!row || !add(std::move(*row))) return invalid;
            }
            if (!input.complete()) return invalid;
        }
        auto wal_sz=handle_size(wal,Stage::read);
        if (!wal_sz) return std::unexpected(wal_sz.error());
        std::uint64_t const max_wal=std::max<std::uint64_t>(effective_limit,fakeip_wal_limit_max)+
            std::uint64_t(fakeip_pending_cap)*(max_record+header_bytes)*2ull;
        if (*wal_sz>max_wal) return std::unexpected(StateError{Stage::capacity});
        auto spec=EnvelopeSpec{.magic=magic,.tier=Tier::lease,.max_payload=max_record,.fingerprint=identity(meta)};
        std::optional<std::uint64_t> previous;
        std::array<std::byte,max_record> rec_buf;
        for (std::uint64_t offset=0; *wal_sz>=header_bytes && offset<=*wal_sz-header_bytes;) {
            EncodedHeader prefix;
            auto got_h=read_handle_at(wal,offset,prefix,Stage::read);
            if (!got_h || *got_h!=prefix.size())
                return std::unexpected(got_h ? StateError{Stage::read,std::make_error_code(std::errc::io_error)} : got_h.error());
            auto header=decode_header(prefix,spec);
            if (!header) {
                bool const zero_tail = std::ranges::all_of(prefix, [](std::byte b) noexcept { return b == std::byte{0}; });
                if (offset > 0 || *saved || zero_tail) break;
                return std::unexpected(header.error());
            }
            offset+=header_bytes;
            if (header->payload_bytes>*wal_sz-offset) break;
            auto payload=std::span(rec_buf).first(static_cast<std::size_t>(header->payload_bytes));
            auto got_p=read_handle_at(wal,offset,payload,Stage::read);
            if (!got_p || *got_p!=payload.size())
                return std::unexpected(got_p ? StateError{Stage::read,std::make_error_code(std::errc::io_error)} : got_p.error());
            auto verified=verify_payload(prefix,*header,payload,spec.fingerprint);
            if (!verified) {
                if (offset > header_bytes || *saved) break;
                return std::unexpected(verified.error());
            }
            Reader input{payload};
            auto row=decode_row_view(input);
            auto sequence=header->revision;
            if (!row || !input.complete() || header->clear_epoch || !sequence ||
                (previous && sequence!=*previous+1)) return invalid;
            if (sequence<=result.rows.size()) {
                auto const& old=result.rows[sequence-1];
                if (old.address!=row->address || old.view!=row->view || old.domain!=row->domain) return invalid;
            } else if (sequence!=result.rows.size()+1 ||
                       !add(FakeIpRow{row->address,row->view,std::string(row->domain)})) return invalid;
            previous=sequence;
            offset+=payload.size();
            result.wal_bytes+=header_bytes+payload.size();
        }
        if (*saved && result.rows.size()==(**saved).header.revision && result.wal_bytes>0) {
            if (auto trunc=truncate_handle(wal,0,Stage::sync_stage); !trunc) return std::unexpected(trunc.error());
            result.wal_bytes=0;
        } else if (result.wal_bytes<*wal_sz) {
            if (auto trunc=truncate_handle(wal,result.wal_bytes,Stage::sync_stage); !trunc)
                return std::unexpected(trunc.error());
        }
        return result;
    }

    auto append_fakeip(NativeHandle wal, FakeIpMeta const& meta, std::uint64_t sequence, FakeIpRow const& row)
        -> std::expected<std::size_t,StateError> {
        if (row.domain.size() > 255) return std::unexpected(StateError{Stage::capacity});
        std::array<std::byte, 14 + 255> payload_buf{};
        auto put_le = [](std::byte* dst, std::uint64_t v, std::size_t n) noexcept {
            for (std::size_t i = 0; i < n; ++i) dst[i] = static_cast<std::byte>((v >> (i * 8u)) & 0xffu);
        };
        put_le(payload_buf.data(), row.address, 4);
        put_le(payload_buf.data() + 4, row.view, 8);
        put_le(payload_buf.data() + 12, row.domain.size(), 2);
        std::memcpy(payload_buf.data() + 14, row.domain.data(), row.domain.size());
        auto const payload = std::span<std::byte const>(payload_buf.data(), 14 + row.domain.size());
        auto prefix=encode_header({magic,current_schema_version,Tier::lease,0,static_cast<std::uint64_t>(payload.size()),sequence,0},
                                  payload,identity(meta));
        if (!prefix) return std::unexpected(prefix.error());
        std::array<std::byte, 512> record_buf{};
        auto const total = prefix->size() + payload.size();
        if (total <= record_buf.size()) {
            std::memcpy(record_buf.data(), prefix->data(), prefix->size());
            std::memcpy(record_buf.data() + prefix->size(), payload.data(), payload.size());
            if (auto w=write_handle_all(wal,std::span<std::byte const>(record_buf.data(),total),Stage::write); !w)
                return std::unexpected(w.error());
            return total;
        }
        Bytes record;
        record.reserve(total);
        record.append_range(*prefix);
        record.append_range(payload);
        if (auto w=write_handle_all(wal,record,Stage::write); !w) return std::unexpected(w.error());
        return record.size();
    }

    auto compact_fakeip(InstanceLock const& directory, FakeIpMeta const& meta, NativeHandle wal,
                        std::span<FakeIpRow const> rows, std::uint64_t pool_capacity) -> std::expected<void,StateError> {
        return compact_fakeip_impl(directory,meta,wal,rows.size(),
            [&](std::size_t i) -> FakeIpRow const& { return rows[i]; },pool_capacity);
    }

    auto compact_fakeip(InstanceLock const& directory, FakeIpMeta const& meta, NativeHandle wal,
                        std::span<FakeIpRow const* const> rows, std::uint64_t pool_capacity) -> std::expected<void,StateError> {
        return compact_fakeip_impl(directory,meta,wal,rows.size(),
            [&](std::size_t i) -> FakeIpRow const& { return *rows[i]; },pool_capacity);
    }
}
