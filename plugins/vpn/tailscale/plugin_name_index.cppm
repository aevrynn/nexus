export module plugin.tailscale.name_index;
import std;

export namespace tailscale {
    // Built once per immutable DNS snapshot. Keys include binary addresses
    // as well as normalized names. A slot holds an index into contiguous
    // entries, with no per-name node allocation or owning copy on lookup.
    template<class Value>
    class NameIndex {
        using Entry=std::pair<std::string,Value>;
        using Entries=std::vector<Entry>;
        using ConstIterator=typename Entries::const_iterator;
        using Iterator=typename Entries::iterator;
        using Index=std::uint32_t;
        static constexpr auto missing=std::numeric_limits<Index>::max();

        Entries entries_;
        std::vector<Index> slots_;

        auto slot(this NameIndex const& self,std::string_view name) noexcept -> std::size_t {
            auto mask=self.slots_.size()-1;
            auto i=std::hash<std::string_view>{}(name)&mask;
            while (self.slots_[i]!=missing && self.entries_[self.slots_[i]].first!=name)
                i=(i+1)&mask;
            return i;
        }
        auto position(this NameIndex& self,std::string const& name) -> std::pair<Iterator,bool> {
            if (self.entries_.size()*4>=self.slots_.size()*3) self.reserve(self.entries_.size()+1);
            auto& index=self.slots_[self.slot(name)];
            if (index!=missing) return {self.entries_.begin()+index,false};
            // Each control message is bounded to 4 MiB. Even a one-byte
            // entry fits the index range on every supported architecture.
            index=static_cast<Index>(self.entries_.size());
            self.entries_.emplace_back(name,Value{});
            return {std::prev(self.entries_.end()),true};
        }
    public:
        auto reserve(this NameIndex& self,std::size_t size) -> void {
            auto required=std::bit_ceil(std::max<std::size_t>(8,(size*4+2)/3));
            if (required<=self.slots_.size()) return;
            self.entries_.reserve(required*3/4);
            self.slots_.assign(required,missing);
            for (Index i=0;i<self.entries_.size();++i)
                self.slots_[self.slot(self.entries_[i].first)]=i;
        }
        auto begin(this NameIndex const& self) noexcept -> ConstIterator { return self.entries_.begin(); }
        auto end(this NameIndex const& self) noexcept -> ConstIterator { return self.entries_.end(); }
        auto size(this NameIndex const& self) noexcept -> std::size_t { return self.entries_.size(); }
        auto find(this NameIndex const& self,std::string_view key) noexcept -> ConstIterator {
            if (self.slots_.empty()) return self.end();
            auto i=self.slots_[self.slot(key)];
            return i==missing ? self.end() : self.begin()+i;
        }
        auto contains(this NameIndex const& self,std::string_view key) noexcept -> bool {
            return self.find(key)!=self.end();
        }
        auto insert_or_assign(this NameIndex& self,std::string const& name,Value&& value) -> std::pair<Iterator,bool> {
            auto result=self.position(name);
            result.first->second=std::move(value);
            return result;
        }
        auto try_emplace(this NameIndex& self,std::string const& name,Value const& value) -> std::pair<Iterator,bool> {
            auto result=self.position(name);
            if (result.second) result.first->second=value;
            return result;
        }
        auto operator[](this NameIndex& self,std::string const& name) -> Value& {
            return self.position(name).first->second;
        }
    };
}
