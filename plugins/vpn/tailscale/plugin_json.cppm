export module plugin.tailscale.json;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;

export namespace tailscale::json {
    struct Raw {std::string_view str;};
    inline constexpr std::size_t control_field_limit=64;
    using Fields=inplace_vector<std::pair<std::string_view,Raw>,control_field_limit+1>;
    using Items=inplace_vector<Raw,64>;

    inline auto trim(std::string_view text) noexcept -> std::string_view {
        auto space=[](char c){return c==' ' || c=='\r' || c=='\n' || c=='\t';};
        while (!text.empty() && space(text.front())) text.remove_prefix(1);
        while (!text.empty() && space(text.back())) text.remove_suffix(1);
        return text;
    }
    inline auto view(JsonText token) noexcept -> std::string_view {
        return token.size ? std::string_view(token.data,token.size) : std::string_view{};
    }
    // Read large ACL arrays in batches. The storage contains only views
    // of the current control frame. Callers own any values that survive it.
    class Cursor {
        JsonCursor state_;
    public:
        explicit Cursor(std::string_view input) : state_{{input.data(),input.size()},0} {}
        auto more() const noexcept -> bool { return !state_.started || state_.input.size; }
        auto next(std::span<JsonMember> fields,std::span<JsonText> items,std::size_t& n) -> bool {

            auto limit=fields.empty() ? items.size() : fields.size();
            return !::tailscale::wire::json_next(&state_,fields.empty() ? nullptr : fields.data(),
                items.empty() ? nullptr : items.data(),limit,&n) && n<=limit;
        }
    };
    auto read_fields(Fields& fields,std::string_view input) -> bool {
        Cursor cursor(input);
        std::array<JsonMember,Fields::capacity()> tokens;
        std::size_t n=0;
        if (!cursor.next(tokens,{},n) || cursor.more()) return false;
        fields.clear();
        for (std::size_t i=0;i<n;++i)
            fields.emplace_back(view(tokens[i].key),Raw{view(tokens[i].value)});
        return true;
    }
    inline auto read(Fields& fields,std::string_view input) -> bool {
        return read_fields(fields,input) && fields.size()<=control_field_limit;
    }
    auto read_items(Items& items,std::string_view input,std::size_t limit) -> bool {
        Cursor cursor(input);
        std::array<JsonText,Items::capacity()> tokens;
        std::size_t n=0;
        if (!cursor.next({},tokens,n) || cursor.more() || n>limit) return false;
        items.clear();
        for (std::size_t i=0;i<n;++i) items.push_back({view(tokens[i])});
        return true;
    }
    auto read(std::vector<Raw>& items,std::string_view input) -> bool {
        Cursor cursor(input);
        std::array<JsonText,64> tokens;
        items.clear();
        while (cursor.more()) {
            std::size_t n=0;
            if (!cursor.next({},tokens,n)) return false;
            for (std::size_t i=0;i<n;++i) items.push_back({view(tokens[i])});
        }
        return true;
    }
    // Scalar tokens have already passed the module's JSON syntax checks.
    inline auto read(std::string_view& out,std::string_view value) noexcept -> bool {
        if (value.size()<2 || value.front()!='"' || value.back()!='"') return false;
        out=value.substr(1,value.size()-2);
        return true;
    }
    auto decode(std::string& out,std::string_view value) -> bool {
        if (value.empty()) { out.clear(); return true; }
        if (!value.contains('\\')) { out.assign(value); return true; }

        std::size_t written=0;
        out.resize_and_overwrite(value.size(),[&](char* bytes,std::size_t n) noexcept {
            written=::tailscale::wire::json_decode({value.data(),value.size()},bytes,n);
            return written<=n ? written : 0u;
        });
        return written==out.size();
    }
    inline auto read(std::string& out,std::string_view value) -> bool {
        std::string_view raw;
        return read(raw,value) && decode(out,raw);
    }
    inline auto read(bool& out,std::string_view value) noexcept -> bool {
        if (value=="true") {out=true;return true;}
        if (value=="false") {out=false;return true;}
        return false;
    }
    template<class T> requires std::is_arithmetic_v<T>
    auto read(T& out,std::string_view value) noexcept -> bool {
        if (value.empty()) return false;
        auto end=value.data()+value.size();
        auto result=std::from_chars(value.data(),end,out);
        return result.ec==std::errc{} && result.ptr==end;
    }
    inline auto empty_array(std::string_view input) noexcept -> bool {
        auto text=trim(input);
        return text.size()>=2 && text.front()=='[' && text.back()==']' && trim(text.substr(1,text.size()-2)).empty();
    }

    auto bind_fields(std::span<std::pair<std::string_view,Raw> const> fields,
                     std::span<std::string_view const> keys,std::span<Raw* const> members) -> bool {
        for (auto const& [key,raw]:fields) {
            auto it=std::ranges::find(keys,key);
            if (it==keys.end()) return false;
            *members[it-keys.begin()]=raw;
        }
        return true;
    }
    template<class T>
    auto bind(T& value,std::span<std::pair<std::string_view,Raw> const> fields) -> bool {
        return bind_fields(fields,T::names,value.members());
    }
}
