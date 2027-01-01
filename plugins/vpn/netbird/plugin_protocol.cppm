module;
#include <nexus/protocol_mesh.h>
export module plugin.netbird.protocol;
import std;
import plugin.sdk.bytes;

export namespace netbird {
    using Bytes=std::span<std::uint8_t const>;
    using Buffer=std::vector<std::uint8_t>;
    using Key=std::array<std::uint8_t,32>;
    namespace protobuf {
        struct Field {
            std::uint32_t number;
            std::uint8_t wire;
            std::uint64_t integer{};
            Bytes data{};
        };
        class Reader {
            Bytes input_;
            std::size_t count_=0;
            bool valid_=true;

            auto varint() noexcept -> std::optional<std::uint64_t> {
                std::uint64_t value=0;
                for (unsigned shift=0;shift<=63 && !input_.empty();shift+=7) {
                    auto byte=input_.front();
                    input_=input_.subspan(1);
                    if (shift==63 && byte>1) return {};
                    value|=std::uint64_t(byte&0x7f)<<shift;
                    if (!(byte&0x80)) return value;
                }
                return {};
            }
            auto fail() noexcept -> std::optional<Field> {
                valid_=false;
                return {};
            }
        public:
            explicit Reader(Bytes input) noexcept : input_(input) {}
            auto next() noexcept -> std::optional<Field> {
                if (!valid_ || input_.empty()) return {};
                auto tag=varint();
                if (!tag || (*tag>>3)==0 || (*tag>>3)>0x1fffffff || ++count_>65536) return fail();
                Field out{static_cast<std::uint32_t>(*tag>>3),static_cast<std::uint8_t>(*tag&7)};
                std::size_t size;
                switch (out.wire) {
                    case 0: {
                        auto value=varint();
                        if (!value) return fail();
                        out.integer=*value;
                        return out;
                    }
                    case 1: size=8; break;
                    case 2: {
                        auto value=varint();
                        if (!value || *value>input_.size()) return fail();
                        size=static_cast<std::size_t>(*value);
                        break;
                    }
                    case 5: size=4; break;
                    default: return fail();
                }
                if (size>input_.size()) return fail();
                out.data=input_.first(size);
                input_=input_.subspan(size);
                return out;
            }
            auto complete() const noexcept -> bool { return valid_ && input_.empty(); }
        };
        inline auto append_varint(Buffer& out,std::uint64_t value) -> void {
            while (value>=128) {
                out.push_back(static_cast<std::uint8_t>(value)|0x80);
                value>>=7;
            }
            out.push_back(static_cast<std::uint8_t>(value));
        }
        inline auto append(Buffer& out,std::uint32_t number,std::uint64_t value) -> void {
            append_varint(out,std::uint64_t(number)<<3);
            append_varint(out,value);
        }
        inline auto append(Buffer& out,std::uint32_t number,Bytes data) -> void {
            append_varint(out,(std::uint64_t(number)<<3)|2);
            append_varint(out,data.size());
            out.insert(out.end(),data.begin(),data.end());
        }
        inline auto append(Buffer& out,std::uint32_t number,std::string_view text) -> void {
            append(out,number,{reinterpret_cast<std::uint8_t const*>(text.data()),text.size()});
        }
        inline auto fields(Bytes bytes,auto&& receive) -> bool {
            Reader cursor(bytes);
            while (auto entry=cursor.next())
                if (!receive(*entry)) return false;
            return cursor.complete();
        }
        inline auto text(Bytes data) noexcept -> std::string_view {
            return data.empty() ? std::string_view{} :
                std::string_view(reinterpret_cast<char const*>(data.data()),data.size());
        }
    }


    inline constexpr auto text(std::string_view value) noexcept -> nx_option_text { return {value.data(),value.size()}; }
    inline auto view(nx_option_text value) noexcept -> std::string_view {
        return value.size && value.data ? std::string_view(value.data,value.size) : std::string_view{};
    }
    inline auto bytes(std::string_view value) noexcept -> Bytes {
        return {reinterpret_cast<std::uint8_t const*>(value.data()),value.size()};
    }
    inline auto key_view(Bytes data) noexcept -> nx_key_view { return {data.data(),data.size()}; }
    inline auto parse_key(std::string_view name) noexcept -> std::optional<Key> {
        Key key;
        if (!nexus::bytes::decode_base64_exact(name,key) || key==Key{}) return {};
        return key;
    }
    inline auto match_domain(std::string_view name,std::string_view domain) noexcept -> bool {
        return name==domain || (name.size()>domain.size() && name.ends_with(domain) &&
            name[name.size()-domain.size()-1]=='.');
    }
    inline auto domain(std::string_view name) -> std::optional<std::string> {
        if (name.ends_with('.')) name.remove_suffix(1);
        if (name.empty() || name.size()>253) return {};
        for (auto part:std::views::split(name,'.')) {
            if (part.empty() || std::ranges::distance(part)>63 ||
                !std::ranges::all_of(part,[](char c) {
                    return (c>='a' && c<='z') || (c>='A' && c<='Z') ||
                        (c>='0' && c<='9') || c=='-' || c=='_';
                })) return {};
        }
        std::string out(name);
        for (auto& c:out) if (c>='A' && c<='Z') c=static_cast<char>(c-'A'+'a');
        return out;
    }
    inline auto write_be(Buffer& out,std::uint64_t value,unsigned width) -> void {
        for (auto shift=width*8;shift;shift-=8)
            out.push_back(static_cast<std::uint8_t>(value>>(shift-8)));
    }
    inline auto read_be(Bytes in) noexcept -> std::uint64_t {
        std::uint64_t value=0;
        for (auto byte:in) value=(value<<8)|byte;
        return value;
    }
}
