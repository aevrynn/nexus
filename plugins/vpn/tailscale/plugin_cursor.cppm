export module plugin.tailscale.cursor;
import std;
export import plugin.tailscale.fields;

export namespace tailscale::wire {
    /* A bounded cursor over the original control body. Validate skipped values
     * as strictly as selected ones, without constructing a DOM or recursing on
     * the platform thread stack. Returned slices never outlive that body. */
    inline auto json_take(JsonText *s, char c) noexcept -> int {
        if (!s->size || *s->data!=c) return 0;
        ++s->data;
        --s->size;
        return 1;
    }
    inline auto json_hex4(JsonText *s, unsigned *out) noexcept -> int {
        if (s->size<4) return 0;
        unsigned value=0;
        for (unsigned i=0;i<4;i++) {
            int digit=nibble(static_cast<unsigned char>(s->data[i]));
            if (digit<0) return 0;
            value=(value<<4)|static_cast<unsigned>(digit);
        }
        *out=value;
        s->data+=4;
        s->size-=4;
        return 1;
    }
    inline auto json_escape(JsonText *s, unsigned *out) noexcept -> int {
        if (!s->size) return 0;
        unsigned char c=static_cast<unsigned char>(*s->data++);
        --s->size;
        switch (c) {
        case '"': case '\\': case '/': *out=c; return 1;
        case 'b': *out='\b'; return 1;
        case 'f': *out='\f'; return 1;
        case 'n': *out='\n'; return 1;
        case 'r': *out='\r'; return 1;
        case 't': *out='\t'; return 1;
        case 'u': break;
        default: return 0;
        }
        unsigned a,b;
        if (!json_hex4(s,&a)) return 0;
        if (a>=0xd800 && a<=0xdfff) {
            if (a>=0xdc00 || !json_take(s,'\\') || !json_take(s,'u') || !json_hex4(s,&b) ||
                b<0xdc00 || b>0xdfff) return 0;
            a=0x10000+((a-0xd800)<<10)+(b-0xdc00);
        }
        *out=a;
        return 1;
    }
    inline auto json_utf8(JsonText *s) noexcept -> int {
        unsigned char c=static_cast<unsigned char>(*s->data);
        if (c<0xc2 || c>0xf4) return 0;
        std::size_t width=c<0xe0 ? 2 : c<0xf0 ? 3 : 4;
        if (s->size<width) return 0;
        unsigned char second=static_cast<unsigned char>(s->data[1]);
        if ((c==0xe0 && second<0xa0) || (c==0xed && second>=0xa0) ||
            (c==0xf0 && second<0x90) || (c==0xf4 && second>=0x90)) return 0;
        for (std::size_t i=1;i<width;i++) if ((static_cast<unsigned char>(s->data[i])&0xc0)!=0x80) return 0;
        s->data+=width;
        s->size-=width;
        return 1;
    }
    inline auto json_string(JsonText *s, JsonText *value) noexcept -> int {
        if (!json_take(s,'"')) return 0;
        const char *start=s->data;
        while (s->size) {
            unsigned char c=static_cast<unsigned char>(*s->data);
            if (c<32) return 0;
            if (c>=128) {
                if (!json_utf8(s)) return 0;
                continue;
            }
            ++s->data;
            --s->size;
            if (c=='"') {
                if (value) *value=JsonText{start,static_cast<std::size_t>(s->data-start-1)};
                return 1;
            }
            unsigned decoded;
            if (c=='\\' && !json_escape(s,&decoded)) return 0;
        }
        return 0;
    }
    inline auto json_digits(JsonText *s) noexcept -> int {
        std::size_t before=s->size;
        while (s->size && *s->data>='0' && *s->data<='9') { ++s->data; --s->size; }
        return s->size!=before;
    }
    inline auto json_scalar(JsonText *s) noexcept -> int {
        if (!s->size) return 0;
        char c=*s->data;
        if (c=='"') return json_string(s,nullptr);
        if (c=='n' || c=='t' || c=='f') {
            std::size_t n=c=='f' ? 5 : 4;
            if (s->size<n || std::memcmp(s->data,c=='n' ? "null" : c=='t' ? "true" : "false",n)) return 0;
            s->data+=n;
            s->size-=n;
            return 1;
        }
        json_take(s,'-');
        if (!json_take(s,'0') && !json_digits(s)) return 0;
        if (json_take(s,'.') && !json_digits(s)) return 0;
        if (json_take(s,'e') || json_take(s,'E')) {
            if (!json_take(s,'-')) json_take(s,'+');
            if (!json_digits(s)) return 0;
        }
        return 1;
    }
    inline auto json_key(JsonText *s, JsonText *key) noexcept -> int {
        if (!json_string(s,key)) return 0;
        skip_space(s);
        if (!json_take(s,':')) return 0;
        skip_space(s);
        return 1;
    }
    inline auto json_value(JsonText *s, JsonText *out, std::size_t depth) noexcept -> int {
        const char *start=s->data;
        std::array<char,256> close;
        auto const base=depth;
        for (;;) {
            if (!s->size) return 0;
            char c=*s->data;
            if (c=='[' || c=='{') {
                if (depth>=close.size()) return 0;
                close[depth++]=c=='{' ? '}' : ']';
                ++s->data;
                --s->size;
                skip_space(s);
                if (!json_take(s,close[depth-1])) {
                    if (c=='{' && !json_key(s,nullptr)) return 0;
                    continue;
                }
                --depth;
            } else if (!json_scalar(s)) return 0;
            while (depth>base) {
                skip_space(s);
                if (!json_take(s,close[depth-1])) break;
                --depth;
            }
            if (depth==base) {
                if (out) *out=JsonText{start,static_cast<std::size_t>(s->data-start)};
                return 1;
            }
            if (!json_take(s,',')) return 0;
            skip_space(s);
            if (close[depth-1]=='}' && !json_key(s,nullptr)) return 0;
        }
    }
    inline auto json_document(JsonText input) noexcept -> int {
        if (!input.data || input.size>(4u<<20)) return 0;
        skip_space(&input);
        if (!json_value(&input,nullptr,0)) return 0;
        skip_space(&input);
        return input.size==0;
    }
    /* Batched iteration for unbounded ACL lists. Cursor is initialized with
     * input and started=0, then advanced until it contains no remaining input. */
    inline auto json_next(JsonCursor *cursor, JsonMember *members, JsonText *items,
                         std::size_t capacity, std::size_t *written) noexcept -> int {
        if (!cursor || !cursor->input.data || !capacity || !written || ((members==nullptr)==(items==nullptr)) ||
            cursor->input.size>(4u<<20)) return wire_json;
        JsonText rest=cursor->input;
        char close=members ? '}' : ']';
        std::size_t n=0;
        bool empty=false;
        if (!cursor->started) {
            skip_space(&rest);
            if (!json_take(&rest,members ? '{' : '[')) return wire_json;
            skip_space(&rest);
            empty=json_take(&rest,close);
        }
        while (!empty) {
            if (members && !json_key(&rest,&members[n].key)) return wire_json;
            if (!json_value(&rest,members ? &members[n].value : items+n,1)) return wire_json;
            ++n;
            skip_space(&rest);
            if (json_take(&rest,close)) break;
            if (!json_take(&rest,',')) return wire_json;
            skip_space(&rest);
            if (n==capacity) {
                if (!rest.size) return wire_json;
                cursor->input=rest;
                cursor->started=1;
                *written=n;
                return 0;
            }
        }
        skip_space(&rest);
        if (rest.size) return wire_json;
        cursor->input=rest;
        cursor->started=1;
        *written=n;
        return 0;
    }
    inline auto json_collection(JsonText input, JsonMember *members, JsonText *items,
                               std::size_t capacity, std::size_t *written) noexcept -> int {
        JsonCursor cursor={input,0};
        int rc=json_next(&cursor,members,items,capacity,written);
        return rc ? rc : cursor.input.size ? wire_capacity : 0;
    }
    inline auto json_decode(JsonText value, char *out, std::size_t capacity) noexcept -> std::size_t {
        if (!value.data || !out || capacity<value.size) return std::size_t(-1);
        std::size_t n=0;
        while (value.size) {
            if (!json_take(&value,'\\')) {
                out[n++]=*value.data++;
                --value.size;
                continue;
            }
            unsigned c;
            if (!json_escape(&value,&c)) return std::size_t(-1);
            if (c<128) { out[n++]=static_cast<char>(c); continue; }
            if (c<2048) out[n++]=static_cast<char>(0xc0|(c>>6));
            else {
                if (c<65536) out[n++]=static_cast<char>(0xe0|(c>>12));
                else {
                    out[n++]=static_cast<char>(0xf0|(c>>18));
                    out[n++]=static_cast<char>(0x80|((c>>12)&63));
                }
                out[n++]=static_cast<char>(0x80|((c>>6)&63));
            }
            out[n++]=static_cast<char>(0x80|(c&63));
        }
        return n;
    }
}
