module plugin.tailscale.packet_filter;
import std;
import plugin.tailscale.services;
import plugin.tailscale.json;
import plugin.tailscale.derp;

namespace tailscale::packet_filter {
    namespace detail {
        using Raw=json::Raw;
        struct RuleJson {Raw SrcIPs,SrcBits,DstPorts,IPProto,CapGrant;
            static constexpr std::array<std::string_view,5> names{"SrcIPs","SrcBits","DstPorts","IPProto","CapGrant"};
            auto members(this RuleJson& self) noexcept -> std::array<Raw*,names.size()> {
                return {&self.SrcIPs,&self.SrcBits,&self.DstPorts,&self.IPProto,&self.CapGrant};
            }
        };
        struct DestinationJson {Raw IP,Bits,Ports;
            static constexpr std::array<std::string_view,3> names{"IP","Bits","Ports"};
            auto members(this DestinationJson& self) noexcept -> std::array<Raw*,names.size()> {
                return {&self.IP,&self.Bits,&self.Ports};
            }
        };
        struct PortJson {Raw First,Last;
            static constexpr std::array<std::string_view,2> names{"First","Last"};
            auto members(this PortJson& self) noexcept -> std::array<Raw*,names.size()> {
                return {&self.First,&self.Last};
            }
        };
        struct GrantJson {Raw Dsts,Caps,CapMap;
            static constexpr std::array<std::string_view,3> names{"Dsts","Caps","CapMap"};
            auto members(this GrantJson& self) noexcept -> std::array<Raw*,names.size()> {
                return {&self.Dsts,&self.Caps,&self.CapMap};
            }
        };
    }
    namespace {
        using detail::Raw;
        using detail::RuleJson;
        using detail::DestinationJson;
        using detail::PortJson;
        using json::read;
        using json::trim;
        using json::Fields;
        static_assert(Fields::capacity()==max_chunks+1);
        auto present(Raw const& raw) noexcept -> bool {auto text=trim(raw.str);return !text.empty() && text!="null";}
        auto array(std::string_view json) noexcept -> bool {json=trim(json);return json.size()>=2 && json.front()=='[' && json.back()==']';}
        auto fail(Error error) noexcept -> std::unexpected<Error> {return std::unexpected(error);}
        auto object(std::string_view json,Fields& fields,std::size_t max_fields) -> std::expected<void,Error> {
            auto trimmed=trim(json);if(trimmed.size()<2 || trimmed.front()!='{' || trimmed.back()!='}')return fail(Error::schema);
            fields.clear();
            if(!tailscale::json::read_fields(fields,json))return fail(Error::json);
            if(fields.size()>max_fields)return fail(Error::limit);
            // Rule, destination and port objects have at most five known keys.
            // The largest supported named update has 65 keys, including reset.
            for(std::size_t i=0;i<fields.size();++i) {
                auto key=fields[i].first;
                if(key.contains('\\'))return fail(Error::unsupported);
                for(std::size_t j=0;j<i;++j)if(fields[j].first==key)return fail(Error::duplicate);
            }
            return {};
        }
        auto raw_string(Raw const& raw,std::size_t limit) -> std::expected<std::string_view,Error> {
            std::string_view value;
            if(!present(raw) || !read(value,raw.str))return fail(Error::schema);
            if(value.size()>limit)return fail(Error::limit);
            // Borrowed string views are not decoded. Reject escaped values,
            // so a field cannot silently acquire a different interpretation.
            if(value.contains('\\'))return fail(Error::unsupported);
            return value;
        }
        auto address(std::string_view text) -> std::expected<Address,Error> {
            if(text.empty() || text.contains('%') || text.contains('[') || text.contains(']'))return fail(Error::address);
            auto ip=ParseScope::parse_ip(text);
            if (!ip) return fail(Error::address);
            return Address{ip->bytes,static_cast<std::uint8_t>(ip->size==4 ? 4 : 6)};
        }
        auto order(Address const& a,Address const& b) noexcept -> int {
            return std::memcmp(a.bytes.data(),b.bytes.data(),a.family==4 ? 4u : 16u);
        }
        auto ip_ranges(Raw const& raw) -> std::expected<inplace_vector<Range,2>,Error> {
            auto parsed=raw_string(raw,128);if(!parsed)return std::unexpected(parsed.error());
            auto text=*parsed;
            if(text.starts_with("cap:"))return fail(Error::unsupported);
            inplace_vector<Range,2> result;
            if(text=="*") {
                Address first4{},last4{},first6{},last6{};
                first4.family=last4.family=4;first6.family=last6.family=6;
                std::fill_n(last4.bytes.begin(),4,255);last6.bytes.fill(255);
                result.push_back({first4,last4});result.push_back({first6,last6});return result;
            }
            auto slash=text.find('/'),dash=text.find('-');
            if(slash!=text.npos && dash!=text.npos)return fail(Error::address);
            if(dash!=text.npos) {
                if(!dash || text.find('-',dash+1)!=text.npos)return fail(Error::address);
                auto first=address(text.substr(0,dash)),last=address(text.substr(dash+1));
                if(!first || !last || first->family!=last->family || order(*first,*last)>0)return fail(Error::address);
                result.push_back({*first,*last});return result;
            }
            auto first=address(slash==text.npos ? text : text.substr(0,slash));if(!first)return std::unexpected(first.error());
            auto last=*first;
            if(slash!=text.npos) {
                auto bits_text=text.substr(slash+1);unsigned bits=0;
                auto converted=std::from_chars(bits_text.data(),bits_text.data()+bits_text.size(),bits);
                auto count=first->family==4 ? 4u : 16u;
                if(bits_text.empty() || converted.ec!=std::errc{} || converted.ptr!=bits_text.data()+bits_text.size() || bits>count*8)return fail(Error::address);
                for(unsigned i=0;i<count;++i) {
                    auto remain=bits>i*8 ? std::min(bits-i*8,8u) : 0u;
                    auto mask=static_cast<std::uint8_t>(remain ? 255u<<(8-remain) : 0u);
                    if(first->bytes[i]&static_cast<std::uint8_t>(~mask))return fail(Error::address);
                    last.bytes[i]|=static_cast<std::uint8_t>(~mask);
                }
            }
            result.push_back({*first,last});return result;
        }
        // Keep the slices from duplicate detection. Binding them to the schema
        // avoids parsing each rule, destination and port object a second time.
        template<class T> auto fields_unique(Fields& fields,std::string_view input) -> std::expected<T,Error> {
            if(auto result=object(input,fields,64);!result)return std::unexpected(result.error());
            T value{};
            if(!json::bind(value,fields))return fail(Error::schema);
            return value;
        }
        auto ports(Fields& fields,Raw const& raw) -> std::expected<std::pair<std::uint16_t,std::uint16_t>,Error> {
            if(!present(raw))return std::pair<std::uint16_t,std::uint16_t>{0,0};
            auto parsed=fields_unique<PortJson>(fields,raw.str);if(!parsed)return std::unexpected(parsed.error());
            unsigned first=0,last=0;
            if((present(parsed->First) && !read(first,parsed->First.str)) || (present(parsed->Last) && !read(last,parsed->Last.str)) || first>65535 || last>65535)return fail(Error::schema);
            return std::pair{static_cast<std::uint16_t>(first),static_cast<std::uint16_t>(last)};
        }
        auto relay_targets(Fields& fields,Raw const& grants,std::vector<Range>& targets,std::size_t& address_count)
            -> std::expected<void,Error> {
            if (!present(grants)) return {};
            std::vector<Raw> entries;
            if (!array(grants.str) || !read(entries,grants.str)) return fail(Error::schema);
            if (entries.size()>max_rules) return fail(Error::limit);
            for (auto const& entry:entries) {
                auto grant=fields_unique<detail::GrantJson>(fields,entry.str);
                if (!grant) return fail(grant.error());
                bool target=false;
                auto cap=[&](std::string_view name) {
                    if (name=="tailscale.com/cap/relay-target") { target=true; return true; }
                    return name=="tailscale.com/cap/relay";
                };
                std::vector<Raw> items;
                if (present(grant->Caps)) {
                    if (!array(grant->Caps.str) || !read(items,grant->Caps.str)) return fail(Error::schema);
                    for (auto const& item:items) {
                        auto name=raw_string(item,max_name_bytes);
                        if (!name || !cap(*name)) return fail(Error::unsupported);
                    }
                }
                if (present(grant->CapMap)) {
                    if (auto r=object(grant->CapMap.str,fields,64);!r) return r;
                    for (auto const& field:fields)
                        if (!cap(field.first)) return fail(Error::unsupported);
                }
                if (!target || !present(grant->Dsts)) continue;
                items.clear();
                if (!array(grant->Dsts.str) || !read(items,grant->Dsts.str)) return fail(Error::schema);
                for (auto const& item:items) {
                    auto name=raw_string(item,max_name_bytes);
                    if (!name || !name->contains('/')) return fail(Error::schema);
                    auto ranges=ip_ranges(item);
                    if (!ranges) return fail(ranges.error());
                    address_count+=ranges->size();
                    if (address_count>max_addresses) return fail(Error::limit);
                    targets.insert(targets.end(),ranges->begin(),ranges->end());
                }
            }
            return {};
        }
        auto rules(std::string_view json) -> std::expected<std::vector<Rule>,Error> {
            if(!array(json))return fail(Error::schema);
            std::vector<Raw> entries;
            if(!read(entries,json))return fail(Error::json);
            if(entries.size()>max_rules)return fail(Error::limit);
            std::vector<Rule> result;result.reserve(entries.size());std::size_t address_count=0;
            Fields fields;
            std::vector<Raw> items;

            for(auto const& entry:entries) {
                auto input=fields_unique<RuleJson>(fields,entry.str);if(!input)return std::unexpected(input.error());
                if(present(input->SrcBits) && !tailscale::json::empty_array(input->SrcBits.str))return fail(Error::unsupported);
                Rule rule;
                if(present(input->SrcIPs)) {
                    items.clear();
                    if(!array(input->SrcIPs.str) || !read(items,input->SrcIPs.str))return fail(Error::schema);
                    if(items.size()>max_addresses)return fail(Error::limit);
                    rule.sources.reserve(items.size());
                    for(auto const& value:items) {
                        auto ranges=ip_ranges(value);if(!ranges)return std::unexpected(ranges.error());
                        address_count+=ranges->size();if(address_count>max_addresses)return fail(Error::limit);
                        for(auto const& range:*ranges)rule.sources.push_back(range);
                    }
                    auto before=[](Address const& a,Address const& b) {
                        return a.family!=b.family ? a.family<b.family : order(a,b)<0;
                    };
                    auto& sources=rule.sources;
                    if (!std::ranges::is_sorted(sources,before,&Range::first))
                        std::ranges::sort(sources,before,&Range::first);
                    std::size_t count=0;
                    for (auto const& next:sources) {
                        if (count && !before(sources[count-1].last,next.first)) {
                            auto& end=sources[count-1].last;
                            if (before(end,next.last)) end=next.last;
                        } else sources[count++]=next;
                    }
                    sources.resize(count);
                }
                if(present(input->DstPorts)) {
                    items.clear();
                    if(!array(input->DstPorts.str) || !read(items,input->DstPorts.str))return fail(Error::schema);
                    if(items.size()>max_addresses)return fail(Error::limit);
                    rule.destinations.reserve(items.size());
                    for(auto const& value:items) {
                        auto destination=fields_unique<DestinationJson>(fields,value.str);if(!destination)return std::unexpected(destination.error());
                        if(present(destination->Bits))return fail(Error::unsupported);
                        auto ranges=ip_ranges(destination->IP);if(!ranges)return std::unexpected(ranges.error());
                        auto port=ports(fields,destination->Ports);if(!port)return std::unexpected(port.error());
                        address_count+=ranges->size();if(address_count>max_addresses)return fail(Error::limit);
                        for(auto const& range:*ranges)rule.destinations.push_back({range,port->first,port->second});
                    }
                }
                auto protocols=trim(input->IPProto.str);
                auto rc=::tailscale::wire::protocol_mask({protocols.data(),protocols.size()},rule.protocols.data());
                if (rc) return fail(rc==wire_capacity ? Error::limit : Error::schema);
                if (auto parsed=relay_targets(fields,input->CapGrant,rule.relay_targets,address_count);!parsed)
                    return fail(parsed.error());
                result.push_back(std::move(rule));
            }
            return result;
        }
        // Count retained rules once, then charge only new chunks. An update
        // can delete and replace a full table in any order.
        struct Budget {
            std::size_t chunks=0,count=0,addresses=0;
            auto add(std::span<Rule const> rules) noexcept -> bool {
                count+=rules.size();
                if(++chunks>max_chunks || count>max_rules)return false;
                for(auto const& rule:rules) {
                    addresses+=rule.sources.size()+rule.destinations.size()+rule.relay_targets.size();
                    if(addresses>max_addresses)return false;
                }
                return true;
            }
        };
    }
    auto Range::contains(Address const& value) const noexcept -> bool {
        return (value.family==4 || value.family==6) && first.family==value.family && last.family==value.family && order(first,value)<=0 && order(value,last)<=0;
    }
    auto Rule::has_source(Address const& source) const noexcept -> bool {
        auto it=std::upper_bound(sources.begin(),sources.end(),source,[](Address const& target,Range const& r) noexcept {
            if(target.family!=r.first.family)return target.family<r.first.family;
            return order(target,r.first)<0;
        });
        return it!=sources.begin() && std::prev(it)->contains(source);
    }
    auto Rule::matches(Address const& source,Address const& destination,std::uint8_t protocol,std::uint16_t port) const noexcept -> bool {
        if(source.family!=destination.family || sources.empty())return false;
        if(!(protocols[protocol/64] & (std::uint64_t{1}<<(protocol%64))) || !has_source(source))return false;
        return std::ranges::any_of(destinations,[&](auto const& value){return value.range.contains(destination) && value.first<=port && port<=value.last;});
    }
    auto Filter::matches(Address const& source,Address const& destination,std::uint8_t protocol,std::uint16_t port) const noexcept -> bool {
        for(auto const& chunk:chunks_)for(auto const& rule:chunk.rules)if(rule.matches(source,destination,protocol,port))return true;
        return false;
    }
    auto Filter::allows_relay_target(Address const& source,Address const& destination) const noexcept -> bool {
        for (auto const& chunk:chunks_) for (auto const& rule:chunk.rules)
            if (!rule.relay_targets.empty() && rule.has_source(source) &&
                std::ranges::any_of(rule.relay_targets,[&](auto const& target){return target.contains(destination);}))
                return true;
        return false;
    }
    auto Filter::update(std::optional<std::string_view> legacy,std::optional<std::string_view> named) noexcept -> std::expected<void,Error> {
        try {
            if((legacy && legacy->size()>max_json_bytes) || (named && named->size()>max_json_bytes) ||
               (legacy && named && legacy->size()>max_json_bytes-named->size()))return fail(Error::limit);
            bool has_legacy=legacy && trim(*legacy)!="null",has_named=named && trim(*named)!="null";
            if(!has_legacy && !has_named)return {};
            std::optional<std::vector<Rule>> base;
            if(has_legacy) {
                auto parsed=rules(*legacy);if(!parsed)return std::unexpected(parsed.error());
                base=std::move(*parsed);
            }
            Fields entries;
            bool clear_all=false,base_overridden=false;
            if(has_named) {
                if(auto parsed=object(*named,entries,max_chunks+1);!parsed)return parsed;
                for(auto const& [key,value]:entries) {
                    if(key.size()>max_name_bytes)return fail(Error::limit);
                    if(key=="*" && trim(value.str)=="null")clear_all=true;
                    if(key=="base")base_overridden=true;
                }
                for(auto const& [key,value]:entries) {
                    if(key=="*" && trim(value.str)!="null") {
                        auto parsed=rules(value.str);if(!parsed)return std::unexpected(parsed.error());
                    }
                }
            }
            Budget budget;
            std::array<Chunk*,max_chunks> keep{};
            std::size_t retained=0;
            if(!clear_all)for(auto& chunk:chunks_) {
                if(base && chunk.name=="base")continue;
                if(std::ranges::any_of(entries,[&](auto const& entry){return entry.first==chunk.name;}))continue;
                if(!budget.add(chunk.rules))return fail(Error::limit);
                keep[retained++]=&chunk;
            }
            std::vector<Chunk> next;
            next.reserve(std::min(max_chunks,retained+entries.size()+std::size_t{bool(base)}));
            if(base && !clear_all && !base_overridden) {
                if(!budget.add(*base))return fail(Error::limit);
                next.push_back({"base",std::move(*base)});
            }
            for(auto const& [key,value]:entries) {
                if(key=="*" || trim(value.str)=="null")continue;
                auto parsed=rules(value.str);if(!parsed)return std::unexpected(parsed.error());
                if(!budget.add(*parsed))return fail(Error::limit);
                next.push_back({std::string(key),std::move(*parsed)});
            }
            // Validation and allocation finish before any live chunk moves.
            // Move the retained vectors into reserved storage and order only
            // the chunk headers. A filter has at most 64 chunks.
            static_assert(std::is_nothrow_move_constructible_v<Chunk> && std::is_nothrow_move_assignable_v<Chunk>);
            for(std::size_t i=0;i<retained;++i)next.push_back(std::move(*keep[i]));
            for(std::size_t i=1;i<next.size();++i) {
                if(next[i-1].name<=next[i].name)continue;
                auto value=std::move(next[i]);
                auto j=i;
                do {next[j]=std::move(next[j-1]);--j;} while(j && value.name<next[j-1].name);
                next[j]=std::move(value);
            }
            chunks_=std::move(next);received_=true;return {};
        } catch(std::bad_alloc const&) {return fail(Error::allocation);} catch(...) {return fail(Error::schema);}
    }
}
