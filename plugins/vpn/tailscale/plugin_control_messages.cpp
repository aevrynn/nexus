module plugin.tailscale.control_messages;
import std;
import plugin.tailscale.services;
import plugin.tailscale.derp;
import plugin.tailscale.json;

namespace tailscale::control_messages {
    namespace {
        auto failure(Error error,unsigned status=0) noexcept -> std::unexpected<Failure> {return std::unexpected(Failure{error,status});}
        auto bytes(std::span<std::uint8_t const> input) noexcept -> std::string_view {return {reinterpret_cast<char const*>(input.data()),input.size()};}
        auto field(JsonText t) noexcept -> JsonField {
            if (!t.size) return {};
            std::string_view text(t.data,t.size);
            return {text=="null" ? Presence::null_value : Presence::value,text};
        }
        auto decode_error(int rc) noexcept -> std::unexpected<Failure> {
            switch (rc) {
            case wire_json: return failure(Error::json);
            case wire_security: return failure(Error::unsupported_security);
            case wire_identity: return failure(Error::identity);
            case wire_limit: return failure(Error::limit);
            case wire_bad_address: return failure(Error::address);
            case wire_duplicate: return failure(Error::duplicate);
            default: return failure(Error::schema);
            }
        }
        auto parse_address(JsonText input,int with_port,MessageEndpoint* out) noexcept -> int {
            auto text=std::string_view(input.data,input.size);
            if (with_port) {
                auto split=text.rfind(':');
                if (split==text.npos || !split || split+1==text.size()) return 0;
                auto number=text.substr(split+1);
                auto [end,error]=std::from_chars(number.data(),number.data()+number.size(),out->port);
                if (error!=std::errc{} || end!=number.data()+number.size() || !out->port) return 0;
                text=text.substr(0,split);
            }
            bool bracketed=text.starts_with('[') && text.ends_with(']');
            if (bracketed) text=text.substr(1,text.size()-2);
            auto ip=ParseScope::parse_ip(text);
            if (!ip || bracketed!=(with_port && ip->size==16)) return 0;
            if (with_port && ((ip->size==4 ? (ip->bytes[0]&0xf0)==0xe0 : ip->bytes[0]==0xff) ||
                std::ranges::all_of(ip->view(),[](auto b){return !b;}))) return 0;
            out->family=ip->size==4 ? 4 : 6;
            std::ranges::copy(ip->bytes,out->address);
            return 1;
        }
        struct EraseOutput {std::span<std::uint8_t> output;bool success=false;~EraseOutput() {if (!success) crypto::cleanse(output);}};
        auto overlaps(std::span<std::uint8_t> output,std::string_view input) noexcept -> bool {
            if (output.empty() || input.empty()) return false;
            auto one=reinterpret_cast<std::uintptr_t>(output.data()),two=reinterpret_cast<std::uintptr_t>(input.data());
            return one<=two ? two-one<output.size() : one-two<input.size();
        }
        auto message_error(int status) noexcept -> std::unexpected<Failure> {
            if (status==wire_bad_address) return failure(Error::address);
            if (status==wire_bad_disco) return failure(Error::identity);
            if (status==wire_capacity) return failure(Error::capacity);
            return failure(Error::schema);
        }
    }
    RegisterWire::RegisterWire(std::span<std::uint8_t> bytes) noexcept : bytes_(bytes) {}
    RegisterWire::~RegisterWire() {clear();}
    RegisterWire::RegisterWire(RegisterWire&& other) noexcept : bytes_(std::exchange(other.bytes_,{})) {}
    auto RegisterWire::operator=(RegisterWire&& other) noexcept -> RegisterWire& {if (this!=&other) {clear();bytes_=std::exchange(other.bytes_,{});}return *this;}
    auto RegisterWire::clear() noexcept -> void {crypto::cleanse(bytes_);bytes_={};}

    auto encode_map_request(control::NodePublic const& node, MapRequestMode mode,
                            std::span<const Endpoint> endpoints, std::optional<DiscoKey> const& disco,
                            std::span<const Prefix> advertise_routes) -> std::expected<std::string, Failure> {

        if (advertise_routes.size()>max_prefixes) return failure(Error::limit);
        if (endpoints.size()>max_endpoints) return failure(Error::schema);
        std::array<RoutePrefix,max_prefixes> routes;
        std::array<MessageEndpoint,max_endpoints> addresses;
        for (std::size_t i=0;i<advertise_routes.size();++i) routes[i]=std::bit_cast<RoutePrefix>(advertise_routes[i]);
        for (std::size_t i=0;i<endpoints.size();++i) addresses[i]=std::bit_cast<MessageEndpoint>(endpoints[i]);
        ControlMessage request{
            .node=node.view(),.disco=disco ? &*disco : nullptr,
            .routes=std::span(routes).first(advertise_routes.size()),.endpoints=std::span(addresses).first(endpoints.size()),
            .kind=static_cast<std::uint8_t>(mode==MapRequestMode::stream ? wire_map_stream : wire_map_endpoints)
        };
        std::string result;
        int written=0;
        result.resize_and_overwrite(320+advertise_routes.size()*48+endpoints.size()*56,[&](char* out,std::size_t n) noexcept {
            written=wire::message({reinterpret_cast<std::uint8_t*>(out),n},request);
            return written>0 && static_cast<std::size_t>(written)<=n ? static_cast<std::size_t>(written) : 0u;
        });
        if (result.empty()) return message_error(written);
        return result;
    }

    auto encode_register(std::span<std::uint8_t> output,RegisterRequest const& request) noexcept -> std::expected<RegisterWire,Failure> {
        EraseOutput erase{output};
        if (output.size()>max_json_bytes) return failure(Error::schema);
        for (auto text:{request.auth_key,request.hostname,request.os,request.client_version})
            if (overlaps(output,text)) return failure(Error::overlap);
        if (request.advertise_routes.size()>max_prefixes) return failure(Error::limit);
        std::array<RoutePrefix,max_prefixes> routes;
        for (std::size_t i=0;i<request.advertise_routes.size();++i)
            routes[i]=std::bit_cast<RoutePrefix>(request.advertise_routes[i]);
        ControlMessage metadata{
            .node=request.node.view(),.routes=std::span(routes).first(request.advertise_routes.size()),
            .hostname=request.hostname,.os=request.os,.client=request.client_version,.auth=request.auth_key,
            .kind=static_cast<std::uint8_t>(wire_register),.ephemeral=request.ephemeral
        };
        auto count=wire::message(output,metadata);
        if (count<=0) return message_error(count);
        erase.success=true;
        return RegisterWire(output.first(static_cast<std::size_t>(count)));
    }
    auto parse_register(unsigned status,std::span<std::uint8_t const> input) noexcept -> std::expected<RegisterReply,Failure> {
        if (status!=200) return failure(Error::http_status,status);
        if (input.empty() || input.size()>max_json_bytes) return failure(Error::size);

        RegisterFields reply{};
        auto text=bytes(input);
        if (auto rc=::tailscale::wire::read_register({text.data(),text.size()},&reply)) return decode_error(rc);
        if (reply.state>wire_denied) return failure(Error::unsupported_security);
        return RegisterReply{static_cast<RegistrationState>(reply.state),bool(reply.authorized),
            field(reply.error),field(reply.auth_url),field(reply.user),field(reply.login)};
    }
    auto MapCandidate::clear() noexcept -> void {
        ready_=false;
        original_={};
        origin_={};
    }
    auto MapCandidate::view() const noexcept -> std::expected<MapView,Failure> {
        if (!ready_) return failure(Error::state);
        auto const& f=frame_.fields;
        return MapView{origin_,static_cast<MapMode>(f.mode),bool(f.keep_alive),{Presence::value,original_},
            field(f.session),field(f.sequence),field(f.derp),field(f.dns),field(f.domain),field(f.time),
            field(f.peers).presence,field(f.changed).presence,field(f.removed).presence,
            frame_.has_self ? &frame_.self : nullptr,{frame_.peers,frame_.peer_count},
            {frame_.changed,frame_.changed_count},{frame_.removed,frame_.removed_count},bool(f.dns_only)};
    }
    auto MapCandidate::parse(std::span<std::uint8_t const> input,DecodeOrigin const& origin,FilterFields* filters) noexcept -> std::expected<void,Failure> {
        clear();
        if (filters) *filters={};
        if (!origin.connection_generation || !origin.stream_generation ||
            std::ranges::all_of(origin.local_node.view(),[](auto b){return b==0;})) return failure(Error::state);
        if (input.empty() || input.size()>max_json_bytes) return failure(Error::size);

        auto text=json::trim(bytes(input));
        if (auto rc=::tailscale::wire::read_map({text.data(),text.size()},origin.local_node.view().data(),filters!=nullptr,parse_address,&frame_))
            return decode_error(rc);
        if (filters) *filters={field(frame_.fields.filter),field(frame_.fields.filters)};
        original_=text;
        origin_=origin;
        ready_=true;
        return {};
    }
    auto parse_map(std::span<std::uint8_t const> input,DecodeOrigin const& origin,MapCandidate& output) noexcept -> std::expected<void,Failure> {
        return output.parse(input,origin,nullptr);
    }
    auto parse_map_projection(std::span<std::uint8_t const> input,DecodeOrigin const& origin,MapCandidate& output,FilterFields& filters) noexcept -> std::expected<void,Failure> {
        return output.parse(input,origin,&filters);
    }
}
