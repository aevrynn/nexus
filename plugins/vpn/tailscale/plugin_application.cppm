module;
#include <nexus/protocol_mesh.h>
export module plugin.tailscale.application;
import std;
import plugin.tailscale.cert_client;
import plugin.tailscale.config;
import plugin.tailscale.control;
import plugin.tailscale.control_messages;
import plugin.tailscale.derp;
import plugin.tailscale.device;
import plugin.tailscale.http;
import plugin.tailscale.json;
import plugin.tailscale.map_session;
import plugin.tailscale.services;
import plugin.tailscale.snapshot;

export namespace tailscale {
    namespace cm=control_messages;
    namespace cc=cert_client;
    inline auto certificate_status(cc::Error error) noexcept -> int {
        return static_cast<int>(error)+NX_MESH_BAD_DOMAIN;
    }
    class Application {
        enum class Stage { register_node, endpoints, map };
        struct Stream {
            std::unique_ptr<std::uint8_t[]> storage=std::make_unique_for_overwrite<std::uint8_t[]>(cm::max_json_bytes);
            cm::MapCandidate candidate;
            map_session::State state;
            snapshot::Scratch scratch;
            map_session::Session session;
            std::uint64_t installed{};
            Stream(control::NodePublic node,std::uint64_t connection,std::uint64_t stream)
                : session({node,connection,stream},{storage.get(),cm::max_json_bytes},candidate,state,scratch) {}
        };
        Config& config_;
        Device& device_;
        Channel& channel_;
        ControlAuthority& authority_;
        Http const& api_;
        Stage stage_=Stage::register_node;
        Request startup_,map_,update_,certificate_;
        std::optional<DnsRequest> pending_;
        std::optional<SocketAddress> advertised_;
        std::unique_ptr<Stream> stream_;
        std::unique_ptr<std::uint8_t[]> register_storage_;
        std::optional<cm::RegisterWire> registration_;
        // Destruction releases all HTTP providers before the borrowed bodies.
        std::unique_ptr<nx_mesh_http,decltype(Http::destroy)> client_;

        auto action(int event,unsigned status=0,int state=wire_denied,std::size_t length=0) -> int {
            return wire::authorize(&authority_,channel_.generation,config_.identity->node.view().data(),
                                   event,status,state,length);
        }
        auto submit(Request& request,std::string_view path,Bytes body,std::uint64_t deadline) -> bool {
            return request.submit(api_,client_.get(),config_.url.authority,path,body,deadline);
        }
        auto endpoints(Request& request,std::uint64_t deadline,bool initial) -> bool {
            inplace_vector<cm::Endpoint,2> endpoints;
            auto bound=device_.local_endpoint();
            auto add=[&](SocketAddress const& ep) {
                if (ep.port && std::ranges::any_of(ep.address,[](auto b){return b!=0;}))
                    endpoints.push_back({ep.address,ep.family,ep.port});
            };
            add(bound);
            advertised_=device_.mapping();
            if (advertised_ && *advertised_!=bound) add(*advertised_);
            auto routes=std::span<cm::Prefix const>(config_.device.advertised);
            auto payload=cm::encode_map_request(config_.identity->node,cm::MapRequestMode::endpoints,endpoints,
                device_.discovery_key(),initial ? routes : std::span<cm::Prefix const>{});
            if (!payload) return false;
            request.payload=std::move(*payload);
            return submit(request,"/machine/map",bytes(request.payload),deadline);
        }
        auto start_map() -> bool {
            auto payload=cm::encode_map_request(config_.identity->node,cm::MapRequestMode::stream,{},
                device_.discovery_key(),config_.device.advertised);
            if (!payload) return false;
            map_.payload=std::move(*payload);
            if (!submit(map_,"/machine/map",bytes(map_.payload),channel_.deadline)) return false;
            stream_=std::make_unique<Stream>(config_.identity->node,channel_.generation,map_.ticket.generation);
            stage_=Stage::map;
            return stream_->session.active();
        }
        auto collect(Request& req,std::size_t limit=cc::max_control_reply_bytes) -> std::expected<unsigned,int> {
            return req.collect(api_,client_.get(),limit);
        }
        auto startup() -> bool {
            auto status=collect(startup_,cm::max_json_bytes);
            if (!status) return false;
            if (!*status) return true;
            if (stage_==Stage::register_node) {
                registration_.reset();
                register_storage_.reset();
                auto reply=cm::parse_register(*status,startup_.response);
                if (!reply) {
                    fatal=*status==200 || action(wire_registration_reply,*status)==wire_stop;
                    return false;
                }
                auto login=reply->state==cm::RegistrationState::pending || reply->state==cm::RegistrationState::expired;
                std::string url;
                if (login && reply->auth_url.presence==cm::Presence::value && !json::read(url,reply->auth_url.json)) {
                    fatal=true;
                    return false;
                }
                if (std::ranges::any_of(url,[](unsigned char c){ return c<32 || c==127; })) {
                    fatal=true;
                    return false;
                }
                channel_.host.login(channel_.ip.context,login ? text(url) : nx_option_text{});
                config_.login_required(login,std::move(url));
                auto result=action(wire_registration_reply,*status,static_cast<int>(reply->state));
                if (result!=wire_proceed) { fatal=result==wire_stop; return false; }
                stage_=Stage::endpoints;
                return endpoints(startup_,channel_.deadline,true);
            }
            return updated(startup_,*status) && start_map();
        }
        auto updated(Request const& request,unsigned status) -> bool {
            auto result=action(wire_update_reply,status,0,request.response.size());
            if (result==wire_stop) fatal=true;
            return result==wire_proceed;
        }
        auto cert_request(std::uint64_t now) -> bool {
            if (pending_) {
                auto status=collect(certificate_);
                if (!status) return false;
                if (!*status && now<certificate_.deadline) return true;
                if (!*status) {
                    pending_->finish(NX_MESH_TIMEOUT);
                    pending_.reset();
                    return false;
                }
                auto result=cc::parse_set_dns_response(*status,certificate_.response);
                if (result) pending_->finish(NX_MESH_OK);
                else pending_->finish(certificate_status(result.error().error),result.error().status);
                pending_.reset();
            }
            while (auto job=config_.requests.next()) {
                if (job->deadline<=now) { job->finish(NX_MESH_TIMEOUT); continue; }
                auto req=config_.cert.prepare_dns01_request(job->domain,job->value,config_.identity->node);
                if (!req) { job->finish(certificate_status(req.error().error)); continue; }
                auto encoded=cc::encode_set_dns_request(*req);
                if (!encoded) { job->finish(certificate_status(encoded.error().error)); continue; }
                certificate_.payload=std::move(*encoded);
                if (!submit(certificate_,cc::set_dns_path,bytes(certificate_.payload),job->deadline)) {
                    job->finish(NX_MESH_DISCONNECTED);
                    continue;
                }
                pending_=std::move(*job);
                break;
            }
            return true;
        }

    public:
        bool fatal=false;
        Application(Config& config,Device& device,Channel& channel,ControlAuthority& authority)
            : config_(config),device_(device),channel_(channel),authority_(authority),api_(*channel.host.http),
              client_(api_.create((16u<<20)-cm::max_json_bytes-sizeof(Stream)-(256u<<10)),api_.destroy) {}
        ~Application() {
            client_.reset();
            if (pending_) pending_->finish(NX_MESH_DISCONNECTED);
        }
        Application(Application const&)=delete;
        auto operator=(Application const&) -> Application& = delete;
        auto start() -> bool {
            if (!client_) return false;
            auto decision=action(wire_open);
            if (decision==wire_proceed) {
                stage_=Stage::endpoints;
                return endpoints(startup_,channel_.deadline,true);
            }
            if (decision!=wire_register_again) { fatal=true; return false; }
            auto const& identity=*config_.identity;
            register_storage_=std::make_unique_for_overwrite<std::uint8_t[]>(16384);
            auto enrollment=identity.enrollment.empty() ? std::string_view{} :
                std::string_view(reinterpret_cast<char const*>(identity.enrollment.data()),identity.enrollment.size());
            auto wire=cm::encode_register({register_storage_.get(),16384},
                {identity.node,enrollment,config_.name,identity.platform,"Nexus",config_.ephemeral,config_.device.advertised});
            if (!wire) { fatal=true; return false; }
            registration_.emplace(std::move(*wire));
            return submit(startup_,"/machine/register",registration_->bytes(),channel_.deadline);
        }
        auto input(Bytes data) -> bool { return !api_.input(client_.get(),data.data(),data.size()); }
        auto output(Output out,std::size_t& size) -> bool { return !api_.output(client_.get(),out.data(),out.size(),&size); }
        auto deadline() const noexcept -> std::uint64_t {
            return std::min({startup_.deadline,map_.deadline,update_.deadline,certificate_.deadline});
        }
        auto drive(std::uint64_t now,auto&& install) -> bool {
            if (startup_.pending && (now>=startup_.deadline || !startup())) return false;
            if (stage_!=Stage::map) return true;
            if (now>=map_.deadline || now>=update_.deadline) return false;
            for (;;) {
                nx_http_message response{};
                if (api_.response(client_.get(),map_.ticket,&response) || (response.status && response.status!=200)) {
                    fatal=action(wire_map_failure,response.status)==wire_stop;
                    return false;
                }
                if (!response.body.size) {
                    if (response.remote_end) { (void)stream_->session.eof(); return false; }
                    break;
                }
                auto before=stream_->session.ordinal();
                auto result=stream_->session.feed(bytes({response.body.data,response.body.size}));
                if (result.error || result.consumed!=response.body.size) { fatal=true; return false; }
                if (auto rev=stream_->state.revision();rev && rev!=stream_->installed) {
                    if (!install(stream_->state,stream_->installed)) { fatal=true; return false; }
                    if (!stream_->installed && action(wire_map_installed)!=wire_proceed) return false;
                    stream_->installed=rev;
                }
                if (api_.consume(client_.get(),map_.ticket,result.consumed)) return false;
                if (stream_->state.ready() && stream_->session.ordinal()!=before) map_.deadline=now+90*second;
            }
            if (update_.pending) {
                auto status=collect(update_);
                if (!status || (*status && !updated(update_,*status))) return false;
            }
            if (!update_.pending && advertised_!=device_.mapping() && !endpoints(update_,now+5*second,false)) return false;
            return cert_request(now);
        }
    };
}
