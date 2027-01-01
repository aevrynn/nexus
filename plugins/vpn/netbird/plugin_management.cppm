module;
#include <nexus/protocol_mesh.h>
export module plugin.netbird.management;
import std;
import plugin.sdk.box;
import plugin.sdk.bytes;
import plugin.netbird.protocol;

export namespace netbird::management {
    inline constexpr std::string_view server_key_rpc="/management.ManagementService/GetServerKey";
    inline constexpr std::string_view login_rpc="/management.ManagementService/Login";
    inline constexpr std::string_view sync_rpc="/management.ManagementService/Sync";
    inline constexpr std::string_view device_rpc="/management.ManagementService/GetDeviceAuthorizationFlow";

    [[nodiscard]] inline auto parse_server_key(Bytes record) noexcept -> std::optional<Key> {
        protobuf::Reader reader(record);
        std::optional<Key> key;
        while (auto field=reader.next()) {
            if (field->number!=1) continue;
            if (field->wire!=2 || key ||
                !nexus::bytes::decode_base64_exact(protobuf::text(field->data),key.emplace()) || *key==Key{})
                return {};
        }
        return reader.complete() ? key : std::nullopt;
    }

    struct Metadata {
        std::string_view hostname, platform, version;
        auto encode() const -> Buffer {
            Buffer output;
            protobuf::append(output,1,hostname);
            protobuf::append(output,2,platform);
            protobuf::append(output,5,platform);
            protobuf::append(output,7,version);
            protobuf::append(output,18,1u); // Source prefixes.
            protobuf::append(output,18,2u); // IPv6 overlay.
            return output;
        }
    };

    class Identity {
        nx_key_services_v1 const& keys_;
        std::string public_key_;
        nexus::box::SharedKey shared_;

        auto envelope(Bytes clear) const -> std::optional<Buffer> {
            constexpr auto nonce=nexus::box::nonce_size;
            constexpr auto tag=nexus::box::tag_size;
            if (clear.size()>nexus::box::max_message_size) return {};
            Buffer sealed(nonce+tag+clear.size());
            auto out=std::span(sealed);
            if (keys_.host->secure_random(sealed.data(),nonce) ||
                !shared_.seal_to(out.subspan(nonce),out.first(nonce),clear)) return {};
            Buffer result;
            result.reserve(public_key_.size()+sealed.size()+12);
            protobuf::append(result,1,public_key_);
            protobuf::append(result,2,sealed);
            return result;
        }
    public:
        Identity(nx_key_services_v1 const& keys,std::string public_key,nexus::box::SharedKey shared)
            : keys_(keys),public_key_(std::move(public_key)),shared_(std::move(shared)) {}
        [[nodiscard]] static auto establish(nx_key_services_v1 const& keys,Bytes local,Key const& local_public,
                                            Key const& server) -> std::optional<Identity> {
            auto derived=nexus::box::SharedKey::derive(keys,local,server);
            if (!derived || server==local_public) return {};
            return Identity(keys,nexus::bytes::encode_base64(local_public),std::move(*derived));
        }
        [[nodiscard]] auto login(Metadata const& metadata,std::string_view setup_key,Bytes auth_public,
                                 std::string_view jwt={}) const
            -> std::optional<Buffer> {
            if (setup_key.size()>4096 || jwt.size()>12000 || (!auth_public.empty() && auth_public.size()!=32)) return {};
            Buffer request;
            request.reserve(setup_key.size()+metadata.hostname.size()+metadata.platform.size()*2+
                            metadata.version.size()+auth_public.size()+jwt.size()+128);
            struct Wipe {
                Buffer& bytes;
                ~Wipe() { nexus::bytes::cleanse(bytes); }
            } wipe{request};
            if (!setup_key.empty()) protobuf::append(request,1,setup_key);
            protobuf::append(request,2,metadata.encode());
            if (!jwt.empty()) protobuf::append(request,3,jwt);
            Buffer peer;
            protobuf::append(peer,2,public_key_);
            if (!auth_public.empty()) protobuf::append(peer,3,auth_public);
            protobuf::append(request,4,peer);
            return envelope(request);
        }
        [[nodiscard]] auto device() const -> std::optional<Buffer> { return envelope({}); }
        [[nodiscard]] auto sync(Metadata const& metadata) const -> std::optional<Buffer> {
            Buffer request;
            protobuf::append(request,1,metadata.encode());
            return envelope(request);
        }
        [[nodiscard]] auto open(Bytes record) const -> std::optional<Buffer> {
            protobuf::Reader reader(record);
            std::optional<Bytes> sealed;
            while (auto field=reader.next()) {
                if (field->number!=2) continue;
                if (field->wire!=2 || sealed) return {};
                sealed=field->data;
            }
            constexpr auto nonce=nexus::box::nonce_size;
            constexpr auto overhead=nonce+nexus::box::tag_size;
            if (!reader.complete() || !sealed || sealed->size()<overhead ||
                sealed->size()-overhead>nexus::box::max_message_size) return {};
            Buffer result(sealed->size()-overhead);
            if (!shared_.open_to(result,sealed->first(nonce),sealed->subspan(nonce))) {
                nexus::bytes::cleanse(result);
                return {};
            }
            return result;
        }
    };

    // Uncompressed gRPC records. The span at ready remains valid until reset.
    // The caller can consume one HTTP DATA segment without retaining it.
    class Records {
    public:
        enum class Status { incomplete,ready,invalid };
        struct Step { std::size_t consumed; Status status; };
    private:
        std::array<std::uint8_t,5> header_{};
        std::size_t header_used_=0, received_=0;
        Buffer payload_;
        Status status_=Status::incomplete;
        static constexpr auto limit=nexus::box::max_message_size+4096;
    public:
        [[nodiscard]] auto feed(Bytes input) -> Step {
            if (status_!=Status::incomplete) return {0,status_};
            std::size_t consumed=0;
            if (header_used_!=header_.size()) {
                auto take=std::min(input.size(),header_.size()-header_used_);
                std::ranges::copy(input.first(take),header_.begin()+header_used_);
                header_used_+=take;
                if (header_used_!=header_.size()) return {take,status_};
                input=input.subspan(take);
                consumed=take;
                std::uint32_t length=0;
                for (auto byte:std::span(header_).subspan(1)) length=(length<<8)|byte;
                if (header_.front() || length>limit) {
                    status_=Status::invalid;
                    return {consumed,status_};
                }
                payload_.resize(length);
            }
            auto take=std::min(input.size(),payload_.size()-received_);
            std::ranges::copy(input.first(take),payload_.begin()+received_);
            received_+=take;
            if (received_==payload_.size()) status_=Status::ready;
            return {consumed+take,status_};
        }
        [[nodiscard]] auto payload() const noexcept -> Bytes { return payload_; }
        [[nodiscard]] auto at_boundary() const noexcept -> bool { return header_used_==0; }
        auto reset() noexcept -> void {
            header_used_=received_=0;
            status_=Status::incomplete;
            payload_.clear();
        }
        [[nodiscard]] static auto frame(Bytes data) -> std::optional<Buffer> {
            if (data.size()>limit) return {};
            auto size=static_cast<std::uint32_t>(data.size());
            Buffer bytes;
            bytes.reserve(5+data.size());
            bytes.push_back(0);
            for (int shift=24;shift>=0;shift-=8) bytes.push_back(static_cast<std::uint8_t>(size>>shift));
            bytes.insert(bytes.end(),data.begin(),data.end());
            return bytes;
        }
    };

    // One RPC on a verified h2 channel. The owner drives connection input
    // and output on the same executor and keeps this object through release.
    // Every message is delivered before the terminal status is reported.
    class Rpc {
        nx_mesh_http_v2 const& http_;
        nx_mesh_request request_{};
        Buffer payload_;
        Records records_;
        bool submitted_=false, finished_=false;
        bool headers_checked_=false;
        bool end_=true;
        std::optional<unsigned> status_;

        static auto content_type(void* value,nx_http_field field) noexcept -> int {
            std::string_view name(field.name.data,field.name.size);
            if (name!="content-type") return 0;
            auto& present=*static_cast<bool*>(value);
            std::string_view type(field.value.data,field.value.size);
            if (present || (type!="application/grpc" && type!="application/grpc+proto")) return -1;
            present=true;
            return 0;
        }
        static auto grpc_status(void* value,nx_http_field field) noexcept -> int {
            std::string_view name(field.name.data,field.name.size);
            if (name!="grpc-status") return 0;
            auto& result=*static_cast<std::optional<unsigned>*>(value);
            if (result || !field.value.size || field.value.size>2) return -1;
            auto end=field.value.data+field.value.size;
            auto parsed=std::from_chars(field.value.data,end,result.emplace());
            return parsed.ec==std::errc{} && parsed.ptr==end && *result<=16 ? 0 : -1;
        }
        static auto text(std::string_view value) noexcept -> nx_http_text { return {value.data(),value.size()}; }
    public:
        explicit Rpc(nx_mesh_http_v2 const& http) noexcept : http_(http) {}
        Rpc(Rpc const&)=delete;
        auto operator=(Rpc const&) -> Rpc& = delete;

        [[nodiscard]] auto start(nx_mesh_http* http,std::string_view authority,std::string_view path,Bytes protobuf,
                                 std::span<nx_http_field const> extra={},bool end=true)
            -> bool {
            if (submitted_ || finished_ || extra.size()>8) return false;
            if (end || !protobuf.empty()) {
                auto frame=Records::frame(protobuf);
                if (!frame) return false;
                payload_=std::move(*frame);
            }
            std::array<nx_http_field,11> headers{{
                {text("content-type"),text("application/grpc")},{text("te"),text("trailers")},
                {text("grpc-accept-encoding"),text("identity")},
            }};
            std::ranges::copy(extra,headers.begin()+3);
            nx_http_message message{
                .method=text("POST"),.target=text(path),.authority=text(authority),.scheme=text("https"),
                .headers=headers.data(),.count=3+extra.size(),
                .body={reinterpret_cast<char const*>(payload_.data()),payload_.size()},.version=2,.secure=1,
            };
            if (http_.submit(http,&message,end,&request_)) return false;
            end_=end;
            submitted_=true;
            return true;
        }

        [[nodiscard]] auto collect(nx_mesh_http* http,auto&& receive, nx_mesh_field inspect=nullptr,void* context=nullptr)
            -> std::expected<std::optional<unsigned>,int> {
            if (!submitted_) return std::unexpected(-1);
            if (finished_) return status_;
            constexpr auto failed=std::unexpected(-1);
            if (!payload_.empty()) {
                auto consumed=http_.tx_consumed(http,request_);
                if (consumed<0) return failed;
                if (consumed==1) payload_.clear();
            }
            while (true) {
                nx_http_message response{};
                if (http_.response(http,request_,&response)) return failed;
                if (!response.status) return std::nullopt;
                if (response.status!=200) return failed;
                if (!headers_checked_) {
                    bool type=false;
                    if (http_.fields(http,request_,0,content_type,&type) || !type ||
                        (inspect && http_.fields(http,request_,0,inspect,context))) return failed;
                    headers_checked_=true;
                }
                if (!response.body.size) {
                    if (!response.remote_end || (end_ && !response.close)) return std::nullopt;
                    if (!records_.at_boundary()) return failed;
                    if (!status_) {
                        if (http_.fields(http,request_,0,grpc_status,&status_) ||
                            http_.fields(http,request_,1,grpc_status,&status_) || !status_) return failed;
                    }
                    if (!end_) { finished_=true; return status_; }
                    auto released=http_.release(http,request_);
                    if (released<0) return failed;
                    finished_=released==1;
                    return finished_ ? status_ : std::nullopt;
                }
                auto bytes=Bytes(reinterpret_cast<std::uint8_t const*>(response.body.data),response.body.size);
                auto step=records_.feed(bytes);
                if (step.status==Records::Status::invalid || !step.consumed || http_.consume(http,request_,step.consumed))
                    return failed;
                if (step.status==Records::Status::ready) {
                    if (!receive(records_.payload())) return failed;
                    records_.reset();
                }
            }
        }
    };

    // Owns the GetServerKey, Login and Sync calls for one management channel.
    // Callers provide a new client after channel retirement and publish map
    // changes only from the accepted Sync callback.
    class Client {
        static constexpr std::uint64_t rpc_timeout=10'000'000'000;
        static constexpr std::uint64_t probe_interval=60'000'000'000;
        enum class Stage { key,login,register_node,device,wait_token,register_token,sync };
        nx_mesh_http_v2 const& http_;
        nx_key_services_v1 const& keys_;
        std::string authority_;
        Metadata metadata_;
        Bytes node_secret_, auth_public_;
        Key node_public_;
        std::string_view setup_key_;
        std::optional<Identity> identity_;
        std::optional<Key> server_;
        Buffer login_response_;
        std::optional<Rpc> rpc_;
        std::optional<Rpc> probe_;
        std::unique_ptr<nx_mesh_http,decltype(nx_mesh_http_v2::destroy)> connection_;
        std::uint64_t deadline_=0;
        std::uint64_t next_probe_=0,probe_deadline_=0;
        Stage stage_=Stage::key;
        unsigned replies_=0;

        auto start(Stage next,std::uint64_t now,std::string_view jwt={}) -> bool {
            std::string_view path;
            std::optional<Buffer> payload;
            switch (next) {
                case Stage::key:
                    path=server_key_rpc;
                    payload.emplace();
                    break;
                case Stage::login:
                case Stage::register_node:
                case Stage::register_token:
                    path=login_rpc;
                    payload=identity_->login(metadata_,next==Stage::register_node ? setup_key_ : std::string_view{},
                                             auth_public_,jwt);
                    break;
                case Stage::device:
                    path=device_rpc;
                    payload=identity_->device();
                    break;
                case Stage::wait_token: return false;
                case Stage::sync:
                    path=sync_rpc;
                    payload=identity_->sync(metadata_);
                    break;
            }
            if (!payload) return false;
            rpc_.emplace(http_);
            if (!rpc_->start(connection_.get(),authority_,path,*payload)) return false;
            stage_=next;
            nexus::bytes::cleanse(login_response_);
            login_response_.clear();
            replies_=0;
            deadline_=now+rpc_timeout;
            return true;
        }

    public:
        Client(nx_mesh_http_v2 const& http,nx_key_services_v1 const& keys,std::string authority,
               Metadata metadata,Bytes node_secret,Key const& node_public,std::string_view setup_key,Bytes auth_public)
            : http_(http),keys_(keys),authority_(std::move(authority)),metadata_(metadata),
              node_secret_(node_secret),auth_public_(auth_public),node_public_(node_public),setup_key_(setup_key),
              connection_(http.create(6u*1024u*1024u),http.destroy) {}
        Client(Client const&)=delete;
        auto operator=(Client const&) -> Client& = delete;
        ~Client() { nexus::bytes::cleanse(login_response_); }

        // Login and Sync deliver separately authenticated protobuf documents.
        // The channel owner owns publication, authorization and retries.
        [[nodiscard]] auto step(nx_mesh_event& event,auto&& login,auto&& sync,auto&& rejected,auto&& device,
                                auto&& token,auto&& wake) -> int {
            if (!connection_) return NX_MESH_CLOSE;
            if (event.kind==NX_MESH_CONNECTED)
                return start(Stage::key,event.now_ns) ? NX_MESH_IDLE : NX_MESH_CLOSE;
            if (event.now_ns>=deadline_ || (probe_ && event.now_ns>=probe_deadline_)) return NX_MESH_CLOSE;
            if (stage_==Stage::wait_token && event.kind==NX_MESH_WRITE) {
                auto jwt=token();
                if (!jwt || (!jwt->empty() && !start(Stage::register_token,event.now_ns,*jwt))) return NX_MESH_CLOSE;
            }
            auto keepalive=[&] {
                if (probe_) return probe_deadline_;
                return next_probe_ ? next_probe_ : std::numeric_limits<std::uint64_t>::max();
            };
            event.deadline_ns=std::min(deadline_,keepalive());
            if (event.kind==NX_MESH_SENT) return NX_MESH_IDLE;
            if (event.kind==NX_MESH_WRITE) {
                if (next_probe_ && !probe_ && event.now_ns>=next_probe_) {
                    if (!probe_.emplace(http_).start(connection_.get(),authority_,server_key_rpc,{}))
                        return NX_MESH_CLOSE;
                    probe_deadline_=event.now_ns+rpc_timeout;
                    event.deadline_ns=std::min(deadline_,probe_deadline_);
                }
                auto result=http_.output(connection_.get(),event.output,event.capacity,&event.written);
                return result ? NX_MESH_CLOSE : event.written ? NX_MESH_TRANSFER : NX_MESH_IDLE;
            }
            if (event.kind!=NX_MESH_INPUT || http_.input(connection_.get(),event.input,event.length))
                return NX_MESH_CLOSE;
            if (stage_==Stage::wait_token) { wake(); return NX_MESH_IDLE; }
            if (!rpc_) return NX_MESH_CLOSE;
            auto status=rpc_->collect(connection_.get(),[&](Bytes message) {
                if (stage_!=Stage::sync && replies_++) return false;
                if (stage_==Stage::key) {
                    server_=parse_server_key(message);
                    return server_.has_value();
                }
                auto clear=identity_->open(message);
                if (!clear) return false;
                if (stage_==Stage::sync) {
                    deadline_=std::numeric_limits<std::uint64_t>::max();
                    next_probe_=event.now_ns+probe_interval;
                    struct Wipe {
                        Buffer& bytes;
                        ~Wipe() { nexus::bytes::cleanse(bytes); }
                    } wipe{*clear};
                    return sync(Bytes(*clear));
                }
                login_response_=std::move(*clear);
                return true;
            });
            if (!status) return NX_MESH_CLOSE;
            if (probe_) {
                auto result=probe_->collect(connection_.get(),[](Bytes message){return parse_server_key(message).has_value();});
                if (!result) return NX_MESH_CLOSE;
                if (*result) {
                    if (**result) return NX_MESH_CLOSE;
                    probe_.reset();
                    next_probe_=event.now_ns+probe_interval;
                }
            }
            if (!*status) { wake(); return NX_MESH_IDLE; }
            auto code=**status;
            if (stage_==Stage::key && code==0 && server_) {
                auto established=Identity::establish(keys_,node_secret_,node_public_,*server_);
                if (!established) return NX_MESH_CLOSE;
                identity_.emplace(std::move(*established));
                if (!start(Stage::login,event.now_ns)) return NX_MESH_CLOSE;
            } else if (stage_==Stage::login && (code==7 || code==16) && !setup_key_.empty()) {
                if (!start(Stage::register_node,event.now_ns)) return NX_MESH_CLOSE;
            } else if ((stage_==Stage::login || stage_==Stage::register_node) &&
                       (code==7 || code==16 || (stage_==Stage::register_node && (code==3 || code==9)))) {
                rejected();
                if (!start(Stage::device,event.now_ns)) return NX_MESH_CLOSE;
            } else if (stage_==Stage::device && code==0 && replies_==1) {
                if (!device(Bytes(login_response_))) return NX_MESH_CLOSE;
                rpc_.reset();
                nexus::bytes::cleanse(login_response_);
                login_response_.clear();
                stage_=Stage::wait_token;
                deadline_=event.now_ns+3'660'000'000'000ull;
            } else if ((stage_==Stage::login || stage_==Stage::register_node || stage_==Stage::register_token) &&
                       code==0 && replies_==1) {
                if (!login(Bytes(login_response_)) || !start(Stage::sync,event.now_ns)) return NX_MESH_CLOSE;
            } else {
                if (stage_!=Stage::key && (code==7 || code==16 ||
                    (stage_==Stage::register_node && (code==3 || code==9)))) rejected();
                return NX_MESH_CLOSE;
            }
            wake();
            return NX_MESH_IDLE;
        }
    };
}
