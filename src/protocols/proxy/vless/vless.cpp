module;
#include "../../../../include/nexus/protocol_plugin.h"
extern "C" const nx_protocol_v3* nx_builtin_vless(void);
module vless;
import std;
import crypto;
import utility;

namespace vless {
    auto parse_user_id(std::string_view text) -> std::optional<std::array<std::uint8_t,16>> {
        if (text.size()!=36) return {};
        auto hex=[](char c) -> int {
            if (c>='0' && c<='9') return c-'0';
            if (c>='a' && c<='f') return c-'a'+10;
            if (c>='A' && c<='F') return c-'A'+10;
            return -1;
        };
        std::array<std::uint8_t,16> result{};
        std::size_t offset=0;
        for (auto& byte : result) {
            if (offset==8 || offset==13 || offset==18 || offset==23) {
                if (text[offset++]!='-') return {};
            }
            auto high=hex(text[offset++]), low=hex(text[offset++]);
            if (high<0 || low<0) return {};
            byte=static_cast<std::uint8_t>((high<<4)|low);
        }
        return result;
    }
    namespace {
        auto codec() noexcept -> nx_mux_requests_v1 const* {
            static auto const* table = []() -> nx_mux_requests_v1 const* {
                auto api = nx_builtin_vless();
                if (!api || api->version != NX_PROTOCOL_ABI ||
                    !nx_protocol_v3_has(api,offsetof(nx_protocol_v3,mux),sizeof(api->mux)) ||
                    !(api->capabilities & NX_MUX_CODEC) || !nx_mux_valid(api->mux) ||
                    std::string_view(api->mux->name) != "vless") return nullptr;
                auto requests = api->mux->requests;
                return requests && requests->key_bytes == sizeof(UserId) && requests->max_header == 533 ? requests : nullptr;
            }();
            return table;
        }
        using Encoded = std::expected<std::vector<std::uint8_t>,EncodeError>;
        auto encode(UserId const& user, std::uint8_t flags, TcpRequest const* target = nullptr) -> Encoded {
            auto table = codec();
            if (!table) return std::unexpected(EncodeError::invalid_address);
            nx_mux_request request{.key=user.data(), .flags=flags};
            std::size_t size = flags & NX_MUX_VISION ? 37 : 19;
            if (target) {
                if (target->address.size()>255) return std::unexpected(EncodeError::invalid_address);
                switch (target->kind) {
                    case AddressKind::ipv4: request.family=4; break;
                    case AddressKind::ipv6: request.family=6; break;
                    case AddressKind::domain: request.family=0; break;
                    default: return std::unexpected(EncodeError::invalid_address);
                }
                request.port=target->port;
                request.address=target->address.data();
                request.length=target->address.size();
                size+=3+(!request.family)+request.length;
            }
            std::vector<std::uint8_t> output(size);
            std::size_t written=0;
            int status=table->write(&request,output.data(),size,&written);
            if (status==NX_MUX_PORT) return std::unexpected(EncodeError::invalid_port);
            if (status!=NX_READY || written!=size) return std::unexpected(EncodeError::invalid_address);
            return output;
        }
        auto decode(std::span<std::uint8_t const> input, unsigned allowed, nx_mux_request& request,
                    std::size_t& used) noexcept -> HeaderStatus {
            auto table = codec();
            if (!table) return HeaderStatus::malformed;
            int status = table->read(input.data(),input.size(),allowed,&request,&used);
            if (status==NX_READ && input.size()<table->max_header) return HeaderStatus::incomplete;
            if (status==NX_MUX_UNSUPPORTED) return HeaderStatus::unsupported;
            if (status!=NX_READY || used<19 || used>input.size() || used>table->max_header ||
                request.key!=input.data()+1 || (request.flags & ~allowed)) return HeaderStatus::malformed;
            auto cmd = request.flags & ~NX_MUX_VISION;
            if ((allowed & NX_MUX_VISION) && !(allowed & NX_MUX_ALLOW_PLAIN) && !(request.flags & NX_MUX_VISION))
                return HeaderStatus::malformed;
            if (cmd==NX_MUX_OPEN) return HeaderStatus::accepted;
            if ((cmd!=NX_MUX_TCP && cmd!=NX_MUX_UDP) || !request.length || request.length>255 ||
                request.length>used-19 || request.address!=input.data()+(used-request.length) ||
                (request.family!=0 && request.family!=4 && request.family!=6) ||
                (request.family==4 && request.length!=4) || (request.family==6 && request.length!=16))
                return HeaderStatus::malformed;
            return HeaderStatus::accepted;
        }
        auto target(nx_mux_request const& r, UserId const& user) -> TcpRequest {
            auto kind = r.family==4 ? AddressKind::ipv4 : r.family==6 ? AddressKind::ipv6 : AddressKind::domain;
            return {user,kind,r.port,{r.address,r.address+r.length},(r.flags&NX_MUX_UDP) ? TargetCommand::udp : TargetCommand::tcp};
        }
        auto parse_target_request(std::span<std::uint8_t const> input, unsigned allowed) -> RequestResult {
            nx_mux_request r{};
            std::size_t used=0;
            auto status=decode(input,allowed,r,used);
            if (status!=HeaderStatus::accepted) return {status};
            UserId id;
            std::copy_n(r.key,id.size(),id.begin());
            return {status,used,target(r,id)};
        }
    }

    auto encode_tcp_request(TcpRequest const& request) -> Encoded {
        return encode(request.user,NX_MUX_TCP,&request);
    }
    auto encode_udp_request(TcpRequest const& request) -> Encoded {
        return encode(request.user,NX_MUX_UDP,&request);
    }
    auto encode_vision_tcp_request(TcpRequest const& request) -> Encoded {
        return encode(request.user,NX_MUX_TCP|NX_MUX_VISION,&request);
    }
    auto parse_tcp_request(std::span<std::uint8_t const> input) -> RequestResult {
        return parse_target_request(input,NX_MUX_TCP);
    }
    auto parse_vision_tcp_request(std::span<std::uint8_t const> input) -> RequestResult {
        return parse_target_request(input,NX_MUX_TCP|NX_MUX_VISION);
    }
    auto encode_mux_request(UserId const& user,bool vision) -> std::vector<std::uint8_t> {
        auto result=encode(user,NX_MUX_OPEN|(vision ? NX_MUX_VISION : 0));
        return result ? std::move(*result) : std::vector<std::uint8_t>{};
    }
    auto parse_mux_request(std::span<std::uint8_t const> input,bool vision) -> MuxRequestResult {
        nx_mux_request r{};
        std::size_t used=0;
        auto status=decode(input,NX_MUX_OPEN|(vision ? NX_MUX_VISION : 0),r,used);
        if (status!=HeaderStatus::accepted) return {status};
        UserId user;
        std::copy_n(r.key,user.size(),user.begin());
        return {status,used,user};
    }
    auto parse_response(std::span<std::uint8_t const> input) -> ResponseResult {
        if (input.size()<2) return {};
        if (input[0]!=0) return {HeaderStatus::unsupported};
        auto const total = std::size_t{2} + input[1];
        if (input.size()<total) return {};
        return {HeaderStatus::accepted,total};
    }
    auto encode_response() noexcept -> std::array<std::uint8_t,2> { return {0,0}; }
    namespace {
        auto hash_user_id(UserId const& id, std::uint64_t seed) noexcept -> std::uint64_t {
            std::uint64_t lo = 0, hi = 0;
            std::memcpy(&lo, id.data(), 8);
            std::memcpy(&hi, id.data() + 8, 8);
            return utility::splitmix64(lo ^ seed) ^ utility::splitmix64(hi ^ (seed * 0x9e3779b97f4a7c15ULL + 1u));
        }
        auto ct_equal_uuid(UserId const& a, UserId const& b) noexcept -> bool {
            return crypto::constant_time_equal(a, b);
        }
        auto make_table_seed() noexcept -> std::uint64_t {
            std::uint64_t seed = 0;
            if (crypto::random_bytes(std::span<std::uint8_t>(reinterpret_cast<std::uint8_t*>(&seed), sizeof(seed))))
                return seed;
            seed = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count());
            return utility::splitmix64(seed);
        }
    }
    UserTable::~UserTable() {
        for (auto& u : users_) crypto::cleanse(u);
    }
    auto UserTable::create(std::span<UserId const> users)
        -> std::expected<std::shared_ptr<UserTable const>,std::string> {
        if (users.empty() || users.size() >= (std::size_t{1} << 30))
            return std::unexpected("VLESS requires at least one user");
        std::size_t cap = 4;
        while (cap < users.size() * 2) cap <<= 1;
        auto const seed = make_table_seed();
        std::vector<std::uint32_t> buckets(cap, kEmpty);
        std::size_t const mask = cap - 1;
        for (std::size_t i = 0; i < users.size(); ++i) {
            auto slot = static_cast<std::size_t>(hash_user_id(users[i], seed)) & mask;
            while (buckets[slot] != kEmpty) {
                if (ct_equal_uuid(users[buckets[slot]], users[i]))
                    return std::unexpected("duplicate VLESS user");
                slot = (slot + 1) & mask;
            }
            buckets[slot] = static_cast<std::uint32_t>(i);
        }
        return std::shared_ptr<UserTable const>(
            new UserTable(std::vector<UserId>(users.begin(), users.end()), std::move(buckets), seed));
    }
    auto UserTable::find(UserId const& identity) const noexcept -> std::optional<std::size_t> {
        if (buckets_.empty()) return std::nullopt;
        std::size_t const mask = buckets_.size() - 1;
        auto slot = static_cast<std::size_t>(hash_user_id(identity, seed_)) & mask;
        while (buckets_[slot] != kEmpty) {
            auto const idx = buckets_[slot];
            if (ct_equal_uuid(users_[idx], identity)) return idx;
            slot = (slot + 1) & mask;
        }
        return std::nullopt;
    }
    ServerHandshake::ServerHandshake(std::shared_ptr<UserTable const> users, bool vision) noexcept
        : users_(std::move(users)), vision_(vision) {}
    ServerHandshake::~ServerHandshake() {
        crypto::cleanse(header_);
        if (request_) crypto::cleanse(request_->user);
        if (mux_user_) crypto::cleanse(*mux_user_);
    }
    auto ServerHandshake::create(std::span<UserId const> users) -> std::expected<ServerHandshake,std::string> {
        auto table = UserTable::create(users);
        if (!table) return std::unexpected(std::move(table.error()));
        return ServerHandshake(std::move(*table), false);
    }
    auto ServerHandshake::create_shared(std::shared_ptr<UserTable const> users) -> std::expected<ServerHandshake,std::string> {
        if (!users || users->size() == 0) return std::unexpected("VLESS requires at least one user");
        return ServerHandshake(std::move(users), false);
    }
    auto ServerHandshake::create_vision(std::span<UserId const> users) -> std::expected<ServerHandshake,std::string> {
        auto result=create(users);
        if (result) result->vision_=true;
        return result;
    }
    auto ServerHandshake::create_vision_shared(std::shared_ptr<UserTable const> users) -> std::expected<ServerHandshake,std::string> {
        if (!users || users->size() == 0) return std::unexpected("VLESS requires at least one user");
        return ServerHandshake(std::move(users), true);
    }
    auto ServerHandshake::allow_mux() noexcept -> bool {
        if (status_!=ServerStatus::reading || length_) return false;
        mux_allowed_=true; return true;
    }
    auto ServerHandshake::allow_udp() noexcept -> bool {
        if (vision_ || status_!=ServerStatus::reading || length_) return false;
        udp_allowed_=true; return true;
    }
    auto ServerHandshake::allow_plain_fallback() noexcept -> bool {
        if (!vision_ || status_!=ServerStatus::reading || length_) return false;
        plain_fallback_=true; udp_allowed_=true; return true;
    }
    auto ServerHandshake::feed(std::span<std::uint8_t const> bytes) -> ServerStep {
        if (status_!=ServerStatus::reading || bytes.empty()) return {status_,0};
        auto allowed=NX_MUX_TCP | (udp_allowed_ ? NX_MUX_UDP : 0) | (mux_allowed_ ? NX_MUX_OPEN : 0) |
            (vision_ ? NX_MUX_VISION : 0) | (plain_fallback_ ? NX_MUX_ALLOW_PLAIN : 0);
        // Decode directly from the first read. Only fragmented requests need a
        // retained prefix. A coalesced payload always stays with the caller.
        auto part=bytes.first(std::min(bytes.size(),header_.size()-length_));
        if (length_) std::copy(part.begin(),part.end(),header_.begin()+length_);
        auto prefix=length_ ? std::span<std::uint8_t const>(header_).first(length_+part.size()) : part;
        nx_mux_request r{};
        std::size_t used=0;
        auto status=decode(prefix,allowed,r,used);
        if (status==HeaderStatus::incomplete) {
            if (!length_) std::copy(part.begin(),part.end(),header_.begin());
            length_+=part.size();
            return {status_,part.size()};
        }
        status_=ServerStatus::rejected;
        if (status!=HeaderStatus::accepted || used<=length_) return {status_,0};
        UserId user;
        std::copy_n(r.key,user.size(),user.begin());
        if (users_ && users_->find(user)) {
            negotiated_vision_=(r.flags&NX_MUX_VISION)!=0;
            if (r.flags&NX_MUX_OPEN) mux_user_=user;
            else request_=target(r,user);
            status_=ServerStatus::dialing;
        }
        crypto::cleanse(user);
        return {status_,used-length_};
    }
    auto ServerHandshake::request() const noexcept -> TcpRequest const* {
        return request_ ? &*request_ : nullptr;
    }
    auto ServerHandshake::mux_user() const noexcept -> UserId const* {
        return mux_user_ ? &*mux_user_ : nullptr;
    }
    auto ServerHandshake::complete_dial(bool connected) -> std::optional<std::array<std::uint8_t,2>> {
        if (status_!=ServerStatus::dialing) return {};
        status_=connected ? ServerStatus::established : ServerStatus::rejected;
        if (!connected) { request_.reset(); mux_user_.reset(); return {}; }
        return encode_response();
    }
}
