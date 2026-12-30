export module websocket.handshake;
import std;
import encoding.base64;
import httpupgrade;
import http.header;
import http.connect;
import net.socket_stream;
import crypto;
import capy;

export namespace websocket {
    using Clock=std::chrono::steady_clock;
    using Violation=httpupgrade::Status;
    using UpgradeFailure=httpupgrade::Status;
    struct UpgradeReady {
        std::size_t prefetched=0;
        std::vector<std::uint8_t> early_data;
        bool stream_fin = false;
    };

    namespace detail {
        inline auto decode_base64url(std::string_view input,std::size_t max_bytes)
            -> std::optional<std::vector<std::uint8_t>> {
            return encoding::decode_base64url(input, true, max_bytes);
        }

        inline auto proof(std::string_view key) -> std::optional<std::string> {
            constexpr std::string_view guid="258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
            std::array<char,24+guid.size()> input;
            if (key.size()!=24) return {};
            std::ranges::copy(key,input.begin());
            std::ranges::copy(guid,input.begin()+24);
            std::array<std::uint8_t,20> hash;
            unsigned length=0;
            if (!boringssl::EVP_Digest(input.data(),input.size(),hash.data(),&length,
                boringssl::EVP_sha1(),nullptr) || length!=hash.size()) return {};
            return encoding::encode_base64(hash);
        }

        inline constexpr std::string_view fin_header = "X-Stream-Fin";
        inline constexpr std::string_view fin_offer = "X-Stream-Fin: offer-v1\r\n";
        inline constexpr std::string_view fin_accept = "X-Stream-Fin: accept-v1\r\n";

        struct ValidationResult {
            std::string_view token;
            std::optional<std::string_view> early_header_value;
            bool stream_fin = false;
        };

        inline auto validation(std::string_view wire,bool client,std::string_view expected,
            std::string_view early_header_name={}) -> std::optional<ValidationResult> {
            using httpupgrade::detail::equal_ci;
            std::optional<std::string_view> token;
            std::optional<std::string_view> early_val;
            bool version=false, fin_seen=false, stream_fin=false;
            std::string_view remaining=http::inspect_header(wire).field_lines;
            std::size_t count=0;
            for (;;) {
                auto entry=httpupgrade::detail::next_ws_header(remaining,count,client ? std::string_view{} : early_header_name);
                if (entry.status==http::HeaderFieldStatus::end) break;
                if (entry.status!=http::HeaderFieldStatus::field) return {};
                auto [name,value]=entry.field;
                if (equal_ci(name,client ? "sec-websocket-accept" : "sec-websocket-key")) {
                    if (token) return {};
                    token=value;
                } else if (!client && equal_ci(name,"sec-websocket-version")) {
                    if (version || value!="13") return {};
                    version=true;
                } else if (!client && !early_header_name.empty() && equal_ci(name,early_header_name)) {
                    if (early_val) return {};
                    early_val=value;
                } else if (equal_ci(name,fin_header)) {
                    if (fin_seen) return {};
                    fin_seen=true;
                    stream_fin=value==(client ? "accept-v1" : "offer-v1");
                } else if (client && name.size()>=14 && equal_ci(name.substr(0,14),"sec-websocket-") &&
                           !equal_ci(name,"sec-websocket-protocol") && !equal_ci(name,"sec-websocket-extensions")) {
                    return {};
                }
            }
            if (!token) return {};
            if (client) return *token==expected ? std::optional<ValidationResult>{{*token,{},stream_fin}} : std::nullopt;
            std::array<std::uint8_t,16> decoded;
            if (!version || !encoding::decode_base64_exact({token->data(),token->size()},decoded)) return {};
            return ValidationResult{*token,early_val,stream_fin};
        }

        template<class Stream>
        auto write_upgrade(Stream& stream,httpupgrade::Profile const& profile,std::string_view fields,
            Clock::time_point deadline) -> capy::task<bool> {
            auto base=profile.wire();
            if (base.size()+fields.size()>http::max_header_bytes) co_return false;
            std::string request(base.substr(0,base.size()-2));
            request.append(fields);
            request+="\r\n";
            co_return co_await stream.send({reinterpret_cast<std::uint8_t const*>(request.data()),request.size()},deadline);
        }
    }

    template<class Stream>
    auto upgrade_early(Stream& stream,httpupgrade::Profile const& profile,Clock::time_point deadline,
        std::span<std::uint8_t const> client_early={})
        -> capy::task<std::expected<UpgradeReady,UpgradeFailure>> {
        struct Guard { Stream& stream; bool accepted=false; ~Guard() {if (!accepted) stream.cancel();} } guard{stream};
        auto client=profile.is_client();
        std::optional<std::string> expected;
        bool offered = false;
        if (client) {
            std::array<std::uint8_t,16> random;
            if (!crypto::random_bytes(random)) co_return std::unexpected(Violation::closed);
            auto key=encoding::encode_base64(random);
            expected=detail::proof(key);
            auto fields="Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "+key+"\r\n";
            if (!client_early.empty()) {
                auto const hdr=profile.effective_early_data_header();
                auto encoded=encoding::encode_base64url(client_early,false);
                fields.append(hdr);
                fields.append(": ");
                fields.append(encoded);
                fields.append("\r\n");
            }
            if (profile.wire().size()+fields.size()+detail::fin_offer.size() <= http::max_header_bytes) {
                fields.append(detail::fin_offer);
                offered = true;
            }
            if (!expected || !co_await detail::write_upgrade(stream,profile,fields,deadline))
                co_return std::unexpected(Violation::closed);
        }
        http::HeaderBoundary boundary;
        std::array<std::uint8_t,4096> packet;
        std::string header;
        std::size_t consumed=0;
        for (;;) {
            auto state=boundary.inspect(header);
            if (state==http::HeaderBoundaryStatus::complete) {
                auto parsed=client ? httpupgrade::parse_response(header,true) : httpupgrade::parse_request(header,profile,true);
                if (parsed.status!=Violation::accepted) co_return std::unexpected(parsed.status);
                consumed=parsed.consumed;
                break;
            }
            if (state==http::HeaderBoundaryStatus::too_large) co_return std::unexpected(Violation::too_large);
            auto size=co_await stream.read(packet,deadline);
            if (!size || !*size || *size>packet.size()) co_return std::unexpected(Violation::truncated);
            header.append(reinterpret_cast<char const*>(packet.data()),*size);
        }
        auto const early_hdr=profile.effective_early_data_header();
        auto validated=detail::validation(header,client,expected ? std::string_view(*expected) : std::string_view{},early_hdr);
        if (!validated) co_return std::unexpected(Violation::upgrade);
        bool stream_fin = validated->stream_fin && (!client || offered);
        std::vector<std::uint8_t> server_early;
        if (!client) {
            if (validated->early_header_value && !validated->early_header_value->empty()) {
                bool const explicit_cfg=profile.max_early_data()>0 || !profile.early_data_header_name().empty();
                std::size_t const cap=profile.max_early_data()>0 ? profile.max_early_data() : httpupgrade::max_ws_early_data_bytes;
                auto decoded=detail::decode_base64url(*validated->early_header_value,cap);
                if (!decoded) {
                    if (explicit_cfg) co_return std::unexpected(Violation::upgrade);
                } else {
                    server_early=std::move(*decoded);
                }
            }
            auto accept=detail::proof(validated->token);
            if (!accept) co_return std::unexpected(Violation::upgrade);
            auto fields="Sec-WebSocket-Accept: "+*accept+"\r\n";
            if (stream_fin && profile.wire().size()+fields.size()+detail::fin_accept.size() <= http::max_header_bytes)
                fields.append(detail::fin_accept);
            else stream_fin=false;
            if (!co_await detail::write_upgrade(stream,profile,fields,deadline)) co_return std::unexpected(Violation::closed);
        }
        auto data=reinterpret_cast<std::uint8_t const*>(header.data());
        if (!stream.prepend_owned(std::vector<std::uint8_t>(data+consumed,data+header.size())))
            co_return std::unexpected(Violation::closed);
        guard.accepted=true;
        co_return UpgradeReady{header.size()-consumed,std::move(server_early),stream_fin};
    }

    template<class Stream>
    auto upgrade(Stream& stream,httpupgrade::Profile const& profile,Clock::time_point deadline)
        -> capy::task<std::expected<std::size_t,UpgradeFailure>> {
        auto ready=co_await upgrade_early(stream,profile,deadline);
        if (!ready) co_return std::unexpected(ready.error());
        co_return ready->prefetched;
    }
}
