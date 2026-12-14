export module xudp.server_sessions;
import std;
import xudp;

export namespace xudp {
    struct ServerToken {
        std::uint16_t id=0;
        std::uint64_t generation=0;
        auto operator==(ServerToken const&) const -> bool = default;
    };
    enum class ServerAction { opened, datagram, ended, ignored, unknown, duplicate, limit, unsupported, invalid, closed };
    struct ServerEvent {
        ServerAction action=ServerAction::invalid;
        ServerToken token{};
        std::optional<Address> destination;
        std::span<std::uint8_t const> payload{};
        bool has_data=false, error=false;
    };
    // A single executor owns the table. The caller resolves and applies routing
    // to every datagram, then calls sent only after successful delivery. Tokens
    // prevent delayed I/O from authorizing a reused local session ID. Global ID
    // migration needs a separate process-wide owner and is not implemented here.
    class ServerSessions {
        struct Authorized { Address destination; std::uint64_t serial=0; };
        struct Entry {
            ServerToken token;
            Address initial;
            std::vector<Authorized> authorized;
        };
        std::vector<Entry> entries_;
        std::size_t limit_;
        std::uint64_t generation_=0,serial_=0;
        bool closed_=false;
        auto find(std::uint16_t id) noexcept { return std::ranges::find_if(entries_,[&](auto const& entry){return entry.token.id==id;}); }
        auto find_token(ServerToken token) noexcept -> Entry* {
            auto entry=find(token.id);
            return (entry!=entries_.end() && entry->token==token) ? &*entry : nullptr;
        }
    public:
        // 0 = full 16-bit XUDP wire session space (65536), allocated lazily on demand.
        explicit ServerSessions(std::size_t limit)
            : limit_(limit ? std::min(limit,std::size_t{65536}) : std::size_t{65536}) {
            entries_.reserve(std::min<std::size_t>(limit_,16));
        }
        ServerSessions(ServerSessions const&)=delete;
        auto operator=(ServerSessions const&) -> ServerSessions& = delete;
        [[nodiscard]] auto size() const noexcept -> std::size_t { return entries_.size(); }
        [[nodiscard]] auto receive(Frame const& frame) -> ServerEvent {
            ServerEvent result; result.error=frame.error;
            if (closed_) { result.action=ServerAction::closed; return result; }
            if (frame.kind==Kind::keepalive) { result.action=ServerAction::ignored; return result; }
            auto entry=find(frame.session);
            if (frame.kind==Kind::open) {
                if (!frame.address) return result;
                // Accept non-zero 8-byte GlobalID as a normal local stream session:
                // mainstream XUDP clients always attach a GlobalID hash even without
                // cross-connection session migration.
                if (entry!=entries_.end()) { result.action=ServerAction::duplicate; return result; }
                if (entries_.size()>=limit_ || generation_==std::numeric_limits<std::uint64_t>::max()) { result.action=ServerAction::limit; return result; }
                ServerToken token{frame.session,++generation_}; entries_.push_back({token,*frame.address,{}});
                result.action=ServerAction::opened; result.token=token; result.destination=frame.address;
            } else {
                if (entry==entries_.end()) { result.action=ServerAction::unknown; return result; }
                result.token=entry->token;
                if (frame.kind==Kind::end) { entries_.erase(entry); result.action=ServerAction::ended; return result; }
                if (frame.kind!=Kind::data) return result;
                if (!frame.has_data) { result.action=ServerAction::ignored; return result; }
                result.action=ServerAction::datagram; result.destination=frame.address ? frame.address : std::optional<Address>{entry->initial};
            }
            result.has_data=frame.has_data; result.payload=frame.payload; return result;
        }
        [[nodiscard]] auto sent(ServerToken token,Address const& destination) noexcept -> bool {
            if (closed_ || serial_==std::numeric_limits<std::uint64_t>::max()) return false;
            auto* entry=find_token(token);
            if (!entry) return false;
            auto& auth=entry->authorized;
            auto it=std::ranges::find_if(auth,[&](auto const& item){return item.destination==destination;});
            if (it!=auth.end()) { it->serial=++serial_; return true; }
            if (auth.size()>=64) {
                auto oldest=std::ranges::min_element(auth,[](auto const& a,auto const& b){return a.serial<b.serial;});
                *oldest={destination,++serial_};
                return true;
            }
            try { auth.push_back({destination,++serial_}); } catch (...) { return false; }
            return true;
        }
        [[nodiscard]] auto accepts(ServerToken token,Address const& source) noexcept -> bool {
            if (closed_) return false;
            auto* entry=find_token(token);
            if (!entry) return false;
            return std::ranges::any_of(entry->authorized,[&](auto const& item){return item.destination==source;});
        }
        auto close() noexcept -> void { closed_=true; entries_.clear(); }
    };
}
