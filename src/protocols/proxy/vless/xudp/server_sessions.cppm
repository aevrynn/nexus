export module xudp.server_sessions;
import std;
import containers.flat_id_map;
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
    // prevent delayed I/O from authorizing a reused local session ID. Only the
    // transport socket may migrate. Authorization is always local to this generation.
    template<class Peer>
    class BasicServerSessions {
        struct Authorized { Peer destination; std::uint64_t serial=0; };
        struct Entry {
            ServerToken token;
            Address initial;
            // The first successful destination stays inline. Direct relays
            // need only a resolved IP and port, even for a domain request.
            Authorized first{};
            std::vector<Authorized> others;
            std::size_t recent=0;
            bool mixed=false;
            auto lookup(Peer const& address) noexcept -> Authorized* {
                if (!first.serial) return nullptr;
                if (first.destination==address) return &first;
                if (others.empty()) return nullptr;
                if (others[recent].destination==address) return &others[recent];
                for (std::size_t i=0;i<others.size();++i) {
                    if (i==recent || others[i].destination!=address) continue;
                    recent=i;
                    return &others[i];
                }
                return nullptr;
            }
        };
        containers::FlatIdMap<std::uint16_t, Entry> entries_;
        std::size_t limit_;
        std::uint64_t generation_=0,serial_=0;
        bool closed_=false;
        auto find_token(ServerToken token) noexcept -> Entry* {
            auto entry=entries_.find(token.id);
            return (entry!=entries_.end() && entry->second.token==token) ? &entry->second : nullptr;
        }
    public:
        // 0 = full 16-bit XUDP wire session space (65536), allocated lazily on demand.
        explicit BasicServerSessions(std::size_t limit)
            : limit_(limit ? std::min(limit,std::size_t{65536}) : std::size_t{65536}) {
            entries_.reserve(std::min<std::size_t>(limit_,16));
        }
        BasicServerSessions(BasicServerSessions const&)=delete;
        auto operator=(BasicServerSessions const&) -> BasicServerSessions& = delete;
        [[nodiscard]] auto size() const noexcept -> std::size_t { return entries_.size(); }
        [[nodiscard]] auto receive(Frame const& frame) -> ServerEvent {
            ServerEvent result; result.error=frame.error;
            if (closed_) { result.action=ServerAction::closed; return result; }
            if (frame.kind==Kind::keepalive) { result.action=ServerAction::ignored; return result; }
            auto entry=entries_.find(frame.session);
            if (frame.kind==Kind::open) {
                if (!frame.address) return result;
                if (entry!=entries_.end()) { result.action=ServerAction::duplicate; return result; }
                if (entries_.size()>=limit_ || generation_==std::numeric_limits<std::uint64_t>::max()) { result.action=ServerAction::limit; return result; }
                ServerToken token{frame.session,++generation_};
                entries_.emplace(frame.session, Entry{token,*frame.address,{}, {}});
                result.action=ServerAction::opened; result.token=token; result.destination=frame.address;
            } else {
                if (entry==entries_.end()) { result.action=ServerAction::unknown; return result; }
                result.token=entry->second.token;
                if (frame.kind==Kind::end) { entries_.erase(entry); result.action=ServerAction::ended; return result; }
                if (frame.kind!=Kind::data) return result;
                if (!frame.has_data) { result.action=ServerAction::ignored; return result; }
                if (frame.address && entry->second.initial.family==Family::domain &&
                    *frame.address!=entry->second.initial) entry->second.mixed=true;
                result.action=ServerAction::datagram;
                result.destination.emplace(frame.address ? *frame.address : entry->second.initial);
            }
            result.has_data=frame.has_data; result.payload=frame.payload; return result;
        }
        [[nodiscard]] auto sent(ServerToken token,Peer const& destination) noexcept -> bool {
            if (closed_ || serial_==std::numeric_limits<std::uint64_t>::max()) return false;
            auto* entry=find_token(token);
            if (!entry) return false;
            auto& first=entry->first;
            if (!first.serial) { first={destination,++serial_}; return true; }
            if (auto* it=entry->lookup(destination)) { it->serial=++serial_; return true; }
            auto& others=entry->others;
            if (others.size()>=63) {
                auto oldest=std::ranges::min_element(others,[](auto const& a,auto const& b){return a.serial<b.serial;});
                if (first.serial<oldest->serial) first={destination,++serial_};
                else {
                    entry->recent=static_cast<std::size_t>(oldest-others.begin());
                    *oldest={destination,++serial_};
                }
                return true;
            }
            try { others.push_back({destination,++serial_}); entry->recent=others.size()-1; }
            catch (...) { return false; }
            return true;
        }
        // Only an authenticated reply to the original, unambiguous domain can
        // omit the source. A fresh open resets this flag and all authorization.
        [[nodiscard]] auto accepts(ServerToken token,Peer const& source,bool* implicit=nullptr) noexcept -> bool {
            if (implicit) *implicit=false;
            if (closed_) return false;
            auto* entry=find_token(token);
            if (!entry) return false;
            if (!entry->lookup(source)) return false;
            if (implicit && !entry->mixed && entry->initial.family==Family::domain &&
                entry->initial.port==source.port) *implicit=true;
            return true;
        }
        auto close() noexcept -> void { closed_=true; entries_.clear(); }
    };
    using ServerSessions=BasicServerSessions<Address>;
}
