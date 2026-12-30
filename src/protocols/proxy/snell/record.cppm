export module snell.record;
import std;
export import snell.codec;

export namespace snell {
    using Bytes=std::vector<std::uint8_t>;
    using View=std::span<std::uint8_t const>;
    constexpr std::size_t max_payload=0x3fff, tag_size=16, header_size=23;
    struct Request { std::uint8_t command; std::string host; std::uint16_t port; };
    // Borrow the identity only until authentication finishes, before releasing the record.
    struct ParsedRequest { Request request; View client_id; std::size_t consumed; };
    [[nodiscard]] auto encode_request(Request const& r, View client_id, View early = {},
                                      std::size_t limit = std::numeric_limits<std::size_t>::max())
        -> std::expected<Bytes,Error> {
        bool const connect = r.command == 1 || r.command == 5;
        if (client_id.size() > 255 || (connect && r.host.size() > 255))
            return std::unexpected(Error::invalid_request);
        auto size = 3 + client_id.size() + (connect ? 3 + r.host.size() : 0);
        if (size > limit || early.size() > limit - size) return std::unexpected(Error::invalid_length);
        WireRequest req{client_id.data(), reinterpret_cast<std::uint8_t const*>(r.host.data()),
                        client_id.size(), r.host.size(), r.port, r.command};
        Bytes out(size + early.size());
        std::size_t written;
        if (wire_codec().write_request(&req, out.data(), size, &written) || written != size)
            return std::unexpected(Error::invalid_request);
        if (!early.empty()) std::memcpy(out.data() + size, early.data(), early.size());
        return out;
    }

    enum class RequestError { incomplete, invalid };
    [[nodiscard]] auto parse_request(View b) -> std::expected<ParsedRequest, RequestError> {
        WireRequest req;
        std::size_t consumed;
        auto rc = wire_codec().read_request(b.data(), b.size(), &req, &consumed);
        if (rc) return std::unexpected(rc == wire_more ? RequestError::incomplete : RequestError::invalid);
        Request r{req.command, {}, req.port};
        if (req.host_size) r.host.assign(reinterpret_cast<char const*>(req.host), req.host_size);
        return ParsedRequest{std::move(r), View(req.client_id, req.client_size), consumed};
    }
    struct Nonce {
        std::array<std::uint8_t,12> bytes{}; bool exhausted=false;
        auto advance() noexcept -> void { for (auto& b:bytes) if (++b) return; exhausted=true; }
    };
    // Cipher must expose seal/open(nonce, input), returning expected<Bytes,Error>.
    // Each instance owns one direction's AEAD and must not be copied or reused.
    template<class Cipher> class Record {
        Cipher cipher_; Nonce nonce_{}; RecordState state_;
        auto crypt(bool seal, View input) -> std::expected<Bytes,Error> {
            if (nonce_.exhausted) { state_.fail(); return std::unexpected(Error::nonce_exhausted); }
            auto result=seal ? cipher_.seal(nonce_.bytes,input) : cipher_.open(nonce_.bytes,input);
            if (!result) { state_.fail(); return std::unexpected(result.error()); }
            nonce_.advance(); return result;
        }
    public:
        explicit Record(Cipher cipher):cipher_(std::move(cipher)) {}
        Record(Record const&)=delete; auto operator=(Record const&) -> Record& = delete;
        Record(Record&&)=default; auto operator=(Record&&) -> Record& = default;
        // Padding is caller-generated randomness; salt and key initialization precede this layer.
        [[nodiscard]] auto encode(View payload,View padding) -> std::expected<Bytes,Error> {
            std::array<std::uint8_t,7> h;
            if (auto r=state_.write(Framing::legacy,h.data(),padding.size(),payload.size()); !r)
                return std::unexpected(r.error());
            auto head=crypt(true,h); if (!head) return std::unexpected(head.error());
            if (head->size()!=header_size) { state_.fail(); return std::unexpected(Error::authentication); }
            Bytes out=std::move(*head); if (payload.empty()) return out;
            auto body=crypt(true,payload); if (!body) return std::unexpected(body.error());
            if (body->size()!=payload.size()+tag_size) { state_.fail(); return std::unexpected(Error::authentication); }
            out.reserve(header_size+padding.size()+body->size());
            out.insert(out.end(),padding.begin(),padding.end());
            for (std::size_t i=0;i<std::min(padding.size(),body->size());i+=2) std::swap(out[header_size+i],(*body)[i]);
            out.insert(out.end(),body->begin(),body->end()); return out;
        }
        // Header and body are separate so callers may bound reads after authenticating the header.
        using Lengths = RecordState::Lengths;
        [[nodiscard]] auto read_header(View wire) -> std::expected<Lengths,Error> {
            if (!state_.ready()) return std::unexpected(Error::terminal);
            if (wire.size()!=header_size) return std::unexpected(Error::invalid_length);
            auto h=crypt(false,wire); if (!h) return std::unexpected(h.error());
            if (h->size()!=7) {state_.fail();return std::unexpected(Error::bad_version);}
            return state_.read(Framing::legacy,h->data());
        }
        [[nodiscard]] auto read_body(View wire) -> std::expected<Bytes,Error> {
            if (!state_.pending()) return std::unexpected(Error::terminal);
            if (wire.size()!=state_.body_size()) return std::unexpected(Error::invalid_length);
            auto n=state_.lengths();
            Bytes body(wire.begin()+n.padding,wire.end());
            for (std::size_t i=0;i<std::min<std::size_t>(n.padding,body.size());i+=2) body[i]=wire[i];
            auto plaintext=crypt(false,body); if (!plaintext) return std::unexpected(plaintext.error());
            if (plaintext->size()!=n.payload) {state_.fail();return std::unexpected(Error::authentication);}
            if (!state_.finish(wire.size())) return std::unexpected(Error::terminal);
            return plaintext;
        }
        // Only an authenticated protocol EOF can delimit a reusable logical
        // stream. Authentication and nonce failures remain terminal forever.
        [[nodiscard]] auto resume() noexcept -> bool { return !nonce_.exhausted && state_.resume(); }
    };
}
