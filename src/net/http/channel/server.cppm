module;
#include "../../../../include/nexus/protocol_http_channel.h"
export module http.channel.server;
import std;
import memory.budget;
import http.channel.config;
import http.channel.wire;
import http.channel.client;

export namespace http::channel {
    enum class Progress : int {
        closed=NX_CHANNEL_CLOSED,space=NX_CHANNEL_WAIT_SPACE,pair=NX_CHANNEL_WAIT_PAIR,data=NX_CHANNEL_WAIT_DATA,
        fin=NX_CHANNEL_FIN,submit=NX_CHANNEL_UPLOAD_BLOCK,read=NX_CHANNEL_READ_BLOCK
    };
    class Reply {
        Message message_;
        std::array<Header, 1 + NX_CHANNEL_FIELDS_MAX> fields_;
        std::array<char, 3> code_;
    public:
        [[nodiscard]] auto fields(this Reply& self, Wire const& api, Channel const& profile, unsigned status,
                                  bool body, bool close, std::uint64_t entropy) -> std::span<Header const> {
            auto f = format(profile, profile.endpoint, false);
            auto* m = self.message_.render([&](auto* out) {
                return api.reply(&f, status, body, close, entropy, out);
            });
            if (!m || m->status < 100 || m->status > 599) return {};
            std::to_chars(self.code_.data(), self.code_.data() + self.code_.size(), m->status);
            self.fields_[0] = {text(":status"), {self.code_.data(), self.code_.size()}};
            std::copy_n(m->headers, m->count, self.fields_.begin() + 1);
            return std::span(self.fields_).first(m->count + 1);
        }
    };
    [[nodiscard]] inline auto http1_response(Wire const& api, Channel const& profile, unsigned status,
                                             bool body, bool close, std::uint64_t entropy)
        -> std::optional<std::string> {
        Reply reply;
        auto fields = reply.fields(api, profile, status, body, close, entropy);
        if (fields.empty()) return {};
        std::string head("HTTP/1.1 ");
        auto code = view(fields.front().value);
        head.append(code);
        if (code == "200") head.append(" OK");
        else if (code == "400") head.append(" Bad Request");
        else if (code == "409") head.append(" Conflict");
        else if (code == "503") head.append(" Service Unavailable");
        else head.push_back(' ');
        for (auto const& field : fields.subspan(1)) append_field(head, field);
        head.append(body ? "\r\nTransfer-Encoding: chunked" : "\r\nContent-Length: 0");
        if (close) head.append("\r\nConnection: close");
        head.append("\r\n\r\n");
        return head;
    }
    enum class PacketError { closed, stale, duplicate, window, bytes, allocation };
    class Reassembly {
        struct Packet {
            memory::Budget::Reservation charge;
            std::vector<std::uint8_t> data;
            std::size_t read=0;
        };
        Limits limits_;
        std::shared_ptr<memory::Budget> budget_;
        std::vector<std::optional<Packet>> ring_;
        Wire const& api_;
        nx_channel_queue queue_{};

        [[nodiscard]] auto has_seq(std::uint64_t seq) const noexcept -> bool {
            return !ring_.empty() && seq>=queue_.next && (seq-queue_.next)<ring_.size() &&
                ring_[static_cast<std::size_t>(seq%ring_.size())].has_value();
        }
    public:
        Reassembly(Limits limits,std::shared_ptr<memory::Budget> budget,Wire const& api)
            :limits_(limits),budget_(std::move(budget)),api_(api) {}
        [[nodiscard]] auto expected_sequence() const noexcept -> std::uint64_t {return queue_.next;}
        [[nodiscard]] auto buffered_bytes() const noexcept -> std::size_t {return queue_.bytes;}
        [[nodiscard]] auto pending() const noexcept -> std::size_t {return queue_.pending;}
        [[nodiscard]] auto readable() const noexcept -> bool {return has_seq(queue_.next);}
        [[nodiscard]] auto closed() const noexcept -> bool {return queue_.closed;}
        [[nodiscard]] auto progress(nx_channel_pair const& pair,bool expired,bool ended,
                                    std::optional<std::size_t> upload={}) const noexcept -> Progress {
            nx_channel_progress p{upload.value_or(0),limits_.buffer_bytes,limits_.buffered_posts,
                                expired,!upload && readable(),ended};
            return static_cast<Progress>(api_.progress(&pair,&queue_,&p,upload.has_value()));
        }

    private:
        auto check(std::uint64_t seq,std::size_t size) const noexcept -> std::expected<nx_channel_queue,PacketError> {
            auto next=queue_;
            auto status=api_.admit(&next,seq,size,has_seq(seq),limits_.buffered_posts,limits_.post_bytes,limits_.buffer_bytes);
            if (status>=NX_CHANNEL_BYTES && status<0) return std::unexpected(static_cast<PacketError>(-status-1));
            if (status || !limits_.buffered_posts || size>std::numeric_limits<std::size_t>::max()-128)
                return std::unexpected(PacketError::bytes);
            return next;
        }
        auto commit(nx_channel_queue next,std::uint64_t seq,std::vector<std::uint8_t> payload,memory::Budget::Reservation charge)
            -> std::expected<void,PacketError> {
            if (charge.size()<payload.size()+128) return std::unexpected(PacketError::bytes);
            try {
                if (ring_.empty()) ring_.resize(limits_.buffered_posts);
            } catch (std::bad_alloc const&) {return std::unexpected(PacketError::allocation);}
            ring_[static_cast<std::size_t>(seq%ring_.size())].emplace(Packet{std::move(charge),std::move(payload)});
            queue_=next;
            return {};
        }
    public:
        auto submit(std::uint64_t seq,std::span<std::uint8_t const> payload) -> std::expected<void,PacketError> {
            auto next=check(seq,payload.size());
            if (!next) return std::unexpected(next.error());
            auto charge=memory::Budget::reserve(budget_,payload.size()+128);
            if (!charge) return std::unexpected(PacketError::bytes);
            try {return commit(*next,seq,{payload.begin(),payload.end()},std::move(*charge));}
            catch (std::bad_alloc const&) {return std::unexpected(PacketError::allocation);}
        }
        auto submit_owned(std::uint64_t seq,std::vector<std::uint8_t> payload,memory::Budget::Reservation charge)
            -> std::expected<void,PacketError> {
            auto next=check(seq,payload.size());
            if (!next) return std::unexpected(next.error());
            return commit(*next,seq,std::move(payload),std::move(charge));
        }
        auto read(std::span<std::uint8_t> output) noexcept -> std::size_t {
            std::size_t copied=0;
            while (!output.empty() && !ring_.empty()) {
                auto& slot=ring_[static_cast<std::size_t>(queue_.next%ring_.size())];
                if (!slot) break;
                auto& packet=*slot;
                auto size=std::min(output.size(),packet.data.size()-packet.read);
                std::ranges::copy(std::span(packet.data).subspan(packet.read,size),output.begin());
                packet.read+=size;
                copied+=size;
                output=output.subspan(size);
                if (packet.read==packet.data.size()) {
                    if (api_.consume(&queue_,packet.data.size())) { close(); break; }
                    slot.reset();
                }
            }
            return copied;
        }
        auto close() noexcept -> void {
            queue_.closed=true;
            ring_.clear();
            queue_.pending=0;
            queue_.bytes=0;
        }
    };

    // Split sessions can accept their upload before the GET. The host
    // owns I/O and supplies time. A timeout or either terminal side retires it.
    struct Pairing {
        using Clock=std::chrono::steady_clock;
        Clock::time_point deadline;
        Wire const* api;
        nx_channel_pair state{};
        [[nodiscard]] auto paired() const noexcept -> bool {return state.download && state.upload;}
        auto expired(Clock::time_point now) const noexcept -> bool {return !paired() && now>=deadline;}
        auto attach(RequestKind kind,Clock::time_point now) noexcept -> bool {
            return !api->attach(&state,static_cast<unsigned>(kind),now>=deadline);
        }
    };
}
