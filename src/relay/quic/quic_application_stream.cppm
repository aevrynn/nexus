module;
#include "../../../include/nexus/protocol_quic_profile.h"
export module relay.quic_application_stream;
import std;
import relay.quic_application_profile;
import relay.quic_application_buffer;
import quic.stream_output;
import quic.stream_slots;
import quic.http3_headers;
import http.connect;
import net.datagram_frame;
import nghttp3;
import corosio;

export namespace relay::quic_app {
    struct Handle {
        std::uint32_t slot{};
        std::uint64_t generation{};
        auto operator==(Handle const&) const noexcept -> bool = default;
    };
    enum class Phase : std::uint8_t { opening, held, routing, ready, rejected, reset, closed };
    enum class RequestKind : std::uint8_t { none, route, document };

    struct Document {
        std::string path, host, request;
        std::uint16_t port{};
        bool secure{}, head{};
    };

    struct HttpStream {
        quic::Http3Headers<> headers;
        std::vector<Byte> body;
        std::size_t sent{}, acked{}, credited{};
        std::uint64_t received{};
        bool end{};
        std::optional<Document> document;

        auto read(this HttpStream& self, std::span<nghttp3::nghttp3_vec> vectors,
                  std::uint32_t& flags) noexcept -> nghttp3::nghttp3_ssize {
            if (self.sent == self.body.size()) {
                if (!self.end) return nghttp3::err_wouldblock;
                flags |= nghttp3::data_flag_eof;
                return 0;
            }
            if (vectors.empty()) return nghttp3::err_wouldblock;
            auto chunk = std::min<std::size_t>(self.body.size() - self.sent, 16384);
            vectors.front() = {self.body.data() + self.sent, chunk};
            self.sent += chunk;
            if (self.sent == self.body.size() && self.end) flags |= nghttp3::data_flag_eof;
            return 1;
        }
    };

    struct ReadTarget {
        std::span<Byte> pending;
        std::size_t written{};
        auto copy(this ReadTarget& self, Bytes input) noexcept -> std::size_t {
            auto n = std::min(self.pending.size(), input.size());
            if (!n) return 0;
            std::memcpy(self.pending.data(), input.data(), n);
            self.pending = self.pending.subspan(n);
            self.written += n;
            return n;
        }
    };

    struct Stream {
        std::int64_t id;
        std::uint64_t generation, received{}, deferred{};
        std::uint32_t slot{}, active_pos{};
        nx_quic_stream descriptor;
        enum Queue : std::size_t { tx, pending, shutdown, queue_count };
        std::array<quic::StreamLink, queue_count> links{};
        Phase phase = Phase::opening;
        RequestKind request{};
        bool local : 1 = false, control : 1 = false, expanded : 1 = false;
        bool input_fin : 1 = false, output_fin : 1 = false, fin_accepted : 1 = false;
        bool output_stopped : 1 = false, transport_closed : 1 = false;
        bool borrowed : 1 = false, abandoned : 1 = false, reopen : 1 = false;
        bool blocked : 1 = false;
        std::uint64_t reset_code{};
        ReadTarget* reader{};
        ReceiveBuffer input;
        quic::StreamOutput<524288, 4096, 16384, 65536, 262144, 524288> output;
        std::unique_ptr<HttpStream> http;
        std::unique_ptr<Destination> target;
        // Only a pending destination dial or HTTP fetch owns a stop state.
        std::stop_source connecting{std::nostopstate};
        Stream(std::int64_t sid, std::uint64_t gen, nghttp3::nghttp3_mem memory, std::size_t limit)
            : id(sid), generation(gen), descriptor{sid, nullptr}, input(memory, limit) {}
        [[nodiscard]] auto handle(this Stream const& self) noexcept -> Handle {
            return {self.slot, self.generation};
        }
        [[nodiscard]] auto pending_output(this Stream const& self) noexcept -> bool {
            return !self.http && !self.transport_closed && !self.output_stopped && !self.reopen &&
                self.phase != Phase::reset && (self.output.pending() || (self.output_fin && !self.fin_accepted));
        }
    };

    [[nodiscard]] inline auto valid_destination(Destination const& address, Byte network) noexcept -> bool {
        return address.network == network && address.port && address.length &&
            (!address.family || (address.family == 4 && address.length == 4) ||
             (address.family == 6 && address.length == 16));
    }
    [[nodiscard]] inline auto destination(Target const& target, Byte network) noexcept -> std::optional<Destination> {
        if (auto* address = target.address)
            return valid_destination(*address, network) ? std::optional(*address) : std::nullopt;
        if (!target.authority || !target.length) return {};
        auto parsed = http::parse_destination_authority({target.authority, target.length});
        if (parsed.status != http::ConnectStatus::accepted || !parsed.port) return {};
        Destination result{.network = network, .port = parsed.port};
        if (parsed.kind == http::HostKind::domain) {
            if (parsed.host.empty() || parsed.host.size() > sizeof(result.host)) return {};
            result.length = static_cast<Byte>(parsed.host.size());
            std::ranges::copy(parsed.host, result.host);
        } else {
            result.family = parsed.kind == http::HostKind::ipv4 ? 4 : 6;
            result.length = result.family == 4 ? 4 : 16;
            std::copy_n(parsed.address.data(), result.length, result.host);
        }
        return result;
    }

    [[nodiscard]] inline auto authority(Destination const* peer, char* output, std::size_t size) -> std::size_t {
        if (!peer || !peer->port || !peer->length || !output || size < 48) return 0;
        auto* next = output;
        if (!peer->family) {
            if (size < peer->length + 6u) return 0;
            next = std::copy_n(peer->host, peer->length, next);
        } else if (peer->family == 4 && peer->length == 4) {
            for (int i = 0; i < 4; ++i) {
                if (i) *next++ = '.';
                next = std::to_chars(next, output + size, peer->host[i]).ptr;
            }
        } else if (peer->family == 6 && peer->length == 16) {
            *next++ = '[';
            for (int i = 0; i < 16; i += 2) {
                if (i) *next++ = ':';
                next = std::to_chars(next, output + size, (peer->host[i] << 8) | peer->host[i + 1], 16).ptr;
            }
            *next++ = ']';
        } else return 0;
        *next++ = ':';
        return static_cast<std::size_t>(std::to_chars(next, output + size, peer->port).ptr - output);
    }

    [[nodiscard]] inline auto datagram(Destination const& peer, Bytes bytes) noexcept -> net::DatagramView {
        using Family = net::ProxyAddressFamily;
        auto family = !peer.family ? Family::domain : peer.family == 4 ? Family::ipv4 : Family::ipv6;
        return {{family, {peer.host, peer.length}, peer.port}, bytes};
    }

    // Only the owning host sees these hooks. None crosses a shared library.
    struct Routes {
        void* context{};
        bool (*admit)(void*, std::string_view) noexcept{};
        void (*published)(void*) noexcept{};
        bool (*open)(void*, Flow) noexcept{};
        int (*deliver)(void*, Flow, Destination const&, Bytes) noexcept{};
        void (*close)(void*, Flow) noexcept{};
        void (*changed)(void*, bool) noexcept{};
        void (*stopping)(void*) noexcept{};
    };
}
