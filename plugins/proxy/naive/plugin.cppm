module;
#include <nexus/protocol_plugin.h>
#include <nexus/protocol_http.h>
export module plugin.naive;
import std;
import plugin.naive.frames;
import plugin.naive.options;

namespace naive {
    namespace {
        enum class Phase : std::uint8_t {
            start, response, admission, dial, early_reply, final_reply, early_dial, streaming, closed
        };

        struct Session {
            Decoder decoder;
            Encoder encoder;
            Phase phase = Phase::start;
        };
        using Samples = std::array<std::uint8_t, frame_count>;
        static_assert(std::is_trivially_copyable_v<Session> && sizeof(Session) <= sizeof(std::uint64_t));
        static_assert(sizeof(Samples) == sizeof(std::uint64_t));

        // The first word holds mutable state. The second is written once
        // during negotiation, then only read by the encoder. Neither word
        // contains pointers into the host's movable session.
        struct Borrow {
            std::uint64_t& word;
            Session state;

            explicit Borrow(nx_http_session& stream) noexcept : word(stream.words[0]) {
                std::memcpy(&state, &word, sizeof(state));
            }
            ~Borrow() { std::memcpy(&word, &state, sizeof(state)); }
        };

        constexpr auto trim(std::string_view value) noexcept -> std::string_view {
            auto pos = value.find_first_not_of(" \t");
            if (pos == value.npos) return {};
            return value.substr(pos, value.find_last_not_of(" \t") - pos + 1);
        }

        constexpr auto offers_padding(std::string_view list) noexcept -> bool {
            while (!list.empty()) {
                auto comma = list.find(',');
                if (trim(list.substr(0, comma)) == "1") return true;
                if (comma == list.npos) break;
                list.remove_prefix(comma + 1);
            }
            return false;
        }

        struct Negotiation {
            std::optional<bool> type;
            bool legacy = false;

            [[nodiscard]] auto request(this Negotiation& self, nx_http_message const& message,
                                       bool padding) noexcept -> nx_http_text const* {
                nx_http_text const* authorization = nullptr;
                for (auto const& field : std::span(message.headers, message.count)) {
                    auto name = view(field.name);
                    if (equal_header(name, "proxy-authorization")) {
                        if (authorization) return nullptr;
                        authorization = &field.value;
                    } else if (padding && !self.type.value_or(false)) {
                        if (equal_header(name, "padding-type-request"))
                            self.type = offers_padding(view(field.value));
                        else if (!self.type && field.value.size && equal_header(name, "padding"))
                            self.legacy = true;
                    }
                }
                return authorization;
            }

            [[nodiscard]] auto response(this Negotiation& self, nx_http_message const& message) noexcept -> bool {
                for (auto const& field : std::span(message.headers, message.count)) {
                    auto name = view(field.name);
                    if (equal_header(name, "padding-type-reply")) {
                        bool selected = trim(view(field.value)) == "1";
                        if (self.type && *self.type != selected) return false;
                        self.type = selected;
                    } else if (!self.type && field.value.size && equal_header(name, "padding")) self.legacy = true;
                }
                return true;
            }
            [[nodiscard]] auto padded(this Negotiation const& self) noexcept -> bool {
                return self.type.value_or(self.legacy);
            }
        };

        struct Message {
            nx_http_output& out;
            std::uint64_t& samples;
            Message(nx_http_output& output, std::uint64_t& random) noexcept : out(output), samples(random) {
                out.message.headers = out.fields;
            }

            auto add(this Message& self, std::string_view name, std::string_view value) noexcept -> void {
                self.out.fields[self.out.message.count++] = {text(name), text(value)};
            }

            [[nodiscard]] auto padding(this Message& self, Profile const& profile) -> bool {
                static constexpr std::string_view alphabet =
                    "!#$%&'()*+,-./0123456789:;<=>?@ABCDEFGHIJKLMNOPQRSTUVWXYZ[]^_`abcdefghijklmnopqrstuvwxyz{|}~";
                // Generate independent samples for all outbound records in
                // the same call as the header, never on a relay write.
                std::array<std::uint8_t, 33 + frame_count> entropy;
                if (profile.random(entropy.data(), entropy.size())) return false;
                std::memcpy(&self.samples, std::span(entropy).last<frame_count>().data(), frame_count);
                std::size_t size = 16 + entropy[0] % 17;
                for (std::size_t i = 0; i < size; ++i)
                    self.out.storage[i] = alphabet[entropy[i + 1] % alphabet.size()];
                self.add("padding", {self.out.storage, size});
                if (profile.inbound) self.add("padding-type-reply", "1");
                else self.add("padding-type-request", "1, 0");
                return true;
            }

            auto local(this Message& self, Profile const& profile, bool head = false) noexcept -> int {
                static constexpr std::string_view welcome =
                    "<!DOCTYPE html><html><head><title>Welcome</title></head><body><h1>Welcome</h1></body></html>\n";
                static constexpr std::string_view missing =
                    "<!DOCTYPE html><html><head><title>404 Not Found</title></head><body>"
                    "<center><h1>404 Not Found</h1></center></body></html>\n";
                auto body = profile.fallback_status == 200 ? welcome : missing;
                self.out.reason = text(profile.fallback_status == 200 ? "OK" : "Not Found");
                auto& message = self.out.message;
                message.status = profile.fallback_status;
                message.has_length = true;
                message.length = body.size();
                if (!head) message.body = text(body);
                self.add("content-type", "text/html; charset=utf-8");
                self.add("server", "nginx");
                return NX_HTTP_LOCAL;
            }
        };

        auto begin(Profile const& profile, Session& stream, nx_http_message const& input, Message reply) -> int {
            if (!profile.inbound) {
                stream.phase = Phase::response;
                reply.out.message.method = text("CONNECT");
                reply.out.message.authority = input.authority;
                reply.add("proxy-authorization", view(profile.basic.authorization));
                if (profile.padding && !reply.padding(profile)) return -1;
                for (auto const& [name, value] : profile.extra) reply.add(name, value);
                return NX_HTTP_REQUEST;
            }
            stream.phase = Phase::closed;
            auto method = view(input.method);
            if (input.version == 1 || method != "CONNECT" || input.protocol.size)
                return reply.local(profile, method == "HEAD");
            Negotiation negotiation;
            auto* authorization = negotiation.request(input, profile.padding);
            if (!authorization) return reply.local(profile);
            auto principal = profile.basic.verify(profile.basic.context, *authorization);
            if (!principal.size) return reply.local(profile);
            stream.phase = Phase::admission;
            if (!negotiation.padded()) stream.encoder.frames = frame_count;
            reply.out.destination = input.authority;
            reply.out.principal = principal;
            return NX_HTTP_ADMIT;
        }

        auto step(void const* instance, nx_http_session* session, std::uint32_t event,
                  int ordered, nx_http_message const* input, nx_http_output* output) noexcept -> int {
            auto const& profile = *static_cast<Profile const*>(instance);
            Borrow borrow(*session);
            auto& state = borrow.state;
            Message reply(*output, session->words[1]);
            if (event == NX_HTTP_DENIED && (state.phase == Phase::admission || state.phase == Phase::dial)) {
                state.phase = Phase::closed;
                return reply.local(profile);
            }
            auto accept = [&](Phase phase) {
                state.phase = phase;
                output->filter = !state.encoder.finished();
                output->message.status = 200;
                return output->filter && !reply.padding(profile) ? -1 : NX_HTTP_REPLY;
            };
            switch (state.phase) {
            case Phase::start:
                if (event == NX_HTTP_START && input) return begin(profile, state, *input, reply);
                break;
            case Phase::response: {
                if (event != NX_HTTP_RESPONSE || !input || input->status != 200) return -1;
                if (profile.padding) {
                    Negotiation negotiation;
                    if (!negotiation.response(*input)) return -1;
                    output->filter = negotiation.padded();
                } else output->filter = false;
                state.phase = Phase::streaming;
                return NX_HTTP_RELAY;
            }
            case Phase::admission:
                if (event != NX_HTTP_ADMITTED) return -1;
                if (ordered) return accept(Phase::early_reply);
                state.phase = Phase::dial;
                return NX_HTTP_DIAL;
            case Phase::dial:
                if (event == NX_HTTP_DIALED) return accept(Phase::final_reply);
                break;
            case Phase::early_reply:
                if (event != NX_HTTP_REPLIED) return -1;
                state.phase = Phase::early_dial;
                return NX_HTTP_DIAL;
            case Phase::early_dial:
            case Phase::final_reply:
                if (event != (state.phase == Phase::early_dial ? NX_HTTP_DIALED : NX_HTTP_REPLIED)) return -1;
                state.phase = Phase::streaming;
                return NX_HTTP_RELAY;
            default: break;
            }
            return -1;
        }

        auto encode(void const*, nx_http_session* session, nx_io* io) noexcept -> int {
            if (!io->available) return NX_READY;
            auto frames = std::min<std::size_t>(frame_count, 1 + (io->available - 1) / payload_limit);
            if (io->capacity < io->available || io->capacity - io->available < frames * frame_overhead) return -1;
            Borrow borrow(*session);
            auto& encoder = borrow.state.encoder;
            auto samples = std::bit_cast<Samples>(session->words[1]);
            io->produced = encoder.write({io->input, io->available}, {io->output, io->capacity}, samples);
            io->consumed = io->available;
            return encoder.finished() ? NX_HTTP_PASSTHROUGH : NX_READY;
        }

        auto decode(void const*, nx_http_session* session, nx_io* io, int final) noexcept -> int {
            Borrow borrow(*session);
            auto& decoder = borrow.state.decoder;
            auto decoded = decoder.read({io->input, io->available}, {io->output, io->capacity});
            io->consumed = decoded.consumed;
            io->produced = decoded.produced;
            if (final && !decoder.at_boundary()) return -1;
            return decoder.finished() ? NX_HTTP_PASSTHROUGH : NX_READY;
        }

        auto retry(void const*, nx_http_attempt const* attempt) noexcept -> int {
            if (attempt->canceled) return NX_HTTP_RETRY_STOP;
            if (attempt->expired) return NX_HTTP_EXPIRED;
            if (attempt->retry || !attempt->reused || (attempt->usable && !attempt->open_timeout))
                return NX_HTTP_RETRY_STOP;
            return !attempt->usable || attempt->leases <= 1 ? NX_HTTP_RETRY_RETIRE : NX_HTTP_RETRY_SKIP;
        }

        constexpr nx_http_stream_v1 factory{
            .version = NX_HTTP_STREAM_ABI, .size = sizeof(nx_http_stream_v1),
            .prepare = prepare,
            .release = [](void* profile) noexcept { delete static_cast<Profile*>(profile); },
            .step = step, .close = nullptr, .encode = encode, .decode = decode, .retry = retry
        };
        constexpr nx_extension extension{NX_HTTP_STREAM_EXTENSION, &factory};
    }
}

NX_PLUGIN_ENTRY(naive) {
    static constexpr nx_protocol_v4 api{
        .version = NX_PROTOCOL_ABI, .size = sizeof(nx_protocol_v4),
        .capabilities = NX_INBOUND | NX_OUTBOUND | NX_KDL_OPTIONS,
        .extensions = &naive::extension, .extension_count = 1, .name = "naive"
    };
    return &api;
}
