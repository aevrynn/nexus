module;
#include <nexus/protocol_packet_stream.h>
#include <nexus/protocol_keyed.h>
export module plugin.vless.session;
import std;
import plugin.vless.wire;
import plugin.vless.options;
import plugin.vless.datagram;
import plugin.vless.vision;
import plugin.vless.records;
import plugin.vless.exchange;

export namespace nexus::vless {
    class Session {
        enum class Phase { handshake, requesting, dialing, established, closed };
        Profile const& profile_;
        User const* user_ = nullptr;
        Phase phase_ = Phase::handshake;
        Response response_;
        std::unique_ptr<vision::Filter> filter_;
        std::unique_ptr<encryption::Records> records_;
        std::unique_ptr<encryption::Exchange> exchange_;
        std::vector<Byte> prefix_;
        std::uint32_t packet_mode_ = NX_ASSOC_SHARED;

        [[nodiscard]] auto send_request(this Session& self, nx_destination const& destination,
                                        Buffer buffer, std::size_t& count) -> int {
            auto const& user = self.profile_.users.front();
            Request request{user.key.data, Command::connect, user.vision, address(destination)};
            if (destination.network == NX_UDP) {
                if (!self.profile_.udp) return -1;
                if (self.packet_mode_ == NX_ASSOC_SHARED) request.command = Command::multiplex;
                else {
                    request.command = Command::datagram;
                    if (self.packet_mode_ == NX_ASSOC_ADDRESSED) request.target = {Family::domain, 0, bytes(packet_address)};
                    else if (request.target.family == Family::domain) return -1;
                }
            } else if (destination.network != NX_TCP) return -1;
            std::array<Byte, max_request> scratch;
            auto length = request.write(self.records_ ? Buffer(scratch) : buffer);
            if (!length) return -1;
            if (self.records_) {
                auto size = self.records_->send(Bytes(scratch).first(*length), buffer);
                self.profile_.services.host->crypto->cleanse(scratch.data(), *length);
                if (!size) return -1;
                count = *size;
            } else count = *length;
            self.user_ = &user;
            if (request.vision) self.filter_ = std::make_unique<vision::Filter>();
            self.phase_ = Phase::requesting;
            return NX_WRITE;
        }

        [[nodiscard]] auto authorize(this Session& self, Request const& request, nx_destination& destination) -> bool {
            auto* user = self.profile_.users.find(request.user);
            if (!user || (request.vision && !user->vision)) return false;
            destination = {};
            if (request.command == Command::connect) assign(destination, request.target, NX_TCP);
            else {
                if (!self.profile_.udp) return false;
                destination.network = NX_UDP;
                if (request.command == Command::datagram) {
                    self.packet_mode_ = request.target.is_packet_address() ? NX_ASSOC_ADDRESSED : NX_ASSOC_FIXED;
                    if (self.packet_mode_ == NX_ASSOC_FIXED) assign(destination, request.target);
                }
            }
            self.user_ = user;
            if (request.vision) self.filter_ = std::make_unique<vision::Filter>();
            self.phase_ = Phase::dialing;
            return true;
        }

        [[nodiscard]] auto accept_record(this Session& self, nx_destination& destination, Buffer buffer,
                                         std::size_t received, std::size_t& count) -> int {
            auto& records = *self.records_;
            Bytes input = buffer.first(received);
            auto plain = records.receive(input, false);
            if (!plain || !input.empty()) return -1;
            if (!plain->empty()) {
                auto prior = self.prefix_.size();
                Bytes data = *plain;
                if (prior) {
                    self.prefix_.append_range(data.first(std::min(max_request - prior, data.size())));
                    data = self.prefix_;
                }
                auto request = parse_request(data);
                if (request) {
                    if (!self.authorize(*request, destination) || request->consumed < prior) return -1;
                    auto tail = plain->subspan(request->consumed - prior);
                    if (tail.size() > buffer.size()) return -1;
                    count = tail.size();
                    std::ranges::copy(tail, buffer.begin());
                    records.consume(plain->size());
                    self.clear_prefix();
                    return NX_READY;
                }
                if (request.error() != Error::incomplete || data.size() >= max_request) return -1;
                if (!prior) self.prefix_.assign_range(data);
                records.consume(plain->size());
            }
            count = records.required();
            return NX_READ;
        }

        auto clear_prefix(this Session& self) noexcept -> void {
            if (!self.prefix_.empty())
                self.profile_.services.host->crypto->cleanse(self.prefix_.data(), self.prefix_.size());
            self.prefix_.clear();
        }

        // Limit read-ahead only for a listener that can negotiate a record
        // filter. Its first decoded bytes must never skip the filter.
        [[nodiscard]] static auto boundary(Bytes input) noexcept -> std::size_t {
            if (input.size() < 19) return 19;
            auto start = std::size_t{19} + input[17];
            if (input.size() < start) return start;
            if (input.size() < start + 3) return start + 3;
            auto type = input[start + 2];
            if (type != 2) return start + 3 + (type == 1 ? 4 : 16);
            return input.size() < start + 4 ? start + 4 : start + 4 + input[start + 3];
        }

        [[nodiscard]] static auto status(vision::Result result, nx_io& io) noexcept -> int {
            io.consumed += result.consumed;
            io.produced = result.produced;
            if (result.action == vision::Action::direct) return NX_DETACH;
            if (result.action == vision::Action::plain) return NX_PASSTHROUGH;
            return !result.pending && io.consumed == io.available ? NX_READY : NX_MORE;
        }
    public:
        explicit Session(Profile const& profile)
            : profile_(profile), packet_mode_(profile.packet_mode) {
            if (profile.encryption) {
                records_ = std::make_unique<encryption::Records>(*profile.encryption);
                exchange_ = std::make_unique<encryption::Exchange>(*records_);
            }
        }
        ~Session() { clear_prefix(); }
        Session(Session const&) = delete;
        auto operator=(Session const&) -> Session& = delete;

        [[nodiscard]] auto packet_mode(this Session const& self) noexcept -> std::uint32_t { return self.packet_mode_; }
        [[nodiscard]] auto direct(this Session const& self) noexcept -> std::uint32_t {
            if (self.filter_ || self.records_) return 0;
            // A dial still needs to consume the response before raw reads.
            return NX_STREAM_DIRECT_OUTPUT | (self.profile_.inbound ? NX_STREAM_DIRECT_INPUT : 0u);
        }
        [[nodiscard]] auto principal(this Session const& self) noexcept -> std::string_view {
            return self.user_ ? self.user_->name : std::string_view{};
        }

        [[nodiscard]] auto handshake(this Session& self, nx_destination& destination, Buffer buffer,
                                     std::size_t received, std::size_t& count) -> int {
            if (received > buffer.size() || buffer.size() < 320) return -1;
            if (self.phase_ == Phase::requesting) {
                self.phase_ = Phase::established;
                count = 0;
                return NX_READY;
            }
            if (self.phase_ != Phase::handshake) return -1;
            if (self.exchange_) {
                auto result = self.exchange_->step(buffer, received, count);
                if (result != NX_READY) return result;
                self.exchange_.reset();
                received = 0;
            }
            if (!self.profile_.inbound) return self.send_request(destination, buffer, count);
            if (self.records_) return self.accept_record(destination, buffer, received, count);
            auto input = Bytes(buffer).first(received);
            auto request = parse_request(input);
            if (!request) {
                if (request.error() != Error::incomplete || received >= max_request) return -1;
                if (self.profile_.requirements & NX_REQUIRE_DETACHABLE) count = boundary(input);
                else count = received < buffer.size() ? std::min(max_request, buffer.size()) : max_request;
                return NX_READ_PREFIX;
            }
            if (!self.authorize(*request, destination)) return -1;
            count = received - request->consumed;
            if (count) std::memmove(buffer.data(), buffer.data() + request->consumed, count);
            return NX_READY;
        }

        [[nodiscard]] auto reply(this Session& self, bool connected, Buffer output, std::size_t& count) -> int {
            count = 0;
            if (self.phase_ != Phase::dialing) return -1;
            if (!connected) { self.phase_ = Phase::closed; return NX_READY; }
            constexpr std::array<Byte, 2> response{};
            if (self.records_) {
                auto sent = self.records_->send(response, output);
                if (!sent) return -1;
                count = *sent;
            } else {
                if (output.size() < response.size()) return -1;
                std::ranges::copy(response, output.begin());
                count = response.size();
            }
            self.phase_ = Phase::established;
            return NX_READY;
        }

        [[nodiscard]] auto encode(this Session& self, nx_io& io, bool final) -> int {
            if (self.phase_ != Phase::established) return -1;
            if (final || !io.available) return NX_READY;
            Bytes input(io.input, io.available);
            Buffer output(io.output, io.capacity);
            if (self.records_) {
                auto part = input.first(std::min<std::size_t>(8192, input.size()));
                auto written = self.records_->send(part, output);
                if (!written) return -1;
                io.produced = *written;
                io.consumed = part.size();
                return part.size() == input.size() ? NX_READY : NX_MORE;
            }
            if (!self.filter_) return NX_PASSTHROUGH;
            auto& filter = *self.filter_;
            auto result = filter.writer.send(filter.observation, *self.profile_.services.host,
                                             self.user_->key.data, input, output);
            return result ? status(*result, io) : -1;
        }

        [[nodiscard]] auto decode(this Session& self, nx_io& io, bool final) -> int {
            if (self.phase_ != Phase::established && self.phase_ != Phase::dialing) return -1;
            Bytes bytes(io.input, io.available);
            Bytes plain = bytes;
            if (self.records_) {
                auto received = self.records_->receive(bytes, final);
                if (!received) return -1;
                plain = *received;
                io.consumed = io.available - bytes.size();
            }
            if (!self.profile_.inbound && !self.response_.complete()) {
                auto n = self.response_.receive(plain);
                if (!n || (final && !self.response_.complete())) return -1;
                plain = plain.subspan(*n);
                if (self.records_) self.records_->consume(*n);
                else io.consumed += *n;
            }
            if (self.records_) {
                io.produced = std::min(io.capacity, plain.size());
                if (io.produced) std::copy_n(plain.begin(), io.produced, io.output);
                self.records_->consume(io.produced);
                return bytes.empty() && io.produced == plain.size() ? NX_READY : NX_MORE;
            }
            if (!self.profile_.inbound && !self.response_.complete()) return NX_READY;
            if (!self.filter_) return NX_PASSTHROUGH;
            auto& filter = *self.filter_;
            auto result = filter.reader.receive(filter.observation, self.user_->key.data, plain,
                                                {io.output, io.capacity}, final);
            return result ? status(*result, io) : -1;
        }
    };
}
