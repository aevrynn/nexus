module;
#include <nexus/protocol_listener.h>
export module plugin.shadowsocks.stream;
import std;
import plugin.shadowsocks.wire;
import plugin.shadowsocks.crypto;
import plugin.shadowsocks.directory;
import plugin.shadowsocks.profile;
import plugin.shadowsocks.channel;

export namespace ss2022 {
    class Stream {
        enum class Stage { start, request_sent, fixed, variable, ready, failed };
        Profile const& profile_;
        Channel tx_, rx_;
        Stage stage_ = Stage::start;
        std::array<Byte, 32> salt_;
        std::size_t expected_ = 0;
        Users users_;
        std::optional<Secret> selected_;
        std::string principal_;
        Id token_ = 0;

        [[nodiscard]] auto salt(this Stream& self) noexcept -> Writable {
            return Writable{self.salt_}.first(self.profile_.crypto.width());
        }

        [[nodiscard]] auto request(this Stream& self, nx_destination const& target, Writable out)
            -> Result<std::size_t> {
            auto const& config = self.profile_;
            auto crypto = config.crypto;
            std::array<Byte, max_address> encoded;
            auto address = destination(target, encoded);
            if (!address) return std::unexpected(address.error());
            auto time = crypto.time();
            if (!time) return std::unexpected(time.error());

            // One random fill covers the salt, padding length and padding.
            std::array<Byte, 32 + 2 + max_padding> random;
            auto salt = self.salt();
            auto count = crypto.random(Writable{random}.first(salt.size() + 2 + max_padding));
            if (!count) return std::unexpected(count.error());
            auto size = 1 + read_be<std::uint16_t>(random.data() + salt.size()) % max_padding;
            auto padding = Bytes{random}.subspan(salt.size() + 2, size);
            auto body = address->size() + 2 + padding.size();
            auto offset = salt.size() + config.chain.size() * 16;
            auto total = offset + fixed_size + body + tag_size;
            if (out.size() < total) return std::unexpected(Error::length);
            std::memcpy(salt.data(), random.data(), salt.size());
            std::memcpy(out.data(), salt.data(), salt.size());
            auto chain = out.subspan(salt.size());
            for (auto const& identity : config.chain) {
                auto status = crypto.stream_identity(identity.key.get(), salt, true, identity.next, chain.first<16>());
                if (!status) return std::unexpected(status.error());
                chain = chain.subspan(16);
            }
            auto started = self.tx_.start(config.key.get(), salt);
            if (!started) return std::unexpected(started.error());
            auto header = self.tx_.prefix(*time, {}, body, out.subspan(offset, fixed_size));
            if (!header) return std::unexpected(header.error());
            auto data = out.subspan(offset + fixed_size, body + tag_size);
            auto written = write_request(data.first(body), *address, padding, {});
            if (!written) return std::unexpected(written.error());
            auto sealed = self.tx_.seal(data.first(body), data);
            if (!sealed) return std::unexpected(sealed.error());
            return total;
        }

        [[nodiscard]] auto accept(this Stream& self, Bytes prefix) -> Result<std::size_t> {
            auto const& config = self.profile_;
            auto crypto = config.crypto;
            auto salt = self.salt();
            std::memcpy(salt.data(), prefix.data(), salt.size());
            auto rest = prefix.subspan(salt.size());
            User const* user = nullptr;
            if (self.users_) {
                Block hash;
                auto status = crypto.stream_identity(config.key.get(), salt, false, rest.first<16>(), hash);
                if (!status) return std::unexpected(status.error());
                user = self.users_.find(crypto, hash);
                if (!user) return std::unexpected(Error::authentication);
                rest = rest.subspan(16);
            }
            auto const& owner = user ? user->history : config.primary;
            if (user && !user->key) return std::unexpected(Error::state);
            auto key = user ? user->key->get() : config.key.get();
            auto started = self.rx_.start(key, salt);
            if (!started) return std::unexpected(started.error());
            std::array<Byte, header_size> header;
            auto opened = self.rx_.open(rest, header);
            if (!opened) return std::unexpected(opened.error());
            auto now = crypto.sample();
            if (!now) return std::unexpected(now.error());
            auto fields = read_prefix(header, now->wall, 0);
            if (!fields) return std::unexpected(fields.error());
            auto admission = owner->admit(crypto, salt, *now, fields->time);
            if (!admission) return std::unexpected(admission.error());
            if (!fields->length) return std::unexpected(Error::length);
            if (user) {
                self.selected_.emplace(*crypto.api.host->crypto, key);
                self.principal_ = user->name;
                self.token_ = user->token;
            }
            self.users_ = {};
            return fields->length + tag_size;
        }

        [[nodiscard]] auto finish(this Stream& self, Writable data, nx_destination& target)
            -> Result<std::size_t> {
            auto body = data.first(data.size() - tag_size);
            auto opened = self.rx_.open(data, body);
            if (!opened) return std::unexpected(opened.error());
            auto request = read_request(body);
            if (!request) return std::unexpected(request.error());
            auto parsed = parse_destination(request->address, self.profile_.mode == NX_PACKET_STREAM, target);
            if (!parsed) return std::unexpected(parsed.error());
            auto early = request->payload;
            if (!early.empty()) std::memmove(body.data(), early.data(), early.size());
            return early.size();
        }

        [[nodiscard]] auto respond(this Stream& self, Bytes data, Writable out) -> Result<std::size_t> {
            auto crypto = self.profile_.crypto;
            auto width = crypto.width();
            auto total = width * 2 + fixed_size + tag_size + data.size();
            if (data.empty() || data.size() > max_body || out.size() < total) return std::unexpected(Error::length);
            auto time = crypto.time();
            if (!time) return std::unexpected(time.error());
            auto salt = out.first(width);
            if (auto random = crypto.random(salt); !random) return std::unexpected(random.error());
            auto started = self.tx_.start(self.selected_ ? self.selected_->get() : self.profile_.key.get(), salt);
            if (!started) return std::unexpected(started.error());
            self.selected_.reset();
            auto header = self.tx_.prefix(*time, self.salt(), data.size(), out.subspan(width, fixed_size + width));
            if (!header) return std::unexpected(header.error());
            auto sealed = self.tx_.seal(data, out.subspan(width * 2 + fixed_size, data.size() + tag_size));
            if (!sealed) return std::unexpected(sealed.error());
            return total;
        }

    public:
        explicit Stream(Profile const& profile)
            : profile_(profile), tx_(profile.crypto), rx_(profile.crypto),
              users_(profile.inbound ? profile.users() : Users{}) {}

        [[nodiscard]] auto handshake(this Stream& self, nx_destination& target, Writable buffer,
                                     std::size_t received, std::size_t& count) -> int {
            auto stage = std::exchange(self.stage_, Stage::failed);
            if (received != self.expected_ || received > buffer.size()) return -1;
            count = 0;
            switch (stage) {
            case Stage::start:
                if (self.profile_.inbound) {
                    count = self.expected_ = self.salt().size() + (self.users_ ? 16 : 0) + fixed_size;
                    self.stage_ = Stage::fixed;
                    return NX_READ;
                } else {
                    auto size = self.request(target, buffer);
                    if (!size) return -1;
                    count = *size;
                    self.stage_ = Stage::request_sent;
                    return NX_WRITE;
                }
            case Stage::request_sent:
                break;
            case Stage::fixed: {
                auto next = self.accept(buffer.first(received));
                if (!next) return -1;
                count = self.expected_ = *next;
                self.stage_ = Stage::variable;
                return NX_READ;
            }
            case Stage::variable: {
                auto size = self.finish(buffer.first(received), target);
                if (!size) return -1;
                count = *size;
                break;
            }
            default: return -1;
            }
            self.stage_ = Stage::ready;
            return NX_READY;
        }

        [[nodiscard]] auto send(this Stream& self, Bytes data, Writable out) -> Result<std::size_t> {
            if (self.stage_ != Stage::ready) return std::unexpected(Error::state);
            if (self.profile_.inbound && !self.tx_.started()) return self.respond(data, out);
            return self.tx_.frame(data, out);
        }

        [[nodiscard]] auto first_response(this Stream& self, Byte const* input) -> Result<std::size_t> {
            if (self.stage_ != Stage::ready || self.profile_.inbound) return std::unexpected(Error::state);
            auto crypto = self.profile_.crypto;
            auto width = crypto.width();
            auto started = self.rx_.start(self.profile_.key.get(), Bytes{input, width});
            if (!started) return std::unexpected(started.error());
            std::array<Byte, header_size + 32> storage;
            auto header = Writable{storage}.first(header_size + width);
            auto opened = self.rx_.open({input + width, fixed_size + width}, header);
            if (!opened) return std::unexpected(opened.error());
            auto now = crypto.time();
            if (!now) return std::unexpected(now.error());
            auto prefix = read_prefix(header, *now, width);
            if (!prefix) return std::unexpected(prefix.error());
            if (!crypto.equal(self.salt(), prefix->binding)) return std::unexpected(Error::binding);
            // An empty initial record still carries a tag and consumes the
            // second nonce. The caller continues with ordinary records.
            return prefix->length;
        }

        [[nodiscard]] auto receive(this Stream& self, Bytes data, Writable out) -> Result<void> {
            if (self.stage_ != Stage::ready) return std::unexpected(Error::state);
            return self.rx_.open(data, out);
        }
        [[nodiscard]] auto token(this Stream const& self) noexcept -> Id {
            return self.stage_ == Stage::ready ? self.token_ : 0;
        }
        [[nodiscard]] auto principal(this Stream const& self) noexcept -> std::string_view {
            return self.stage_ == Stage::ready ? std::string_view{self.principal_} : std::string_view{};
        }
    };
}
