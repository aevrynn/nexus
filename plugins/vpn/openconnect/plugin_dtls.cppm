module;
#include <nexus/protocol_ip.h>

export module plugin.openconnect.dtls;
import std;
import plugin.openconnect.types;
import plugin.openconnect.hello;
import plugin.openconnect.records;

namespace openconnect {
    [[nodiscard]] auto change_cipher() -> Bytes {
        constexpr std::array<std::uint8_t, 1> change{1};
        return plaintext_record(RecordType::change_cipher, 1, change);
    }

    [[nodiscard]] auto finished_message(Secrets const& secret, View transcript, bool server,
                                       Traffic& traffic) -> Result<std::pair<Bytes, Bytes>> {
        auto verify = secret.verify(transcript, server);
        if (!verify) return std::unexpected(verify.error());
        Wipe wipe{secret.keys, *verify};
        auto message = handshake_message(20, 1, *verify);
        Bytes wire;
        if (auto r = traffic.seal(wire, message); !r) return std::unexpected(r.error());
        return std::pair{std::move(message), std::move(wire)};
    }
}

export namespace openconnect {
    class Dtls {
        Secrets secret_;
        Bytes id_;
        bool responder_;
        Random client_random_{}, server_random_{};
        Bytes transcript_;
        std::size_t client_length_{};
        std::unique_ptr<Traffic> traffic_;
        Flight cached_;
        Bytes peer_finished_;
        Verify server_verify_{};
        bool established_{};

        auto established_keys(this Dtls& self) -> void {
            self.established_ = true;
            cleanse(self.secret_.keys, self.secret_.master);
            cleanse(self.secret_.keys, self.transcript_);
            self.transcript_ = Bytes{};
        }

        [[nodiscard]] auto server_hello(this Dtls& self, View message, Random const& random) -> Result<void> {
            Random server;
            auto const& keys = self.secret_.keys;
            if (keys.host->secure_random(server.data(), server.size())) return std::unexpected(Error::crypto);
            auto fresh = self.secret_.derive(random, server, true);
            if (!fresh) return std::unexpected(fresh.error());
            auto reply = make_hello(self.secret_.cipher, self.id_, server, false);
            Bytes transcript;
            transcript.reserve(message.size() + reply.size() + 24);
            transcript.append_range(message);
            transcript.append_range(reply);
            auto finished = finished_message(self.secret_, transcript, true, **fresh);
            if (!finished) return std::unexpected(finished.error());
            transcript.append_range(finished->first);
            cleanse(keys, finished->first);
            self.cached_.reserve(3);
            self.cached_.push_back(plaintext_record(RecordType::handshake, 0, reply));
            self.cached_.push_back(change_cipher());
            self.cached_.push_back(std::move(finished->second));
            self.traffic_ = std::move(*fresh);
            self.transcript_ = std::move(transcript);
            self.client_random_ = random;
            self.server_random_ = server;
            return {};
        }

        [[nodiscard]] auto retransmission(this Dtls& self, Record finished) -> Result<void> {
            auto const& keys = self.secret_.keys;
            if (equal(keys, finished.wire, self.peer_finished_)) return {};
            auto window = self.traffic_->rx_window;
            auto opened = self.traffic_->finished(finished, window);
            if (!opened) return std::unexpected(opened.error());
            Wipe wipe{keys, *opened};
            if (opened->front() != 20 || !equal(keys, View(*opened).subspan(12), self.server_verify_))
                return std::unexpected(Error::rejected);
            self.traffic_->rx_window = window;
            return {};
        }

        // All changes from a new ServerHello remain local until every record
        // of this flight, including an optional Finished, has been accepted.
        [[nodiscard]] auto client_flight(this Dtls& self, View hello, Random const& random,
                                         std::optional<Record> finished) -> Result<void> {
            auto const& keys = self.secret_.keys;
            std::unique_ptr<Traffic> pending;
            Bytes next;
            if (!hello.empty() && (!self.traffic_ || !equal(keys, random, self.server_random_))) {
                auto fresh = self.secret_.derive(self.client_random_, random, false);
                if (!fresh) return std::unexpected(fresh.error());
                pending = std::move(*fresh);
                next.reserve(self.client_length_ + hello.size() + 24);
                next.append_range(View(self.transcript_).first(self.client_length_));
                next.append_range(hello);
            }
            auto* traffic = pending ? pending.get() : self.traffic_.get();
            auto& transcript = pending ? next : self.transcript_;
            if (!traffic) return std::unexpected(Error::malformed);
            if (finished) {
                auto window = traffic->rx_window;
                auto opened = traffic->finished(*finished, window);
                if (!opened) return std::unexpected(opened.error());
                Wipe wipe{keys, *opened};
                if (opened->front() != 20) return std::unexpected(Error::rejected);
                auto verify = self.secret_.verify(transcript, true);
                if (!verify) return std::unexpected(verify.error());
                Wipe wipe_verify{keys, *verify};
                if (!equal(keys, View(*opened).subspan(12), *verify)) return std::unexpected(Error::rejected);
                auto const original_length = transcript.size();
                transcript.append_range(*opened);
                auto response = finished_message(self.secret_, transcript, false, *traffic);
                if (!response) {
                    transcript.resize(original_length);
                    return std::unexpected(response.error());
                }
                cleanse(keys, response->first);
                self.cached_.reserve(2);
                self.cached_.push_back(change_cipher());
                self.cached_.push_back(std::move(response->second));
                self.server_verify_ = *verify;
                self.peer_finished_.assign_range(finished->wire);
                traffic->rx_window = window;
            }
            if (pending) {
                self.traffic_ = std::move(pending);
                cleanse(keys, self.transcript_);
                self.transcript_ = std::move(next);
                self.server_random_ = random;
            }
            if (finished) self.established_keys();
            return {};
        }

        [[nodiscard]] auto client_finished(this Dtls& self, Record finished) -> Result<void> {
            auto window = self.traffic_->rx_window;
            auto opened = self.traffic_->finished(finished, window);
            if (!opened) return std::unexpected(opened.error());
            Wipe wipe{self.secret_.keys, *opened};
            if (opened->front() != 20) return std::unexpected(Error::rejected);
            auto verify = self.secret_.verify(self.transcript_, false);
            if (!verify) return std::unexpected(verify.error());
            Wipe wipe_verify{self.secret_.keys, *verify};
            if (!equal(self.secret_.keys, View(*opened).subspan(12), *verify))
                return std::unexpected(Error::rejected);
            self.traffic_->rx_window = window;
            self.established_keys();
            self.cached_.clear();
            return {};
        }

    public:
        Dtls(Keys const& keys, DtlsCipher suite, Master const& master, Bytes id, bool responder = false)
            : secret_(keys, suite, master), id_(std::move(id)), responder_(responder) {}
        Dtls(Dtls const&) = delete;
        auto operator=(Dtls const&) -> Dtls& = delete;
        ~Dtls() {
            cleanse(secret_.keys, id_);
            cleanse(secret_.keys, transcript_);
            cleanse(secret_.keys, server_verify_);
        }

        [[nodiscard]] auto hello(this Dtls& self) -> Result<Bytes> {
            if (self.responder_ || self.client_length_ || self.id_.empty() || self.id_.size() > 32)
                return std::unexpected(Error::invalid_options);
            auto& random = self.client_random_;
            if (self.secret_.keys.host->secure_random(random.data(), random.size())) return std::unexpected(Error::crypto);
            self.transcript_ = make_hello(self.secret_.cipher, self.id_, random, true);
            self.client_length_ = self.transcript_.size();
            return plaintext_record(RecordType::handshake, 0, self.transcript_);
        }

        [[nodiscard]] auto handshake(this Dtls& self, View datagram) -> Result<void> {
            if (datagram.empty() || (self.established_ && (self.responder_ || self.cached_.empty())) ||
                (!self.responder_ && !self.client_length_)) return std::unexpected(Error::malformed);
            View hello;
            Random random{};
            std::optional<Record> finished;
            auto const& keys = self.secret_.keys;
            bool first = true;
            while (!datagram.empty()) {
                auto const record = Record::next(datagram);
                if (!record) return std::unexpected(record.error());
                if (record->type() == RecordType::handshake && !record->epoch()) {
                    if (self.responder_ && (!first || !datagram.empty())) return std::unexpected(Error::malformed);
                    hello = record->data();
                    auto r = parse_hello(keys, self.secret_.cipher, self.id_, hello, self.responder_);
                    if (!r) return std::unexpected(r.error());
                    random = *r;
                    if (self.established_ && !equal(keys, random, self.server_random_))
                        return std::unexpected(Error::rejected);
                } else if (!self.traffic_ && hello.empty()) return std::unexpected(Error::malformed);
                else if (record->type() == RecordType::change_cipher) {
                    if (record->epoch() || record->data().size() != 1 || record->data().front() != 1)
                        return std::unexpected(Error::malformed);
                } else if (record->type() == RecordType::handshake && record->epoch() == 1 && datagram.empty())
                    finished = *record;
                else return std::unexpected(Error::malformed);
                first = false;
            }
            if (self.responder_) {
                if (!self.traffic_) return self.server_hello(hello, random);
                if (!hello.empty() && !equal(keys, random, self.client_random_)) return std::unexpected(Error::rejected);
                if (finished) return self.client_finished(*finished);
                return {};
            }
            if (self.established_) {
                if (!finished) return std::unexpected(Error::malformed);
                return self.retransmission(*finished);
            }
            return self.client_flight(hello, random, finished);
        }

        [[nodiscard]] auto established(this Dtls const& self) noexcept -> bool { return self.established_; }
        [[nodiscard]] auto flight(this Dtls const& self) noexcept -> Flight const& { return self.cached_; }
        auto clear_flight(this Dtls& self) -> void {
            self.cached_.clear();
            self.peer_finished_.clear();
            cleanse(self.secret_.keys, self.server_verify_);
        }
        [[nodiscard]] auto encode(this Dtls& self, Bytes& packet, CstpType type, View payload) -> Result<void> {
            if (!self.established_) return std::unexpected(Error::closed);
            return self.traffic_->seal(packet, payload, type);
        }
        [[nodiscard]] auto decode(this Dtls& self, std::span<std::uint8_t> datagram, Plaintext& output) -> Result<void> {
            if (!self.established_) return std::unexpected(Error::closed);
            if (auto r = self.traffic_->frames(datagram, output); !r) return r;
            if (!self.cached_.empty()) self.clear_flight();
            return {};
        }
    };
}
