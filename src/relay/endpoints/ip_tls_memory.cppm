module;
#include "../../../include/nexus/protocol_tls_memory.h"
export module relay.endpoints.ip_tls_memory;
import std;
import crypto;
import tls.profiles;
import tls.mtls;
import tls.server_handshake_io;
import tls.client_handshake_io;
import tls.application_io;

namespace relay::endpoints::memory_tls {
    using Bytes = std::span<std::uint8_t const>;
    using Client = tls::ShapedClientProfile;
    struct Server {
        tls::ServerCredential credential;
        tls::ServerClientAuthConfig auth;
    };

    auto buffer(Bytes data) noexcept -> nx_tls_bytes { return {data.data(), data.size()}; }

    struct Stream {
        std::variant<std::monostate, tls::ClientHandshakeIo, tls::ServerHandshakeIo> handshake;
        std::optional<tls::ApplicationIo> records;
        std::optional<tls::VerifiedPeerCertificate> certificate;
        std::vector<std::uint8_t> plain;
        std::vector<std::uint8_t> alert;
        std::size_t alert_pos{};
        ~Stream() { crypto::cleanse(plain); }

        [[nodiscard]] auto step(this Stream& self, Bytes input, std::uint64_t now, std::size_t& consumed,
                                nx_tls_bytes& plain) -> int {
            if (self.records) {
                if (input.empty()) return NX_TLS_ESTABLISHED;
                auto result = self.records->feed(input);
                if (!result) return NX_TLS_FAILED;
                consumed = result->consumed;
                if (result->event) {
                    auto& event = *result->event;
                    if (event.kind == tls::ApplicationEventKind::data) {
                        crypto::cleanse(self.plain);
                        self.plain = std::move(event.data);
                        plain = buffer(self.plain);
                    }
                    if (event.kind == tls::ApplicationEventKind::close_notify) return NX_TLS_PEER_CLOSED;
                    if (event.kind == tls::ApplicationEventKind::fatal_alert) return NX_TLS_FAILED;
                }
                return NX_TLS_ESTABLISHED;
            }
            auto advance = [&](auto& hs) -> int {
                using H = std::remove_cvref_t<decltype(hs)>;
                if (!hs.complete()) {
                    if (input.empty()) {
                        if (!hs.tick(now)) return NX_TLS_FAILED;
                    } else {
                        auto got = hs.feed(input, now);
                        if (!got) {
                            if constexpr (std::same_as<H, tls::ServerHandshakeIo>) {
                                if (auto alert = hs.take_fatal_alert()) self.alert = std::move(*alert);
                                if (got.error() == tls::ServerHandshakeIoError::authentication_failed)
                                    return NX_TLS_REJECTED;
                            } else if (got.error() == tls::ClientHandshakeIoError::authentication_failed)
                                return NX_TLS_REJECTED;
                            return NX_TLS_FAILED;
                        }
                        consumed = got->consumed;
                    }
                    if (!hs.complete()) return NX_TLS_HANDSHAKING;
                }
                if constexpr (std::same_as<H, tls::ServerHandshakeIo>)
                    self.certificate = hs.take_peer_certificate();
                auto records = hs.take_application_records();
                if (!records) return NX_TLS_FAILED;
                self.records.emplace(std::move(*records));
                return NX_TLS_ESTABLISHED;
            };
            auto* client = std::get_if<tls::ClientHandshakeIo>(&self.handshake);
            auto status = client ? advance(*client) : advance(std::get<tls::ServerHandshakeIo>(self.handshake));
            if (self.records) self.handshake.emplace<0>();
            return status;
        }
    };

    auto stream(nx_tls_memory* handle) noexcept -> Stream* { return reinterpret_cast<Stream*>(handle); }
    auto stream(nx_tls_memory const* handle) noexcept -> Stream const* { return reinterpret_cast<Stream const*>(handle); }

    template<class Profile>
    auto open(void const* ctx, std::uint64_t now, std::uint64_t deadline) noexcept -> nx_tls_memory* try {
        if (!ctx || deadline <= now) return nullptr;
        auto const& profile = *static_cast<Profile const*>(ctx);
        auto state = std::make_unique<Stream>();
        if constexpr (std::same_as<Profile, Client>) {
            auto wall = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto hs = profile.handshake(now, deadline, wall);
            if (!hs) return nullptr;
            state->handshake.emplace<tls::ClientHandshakeIo>(std::move(*hs));
        } else {
            auto hs = tls::make_server_handshake(profile.credential, now, deadline, {}, std::string_view{}, {}, profile.auth);
            if (!hs) return nullptr;
            state->handshake.emplace<tls::ServerHandshakeIo>(std::move(*hs));
        }
        return reinterpret_cast<nx_tls_memory*>(state.release());
    } catch (...) { return nullptr; }

    auto feed(nx_tls_memory* handle, nx_tls_bytes input, std::uint64_t now,
              std::size_t* consumed, nx_tls_bytes* plain) noexcept -> int {
        if (!handle || !consumed || !plain || (!input.data && input.size) || input.size > PTRDIFF_MAX) return NX_TLS_FAILED;
        *consumed = 0;
        *plain = {};
        try { return stream(handle)->step({input.data, input.size}, now, *consumed, *plain); }
        catch (...) { return NX_TLS_FAILED; }
    }

    auto output(nx_tls_memory const* handle) noexcept -> nx_tls_bytes {
        if (!handle) return {};
        auto const& s = *stream(handle);
        if (!s.alert.empty()) return buffer(Bytes(s.alert).subspan(s.alert_pos));
        if (s.records) return buffer(s.records->pending_output());
        if (auto* hs = std::get_if<tls::ClientHandshakeIo>(&s.handshake)) return buffer(hs->pending_output());
        if (auto* hs = std::get_if<tls::ServerHandshakeIo>(&s.handshake)) return buffer(hs->pending_output());
        return {};
    }

    auto written(nx_tls_memory* handle, std::size_t n, std::uint64_t now) noexcept -> int try {
        if (!handle) return -1;
        auto& s = *stream(handle);
        if (!s.alert.empty()) {
            if (n > s.alert.size() - s.alert_pos) return -1;
            s.alert_pos += n;
            return 0;
        }
        if (s.records) return s.records->written(n) ? 0 : -1;
        if (auto* hs = std::get_if<tls::ClientHandshakeIo>(&s.handshake)) return hs->written(n, now) ? 0 : -1;
        return std::get<tls::ServerHandshakeIo>(s.handshake).written(n, now) ? 0 : -1;
    } catch (...) { return -1; }

    auto send(nx_tls_memory* handle, nx_tls_bytes data) noexcept -> int try {
        if (!handle || (!data.data && data.size) || data.size > PTRDIFF_MAX) return -1;
        auto& app = stream(handle)->records;
        return app && app->send({data.data, data.size}) ? 0 : -1;
    } catch (...) { return -1; }

    auto peer(nx_tls_memory const* handle, nx_option_text* out) noexcept -> int {
        if (!handle || !out || !stream(handle)->records) return -1;
        auto const& cert = stream(handle)->certificate;
        if (!cert) return 0;
        *out = {cert->common_name.data(), cert->common_name.size()};
        return 1;
    }

    template<class Profile>
    auto bind_profile(Profile profile) -> std::shared_ptr<nx_tls_memory_v1 const> {
        // The worker borrows the table from its binding. The same allocation
        // pins the immutable TLS profile for every worker and subsequent rekey.
        struct Binding {
            Profile profile;
            nx_tls_memory_v1 api;
        };
        auto binding = std::make_shared<Binding>(std::move(profile), nx_tls_memory_v1{});
        auto* context = [&] {
            if constexpr (std::same_as<Profile, std::shared_ptr<Client const>>) return binding->profile.get();
            else return &binding->profile;
        }();
        using Context = std::remove_cvref_t<decltype(*context)>;
        binding->api = {NX_TLS_MEMORY_ABI, sizeof(nx_tls_memory_v1), context, open<Context>,
                        [](nx_tls_memory* p) noexcept { delete stream(p); }, feed, output, written, send, peer};
        auto* api = &binding->api;
        return {std::move(binding), api};
    }
}

export namespace relay::endpoints {
    [[nodiscard]] auto make_memory_tls(std::shared_ptr<tls::ShapedClientProfile const> profile)
        -> std::shared_ptr<nx_tls_memory_v1 const> {
        if (!profile) return {};
        return memory_tls::bind_profile(std::move(profile));
    }
    [[nodiscard]] auto make_memory_tls(tls::ServerCredential credential, tls::ServerClientAuthConfig auth)
        -> std::shared_ptr<nx_tls_memory_v1 const> {
        return memory_tls::bind_profile(memory_tls::Server{std::move(credential), std::move(auth)});
    }
}
