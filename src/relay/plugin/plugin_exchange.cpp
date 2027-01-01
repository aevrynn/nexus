module;
#include "../../../include/nexus/protocol_secure_stream.h"
module relay.plugin;
import std;
import capy;
import relay.plugin_io;
#ifdef NEXUS_PLUGIN_TLS
import crypto;
import platform.ip_address;
import tls.client_session_handshake;
import tls.profiles;
import tls.fingerprint;
#endif

namespace relay::plugin {
#ifdef NEXUS_PLUGIN_TLS
    namespace {
        [[nodiscard]] auto start_transcript(tls::ShapedClientProfile const& settings)
            -> std::optional<tls::ClientSessionHandshake> {
            auto const& profile = settings.profile();
            auto ip = platform::parse_ip_address(profile.server_name);
            auto sni = ip ? std::optional<std::string_view>{} : std::optional<std::string_view>{profile.server_name};
            std::array<std::string_view, 16> alpn;
            if (profile.alpn.size() > alpn.size()) return {};
            std::ranges::copy(profile.alpn, alpn.begin());
            auto fingerprint = tls::make_profile_fingerprint_config(
                settings.fingerprint(), profile.key_share, profile.hybrid_only, tls::HandshakeTransport::tcp);
            auto shaped = tls::make_fingerprint_hello(sni, std::span(alpn).first(profile.alpn.size()), fingerprint);
            if (!shaped) return {};
            if (shaped->hello.session_id.size() != 32) {
                shaped->hello.session_id.resize(32);
                if (!crypto::random_bytes(shaped->hello.session_id)) return {};
            }
            auto peer = ip ? ip->view() : Input{reinterpret_cast<std::uint8_t const*>(profile.server_name.data()),
                                               profile.server_name.size()};
            auto now = std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()).count();
            auto handshake = tls::ClientSessionHandshake::create(
                std::move(shaped->hello), shaped->initial_groups(), profile.anchors,
                ip ? tls::PeerNameKind::ip : tls::PeerNameKind::dns, peer, now);
            if (!handshake) return {};
            handshake->set_certificate_pins(profile.certificate_pins);
            if (profile.client_credential) handshake->set_client_credential(profile.client_credential);
            return std::move(*handshake);
        }
    }

    auto run_exchange(Profile const& profile, void* state, StreamIo& stream,
                      Deadline deadline, std::stop_token stop) -> capy::task<bool> {
        auto canceled = [&] {
            return stop.stop_requested() || (deadline && std::chrono::steady_clock::now() >= *deadline);
        };
        if (!profile.secure || canceled()) co_return false;
        auto handshake = start_transcript(*profile.secure);
        if (!handshake) co_return false;
        auto const& api = *profile.exchange;
        {
            auto hello = handshake->initial_record();
            if (!hello) co_return false;
            std::array<std::uint8_t, 32> id{};
            nx_exchange_frame wire{};
            if (api.client_hello(state, hello->data(), hello->size(), id.data(), &wire) != NX_READY ||
                !wire.data || !wire.size || wire.size > PTRDIFF_MAX || !handshake->replace_session_id(id))
                co_return false;
            if (!(co_await stream.send({wire.data, wire.size}, deadline)) || !handshake->sent())
                co_return false;
        }

        // Every transfer ends at a protocol frame boundary. Only feed that
        // frame to TLS. The next frame may already use the plugin's keys.
        std::array<std::uint8_t, 16640> input;
        while (!canceled()) {
            auto read = co_await stream.read(input, deadline);
            if (!read || !*read || *read > input.size() || canceled()) co_return false;
            auto remaining = Input(input).first(*read);
            while (!remaining.empty()) {
                nx_exchange_frame frame{};
                std::size_t consumed = 0;
                if (api.transfer(state, NX_EXCHANGE_SERVER, remaining.data(), remaining.size(), &consumed, &frame)
                        != NX_READY || !consumed || consumed > remaining.size() ||
                    (frame.size && !frame.data) || frame.size > PTRDIFF_MAX) co_return false;
                remaining = remaining.subspan(consumed);
                Input feed{frame.data, frame.size};
                while (!feed.empty()) {
                    auto result = handshake->feed(feed);
                    if (!result || !result->consumed || result->consumed > feed.size()) co_return false;
                    feed = feed.subspan(result->consumed);
                    if (result->outbound && (!(co_await stream.send(*result->outbound, deadline)) ||
                                             !handshake->sent() || canceled())) co_return false;
                }
                if (handshake->complete())
                    co_return !canceled() && api.verified(state, remaining.data(), remaining.size()) == NX_READY;
            }
        }
        co_return false;
    }
#else
    auto run_exchange(Profile const&, void*, StreamIo&, Deadline, std::stop_token) -> capy::task<bool> {
        co_return false;
    }
#endif
}
