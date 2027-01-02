module;
#include "../../../../include/nexus/protocol_websocket_upgrade.h"
export module websocket.handshake;
import std;
import httpupgrade;
import http.header;
import http.connect;
import net.socket_stream;
import crypto;
import capy;

export namespace websocket {
    using Clock = std::chrono::steady_clock;
    using UpgradeFailure = httpupgrade::Status;
    using Handshake = nx_websocket_upgrade_v1;
    struct UpgradeReady {
        std::size_t prefetched = 0;
        std::vector<std::uint8_t> early_data;
        bool stream_fin = false;
    };

    namespace detail {
        inline auto sha1(std::uint8_t const* data, std::size_t size, std::uint8_t* output) noexcept -> int {
            unsigned written = 0;
            return boringssl::EVP_Digest(data, size, output, &written, boringssl::EVP_sha1(), nullptr) &&
                written == 20 ? 0 : -1;
        }

        inline auto text_data(nx_http_text header) noexcept -> std::span<std::uint8_t const> {
            return {reinterpret_cast<std::uint8_t const*>(header.data), header.size};
        }
    }

    template<class Stream>
    auto upgrade_early(Stream& stream, httpupgrade::Profile const& profile, Clock::time_point deadline,
        std::span<std::uint8_t const> client_early = {}) -> capy::task<std::expected<UpgradeReady, UpgradeFailure>> {
        struct Guard { Stream& stream; bool accepted = false; ~Guard() { if (!accepted) stream.cancel(); } } guard{stream};
        auto* api = profile.websocket_handshake();
        if (!api) co_return std::unexpected(UpgradeFailure::upgrade);
        nx_websocket_offer offer{};
        auto client = profile.is_client();
        if (client) {
            std::array<std::uint8_t, 16> random;
            nx_websocket_upgrade_output request{};
            if (!crypto::random_bytes(random) ||
                api->offer(profile.context(), detail::sha1, random.data(), client_early.data(), client_early.size(),
                           &offer, &request))
                co_return std::unexpected(UpgradeFailure::closed);
            std::unique_ptr<void, decltype(api->release_output)> owner(request.owner, api->release_output);
            if (!request.header.data || !request.header.size || request.header.size > http::max_header_bytes ||
                !co_await stream.send(detail::text_data(request.header), deadline))
                co_return std::unexpected(UpgradeFailure::closed);
        }
        http::HeaderBoundary boundary;
        std::array<std::uint8_t, 4096> packet;
        std::string header;
        std::size_t end = 0;
        for (;;) {
            auto state = boundary.inspect(header, &end);
            if (state == http::HeaderBoundaryStatus::complete) break;
            if (state == http::HeaderBoundaryStatus::too_large) co_return std::unexpected(UpgradeFailure::too_large);
            auto count = co_await stream.read(packet, deadline);
            if (!count || !*count || *count > packet.size()) co_return std::unexpected(UpgradeFailure::truncated);
            header.append(reinterpret_cast<char const*>(packet.data()), *count);
        }
        nx_websocket_upgrade_output response{};
        if (api->accept(profile.context(), detail::sha1, client ? &offer : nullptr, {header.data(), end}, &response))
            co_return std::unexpected(UpgradeFailure::upgrade);
        std::unique_ptr<void, decltype(api->release_output)> owner(response.owner, api->release_output);
        if (!client && (!response.header.data || !response.header.size ||
            response.header.size > http::max_header_bytes || !co_await stream.send(detail::text_data(response.header), deadline)))
            co_return std::unexpected(UpgradeFailure::closed);
        UpgradeReady ready{header.size() - end, {}, response.stream_fin != 0};
        if (response.early_bytes) {
            if (!response.early_data || response.early_bytes > 8192) co_return std::unexpected(UpgradeFailure::upgrade);
            ready.early_data.assign(response.early_data, response.early_data + response.early_bytes);
        }
        auto const* bytes = reinterpret_cast<std::uint8_t const*>(header.data());
        if (!stream.prepend_owned(std::vector<std::uint8_t>(bytes + end, bytes + header.size())))
            co_return std::unexpected(UpgradeFailure::closed);
        guard.accepted = true;
        co_return ready;
    }
}
