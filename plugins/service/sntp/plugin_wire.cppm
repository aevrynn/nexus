export module plugin.sntp.wire;
import std;

export namespace sntp {
    constexpr std::size_t packet_size = 48;
    using Nonce = std::array<std::uint8_t, 8>;

    auto request(std::span<std::uint8_t, packet_size> bytes, Nonce const& nonce) noexcept -> void {
        std::ranges::fill(bytes, 0);
        bytes[0] = 0x23;
        std::ranges::copy(nonce, bytes.begin() + 40);
    }

    struct Sample {
        std::int64_t offset_ms{};
        std::uint8_t stratum{};
    };
}

namespace sntp {
    auto be32(std::span<std::uint8_t const, 4> bytes) noexcept -> std::uint32_t {
        std::uint32_t word = 0;
        for (auto byte : bytes) word = (word << 8) | byte;
        return word;
    }

    auto timestamp(std::span<std::uint8_t const, 8> bytes, std::int64_t local_ms) noexcept -> std::int64_t {
        constexpr std::int64_t ntp_epoch_delta = 2'208'988'800;
        auto local_sec = local_ms / 1000;
        auto local_ntp = static_cast<std::uint32_t>(local_sec + ntp_epoch_delta);
        // The wire counter wraps in 2036. Unfold it to the era nearest to the
        // local time before checking the offset against the supported range.
        auto seconds = static_cast<std::int32_t>(be32(bytes.first<4>()) - local_ntp);
        auto fraction = std::uint64_t(be32(bytes.last<4>()));
        return (local_sec + seconds) * 1000 + static_cast<std::int64_t>((fraction * 1000) >> 32);
    }
}

export namespace sntp {
    auto response(std::span<std::uint8_t const> bytes, Nonce const& nonce, std::int64_t sent_ms,
                  std::int64_t elapsed_ms, std::int64_t received_ms, std::int32_t max_offset) noexcept
        -> std::optional<Sample> {
        if (bytes.size() < packet_size || (bytes[0] & 7) != 4 || !std::ranges::equal(bytes.subspan(24, 8), nonce))
            return {};
        auto version = (bytes[0] >> 3) & 7;
        if (version < 3 || version > 4 || bytes[1] > 15) return {};
        if (!bytes[1]) return Sample{}; // Validated Kiss-o'-Death from the queried peer.
        if ((bytes[0] >> 6) == 3 || elapsed_ms < 0 || elapsed_ms > 30'000 || sent_ms < 0 ||
            sent_ms > 1'000'000'000'000'000 || received_ms < 0 || received_ms > 1'000'000'000'000'000)
            return {};
        auto arrived = sent_ms + elapsed_ms;
        if (std::abs(arrived - received_ms) > 250) return {}; // The system wall clock stepped during the exchange.

        auto receive = bytes.subspan<32, 8>();
        auto transmit = bytes.subspan<40, 8>();
        if (std::ranges::all_of(receive, [](auto b) { return b == 0; }) ||
            std::ranges::all_of(transmit, [](auto b) { return b == 0; })) return {};
        auto t2 = timestamp(receive, sent_ms);
        auto t3 = timestamp(transmit, sent_ms);
        auto delay = elapsed_ms - (t3 - t2);
        auto offset = ((t2 - sent_ms) + (t3 - arrived)) / 2;
        if (t3 < t2 || delay < -1 || std::abs(offset) > max_offset) return {};
        return Sample{offset, bytes[1]};
    }
}
