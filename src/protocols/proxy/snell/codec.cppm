module;
#include "../../../../include/nexus/protocol_plugin.h"
extern "C" const nx_protocol_v3* nx_builtin_snell(void);
export module snell.codec;
import std;

export namespace snell {
    inline auto filter_codec() noexcept -> nx_snell_filter const* {
        static auto const* ops = []() -> nx_snell_filter const* {
            auto api = nx_builtin_snell();
            if (!api || api->version != NX_PROTOCOL_ABI ||
                !nx_protocol_v3_has(api, offsetof(nx_protocol_v3, filter), sizeof(api->filter)) ||
                !(api->capabilities & NX_FILTER_CODEC) || !nx_filter_valid(api->filter) ||
                std::string_view(api->filter->name) != "snell") return nullptr;
            return api->filter->snell;
        }();
        return ops;
    }
    using WireRequest = nx_snell_request;
    using WirePacket = nx_snell_packet;
    inline auto wire_codec() noexcept -> nx_snell_wire_v1 const& {
        static auto const* wire = nx_snell_wire(nx_builtin_snell()->filter);
        return *wire;
    }
    inline constexpr int wire_more = NX_SNELL_MORE;
    enum class Error { invalid_length, bad_version, authentication, terminal, nonce_exhausted, invalid_request, crypto_failure };
    enum class Framing : std::uint32_t {
        legacy = NX_SNELL_LEGACY, shaped = NX_SNELL_SHAPED, unshaped = NX_SNELL_UNSHAPED, raw = NX_SNELL_RAW
    };
    class RecordState {
        nx_snell_state value_{};
    public:
        struct Lengths { std::uint16_t padding, payload; };
        auto sequence() const noexcept -> std::uint32_t { return value_.sequence; }
        auto ready() const noexcept -> bool { return value_.phase == NX_SNELL_HEADER; }
        auto pending() const noexcept -> bool { return value_.phase == NX_SNELL_BODY; }
        auto fail() noexcept -> void { value_.phase = NX_SNELL_FAILED; }
        auto body_size() const noexcept -> std::size_t { return value_.body_size; }
        auto lengths() const noexcept -> Lengths { return {value_.padding, value_.payload}; }

        auto write(Framing mode, std::uint8_t* out, std::size_t pad, std::size_t payload) noexcept
            -> std::expected<void, Error> {
            auto rc = filter_codec()->write(&value_, std::to_underlying(mode), out, pad, payload);
            if (rc == NX_FILTER_OK) return {};
            return std::unexpected(rc == NX_FILTER_LENGTH ? Error::invalid_length : Error::terminal);
        }
        auto read(Framing mode, std::uint8_t const* plain) noexcept -> std::expected<Lengths, Error> {
            switch (filter_codec()->read(&value_, std::to_underlying(mode), plain)) {
                case NX_FILTER_OK: return lengths();
                case NX_FILTER_VERSION: return std::unexpected(Error::bad_version);
                case NX_FILTER_LENGTH: return std::unexpected(Error::invalid_length);
                default: return std::unexpected(Error::terminal);
            }
        }
        auto finish(std::size_t size) noexcept -> bool { return filter_codec()->finish(&value_, size) == NX_FILTER_OK; }
        auto resume() noexcept -> bool { return filter_codec()->resume(&value_) == NX_FILTER_OK; }
    };
}
