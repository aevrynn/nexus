module;
#include "../../../../include/nexus/protocol_http_upgrade.h"
#include "../../../../include/nexus/protocol_websocket.h"
#include "../../../../include/nexus/protocol_websocket_upgrade.h"
export module httpupgrade;
import std;
import http.header;

export namespace httpupgrade {
    inline constexpr std::size_t max_extra_fields = 64;
    enum class Status { incomplete, accepted, malformed, too_large, upgrade, truncated, closed };

    class Profile {
        bool client_ = false;
        std::uint32_t max_early_data_=0;
        std::shared_ptr<void> plugin_;
        nx_http_upgrade_v1 const* table_ = nullptr;
        std::string_view prepared_header_;
        nx_websocket_v1 const* frames_ = nullptr;
        nx_websocket_upgrade_v1 const* handshake_ = nullptr;
    public:
        static auto bind(nx_http_upgrade_v1 const*, nx_http_upgrade_options const&) -> std::expected<Profile, Status>;
        auto inspect(std::string_view header) const noexcept -> Status;
        static auto bind_websocket(nx_websocket_v1 const*, nx_websocket_upgrade_v1 const*,
            nx_websocket_upgrade_options const&) -> std::expected<Profile, Status>;
        auto frames() const noexcept -> nx_websocket_v1 const* { return frames_; }
        auto websocket_handshake() const noexcept -> nx_websocket_upgrade_v1 const* { return handshake_; }
        auto context() const noexcept -> void const* { return plugin_.get(); }
        auto is_client() const noexcept -> bool { return client_; }
        auto websocket() const noexcept -> bool { return handshake_ != nullptr; }
        auto wire() const noexcept -> std::string_view { return prepared_header_; }
        auto max_early_data() const noexcept -> std::uint32_t { return max_early_data_; }
    };
    struct FeedResult { Status status=Status::incomplete; std::size_t consumed=0; };
    // Retain only the header, stop exactly after CRLFCRLF and leave all tunnel
    // bytes with the caller. Work and storage are bounded by the shared H1
    // limits; arbitrarily fragmented input does not trigger repeated parsing.
    class HeaderDecoder {
        Profile const& profile_;
        std::array<char,http::max_header_bytes> input_{};
        std::size_t size_=0;
        Status status_=Status::incomplete;
    public:
        explicit HeaderDecoder(Profile const& profile) noexcept : profile_(profile) {}
        HeaderDecoder(HeaderDecoder const&)=delete;
        auto operator=(HeaderDecoder const&) -> HeaderDecoder& = delete;
        auto feed(std::span<std::uint8_t const> input) noexcept -> FeedResult;
        auto status() const noexcept -> Status { return status_; }
        auto finish() noexcept -> Status { if (status_==Status::incomplete) status_=Status::truncated; return status_; }
        auto close() noexcept -> void { status_=Status::closed; }
    };
}

module :private;

namespace httpupgrade {
    auto Profile::bind(nx_http_upgrade_v1 const* table, nx_http_upgrade_options const& options)
        -> std::expected<Profile, Status> {
        if (!nx_http_upgrade_valid(table)) return std::unexpected(Status::upgrade);
        auto* state = table->prepare(&options);
        if (!state) return std::unexpected(Status::malformed);
        Profile profile;
        profile.plugin_ = std::shared_ptr<void>(state, table->release);
        profile.table_ = table;
        profile.client_ = options.client != 0;
        auto wire = table->outgoing(state);
        if (!wire.data || !wire.size || wire.size > http::max_header_bytes)
            return std::unexpected(Status::malformed);
        profile.prepared_header_ = std::string_view(wire.data, wire.size);
        return profile;
    }

    auto Profile::bind_websocket(nx_websocket_v1 const* frames, nx_websocket_upgrade_v1 const* handshake,
        nx_websocket_upgrade_options const& options) -> std::expected<Profile, Status> {
        if (!nx_websocket_valid(frames) || !nx_websocket_upgrade_valid(handshake)) return std::unexpected(Status::upgrade);
        Profile profile;
        auto* state = handshake->prepare(&options, &profile.max_early_data_);
        if (!state) return std::unexpected(Status::malformed);
        profile.plugin_ = std::shared_ptr<void>(state, handshake->release);
        profile.client_ = options.http.client != 0;
        profile.frames_ = frames;
        profile.handshake_ = handshake;
        return profile;
    }

    auto Profile::inspect(std::string_view header) const noexcept -> Status {
        return table_ && table_->accept(plugin_.get(), {header.data(), header.size()}) == 0
            ? Status::accepted : Status::upgrade;
    }

    auto HeaderDecoder::feed(std::span<std::uint8_t const> input) noexcept -> FeedResult {
        if (status_!=Status::incomplete) return {status_,0};
        std::size_t consumed=0;
        while (consumed<input.size()) {
            input_[size_++]=static_cast<char>(input[consumed++]);
            if (size_>=4 && std::string_view(input_.data()+size_-4,4)=="\r\n\r\n") {
                auto header=std::string_view(input_.data(),size_);
                status_=profile_.inspect(header);
                return {status_,consumed};
            }
            if (size_==input_.size()) { status_=Status::too_large; return {status_,consumed}; }
        }
        return {status_,consumed};
    }
}
