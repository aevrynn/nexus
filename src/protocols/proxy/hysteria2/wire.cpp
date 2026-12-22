module hysteria2.wire;
import std;
import quic.varint;

namespace hysteria2 {
    auto TcpHeader::request(std::string_view address, std::span<std::uint8_t const> padding) noexcept
        -> std::expected<TcpHeader, WireStatus> {
        if (address.empty()) return std::unexpected(WireStatus::invalid_length);
        if (address.size() > max_address_bytes || padding.size() > max_padding_bytes) return std::unexpected(WireStatus::too_large);
        return TcpHeader(tcp_request_type, address, padding);
    }
    auto TcpHeader::response(TcpStatus status, std::string_view message, std::span<std::uint8_t const> padding) noexcept
        -> std::expected<TcpHeader, WireStatus> {
        if (status != TcpStatus::success && status != TcpStatus::error) return std::unexpected(WireStatus::invalid_status);
        if (message.size() > max_message_bytes || padding.size() > max_padding_bytes) return std::unexpected(WireStatus::too_large);
        return TcpHeader(static_cast<std::uint8_t>(status), message, padding);
    }
    auto TcpHeader::size() const noexcept -> std::size_t {
        return quic::varint_size(tag_) + quic::varint_size(text_.size()) + text_.size()
             + quic::varint_size(padding_.size()) + padding_.size();
    }
    auto TcpHeader::write(std::span<std::uint8_t> output) const noexcept -> bool {
        if (output.size() < size()) return false;
        auto put = [&](std::uint64_t value) noexcept { output = output.subspan(*quic::write_varint(output, value)); };
        put(tag_);
        put(text_.size());
        if (!text_.empty()) std::memcpy(output.data(), text_.data(), text_.size());
        output = output.subspan(text_.size());
        put(padding_.size());
        if (!padding_.empty()) std::memcpy(output.data(), padding_.data(), padding_.size());
        return true;
    }

    static auto materialize(std::expected<TcpHeader, WireStatus> header) -> std::expected<std::vector<std::uint8_t>, WireStatus> {
        if (!header) return std::unexpected(header.error());
        std::vector<std::uint8_t> output(header->size());
        if (!header->write(output)) return std::unexpected(WireStatus::too_large);
        return output;
    }
    auto encode_tcp_request(std::string_view address, std::span<std::uint8_t const> padding)
        -> std::expected<std::vector<std::uint8_t>, WireStatus> {
        return materialize(TcpHeader::request(address, padding));
    }
    auto encode_tcp_response(TcpStatus status, std::string_view message, std::span<std::uint8_t const> padding)
        -> std::expected<std::vector<std::uint8_t>, WireStatus> {
        return materialize(TcpHeader::response(status, message, padding));
    }

    template<TcpHeaderKind Kind>
    auto TcpHeaderDecoder<Kind>::feed(std::span<std::uint8_t const> input) noexcept -> WireFeed {
        if (status_!=WireStatus::incomplete) return {status_,0};
        std::size_t consumed=0;
        while (field_!=Field::done) {
            if (field_==Field::padding && !remaining_) { field_=Field::done; break; }
            if (consumed==input.size()) return {WireStatus::incomplete,consumed};
            if (field_==Field::tag && Kind==TcpHeaderKind::response) {
                auto byte=input[consumed++];
                if (byte>1) return fail(WireStatus::invalid_status,consumed);
                response_=static_cast<TcpStatus>(byte); field_=Field::length;
                continue;
            }
            if (field_==Field::tag || field_==Field::length || field_==Field::padding_length) {
                auto decoded=integer_.feed(input.subspan(consumed)); consumed+=decoded.consumed;
                if (decoded.status!=quic::VarintStatus::accepted) return {WireStatus::incomplete,consumed};
                integer_.reset();
                if (field_==Field::tag) {
                    if (decoded.value!=tcp_request_type) return fail(WireStatus::invalid_type,consumed);
                    field_=Field::length;
                } else if (field_==Field::length) {
                    if constexpr (Kind==TcpHeaderKind::request)
                        if (!decoded.value) return fail(WireStatus::invalid_length,consumed);
                    if (decoded.value>text_.size()) return fail(WireStatus::too_large,consumed);
                    remaining_=static_cast<std::size_t>(decoded.value);
                    field_=remaining_ ? Field::text : Field::padding_length;
                } else {
                    if (decoded.value>max_padding_bytes) return fail(WireStatus::too_large,consumed);
                    remaining_=static_cast<std::size_t>(decoded.value); field_=Field::padding;
                }
            } else {
                auto copied=std::min(remaining_,input.size()-consumed);
                if (field_==Field::text) {
                    std::copy_n(input.begin()+consumed,copied,text_.begin()+size_); size_+=copied;
                }
                consumed+=copied; remaining_-=copied;
                if (!remaining_) field_=field_==Field::text ? Field::padding_length : Field::done;
            }
        }
        status_=WireStatus::accepted; return {status_,consumed};
    }

    template auto TcpHeaderDecoder<TcpHeaderKind::request>::feed(std::span<std::uint8_t const>) noexcept -> WireFeed;
    template auto TcpHeaderDecoder<TcpHeaderKind::response>::feed(std::span<std::uint8_t const>) noexcept -> WireFeed;
}
