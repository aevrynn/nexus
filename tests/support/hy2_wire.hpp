#pragma once

namespace hy2_test {
    using Bytes = std::vector<std::uint8_t>;
    inline auto header(std::uint64_t tag, std::string_view text = {}, hy2_plugin::Bytes padding = {})
        -> std::optional<Bytes> {
        Bytes output(6 + text.size() + padding.size());
        auto n = hy2_plugin::encode_header(output, tag, text, padding);
        if (!n) return {};
        output.resize(n);
        return output;
    }
    inline auto datagram(hy2_plugin::Packet const& packet) -> std::optional<Bytes> {
        Bytes wire(10 + packet.address.size() + packet.payload.size());
        auto n = hy2_plugin::encode_prefix(wire, packet);
        if (!n) return {};
        std::ranges::copy(packet.payload, wire.begin() + n);
        wire.resize(n + packet.payload.size());
        return wire;
    }
    inline auto fragment(std::uint32_t session, std::string_view address,
                         hy2_plugin::Bytes payload, std::size_t max) -> std::vector<Bytes> {
        hy2_plugin::Transmitter tx;
        if (tx.submit(session, address, payload, max) != NX_QUIC_PENDING) return {};
        std::vector<Bytes> output;
        for (;;) {
            nx_quic_bytes header{}, data{};
            if (tx.pending(header, data) != NX_QUIC_OK || header.size + data.size > max) return {};
            auto& wire = output.emplace_back(header.data, header.data + header.size);
            if (data.size) wire.insert(wire.end(), data.data, data.data + data.size);
            auto rc = tx.accepted();
            if (rc == NX_QUIC_OK) return output;
            if (rc != NX_QUIC_PENDING) return {};
        }
    }
}
