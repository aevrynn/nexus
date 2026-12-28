module tuic.wire;
import std;
import crypto;
import tls.schedule;

namespace tuic {
    namespace {
        auto write_u16(std::uint8_t* dst, std::uint16_t value) noexcept -> void {
            dst[0] = static_cast<std::uint8_t>(value >> 8);
            dst[1] = static_cast<std::uint8_t>(value);
        }
        auto read_u16(std::span<std::uint8_t const> src) noexcept -> std::uint16_t {
            return static_cast<std::uint16_t>((static_cast<std::uint16_t>(src[0]) << 8) | src[1]);
        }
        auto encode_address_into(TargetAddress const& addr, std::uint8_t* dst) noexcept -> std::size_t {
            dst[0] = static_cast<std::uint8_t>(addr.type);
            std::size_t pos = 1;
            switch (addr.type) {
                case AddressType::none:
                    return pos;
                case AddressType::ipv4:
                    std::memcpy(dst + pos, addr.address.data(), 4);
                    pos += 4;
                    break;
                case AddressType::ipv6:
                    std::memcpy(dst + pos, addr.address.data(), 16);
                    pos += 16;
                    break;
                case AddressType::domain:
                    dst[pos++] = static_cast<std::uint8_t>(addr.domain.size());
                    std::memcpy(dst + pos, addr.domain.data(), addr.domain.size());
                    pos += addr.domain.size();
                    break;
            }
            write_u16(dst + pos, addr.port);
            return pos + 2;
        }
        auto encode_packet_into(
            std::uint8_t* dst,
            std::uint16_t assoc_id,
            std::uint16_t packet_id,
            std::uint8_t frag_total,
            std::uint8_t frag_id,
            TargetAddress const& destination,
            std::span<std::uint8_t const> payload) noexcept -> std::size_t {
            dst[0] = version;
            dst[1] = static_cast<std::uint8_t>(Command::packet);
            write_u16(dst + 2, assoc_id);
            write_u16(dst + 4, packet_id);
            dst[6] = frag_total;
            dst[7] = frag_id;
            write_u16(dst + 8, static_cast<std::uint16_t>(payload.size()));
            std::size_t const pos = 10 + encode_address_into(destination, dst + 10);
            if (!payload.empty()) std::memcpy(dst + pos, payload.data(), payload.size());
            return pos + payload.size();
        }
    }

    auto parse_uuid(std::string_view text) noexcept -> std::optional<std::array<std::uint8_t, 16>> {
        if (text.size() != 36) return std::nullopt;
        auto hex = [](char c) -> int {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return -1;
        };
        std::array<std::uint8_t, 16> out{};
        std::size_t j = 0;
        for (std::size_t i = 0; i < 36;) {
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (text[i++] != '-') return std::nullopt;
                continue;
            }
            if (i + 1 >= 36 || j >= 16) return std::nullopt;
            int hi = hex(text[i++]);
            int lo = hex(text[i++]);
            if (hi < 0 || lo < 0) return std::nullopt;
            out[j++] = static_cast<std::uint8_t>((hi << 4) | lo);
        }
        return j == 16 ? std::optional(out) : std::nullopt;
    }

    auto encoded_address_size(TargetAddress const& addr) noexcept -> std::optional<std::size_t> {
        switch (addr.type) {
            case AddressType::none: return 1;
            case AddressType::ipv4: return 1 + 4 + 2;
            case AddressType::ipv6: return 1 + 16 + 2;
            case AddressType::domain:
                if (addr.domain.empty() || addr.domain.size() > 255) return {};
                return 1 + 1 + addr.domain.size() + 2;
        }
        return {};
    }

    auto encode_address(TargetAddress const& addr, std::vector<std::uint8_t>& out) -> bool {
        auto const size = encoded_address_size(addr);
        if (!size || *size > out.max_size() - out.size()) return false;
        auto const start = out.size();
        out.resize(start + *size);
        encode_address_into(addr, out.data() + start);
        return true;
    }

    auto decode_address(std::span<std::uint8_t const> input)
        -> std::expected<std::pair<TargetAddress, std::size_t>, WireError> {
        if (input.empty()) return std::unexpected(WireError::incomplete);
        TargetAddress addr;
        addr.type = static_cast<AddressType>(input[0]);
        std::size_t pos = 1;
        switch (addr.type) {
            case AddressType::none:
                return std::pair{std::move(addr), pos};
            case AddressType::ipv4:
                if (input.size() < pos + 4 + 2) return std::unexpected(WireError::incomplete);
                std::copy_n(input.begin() + pos, 4, addr.address.begin());
                pos += 4;
                addr.port = read_u16(input.subspan(pos, 2));
                return std::pair{std::move(addr), pos + 2};
            case AddressType::ipv6:
                if (input.size() < pos + 16 + 2) return std::unexpected(WireError::incomplete);
                std::copy_n(input.begin() + pos, 16, addr.address.begin());
                pos += 16;
                addr.port = read_u16(input.subspan(pos, 2));
                return std::pair{std::move(addr), pos + 2};
            case AddressType::domain: {
                if (input.size() < pos + 1) return std::unexpected(WireError::incomplete);
                auto dlen = static_cast<std::size_t>(input[pos++]);
                if (!dlen) return std::unexpected(WireError::invalid);
                if (input.size() < pos + dlen + 2) return std::unexpected(WireError::incomplete);
                addr.domain.assign(reinterpret_cast<char const*>(input.data() + pos), dlen);
                pos += dlen;
                addr.port = read_u16(input.subspan(pos, 2));
                return std::pair{std::move(addr), pos + 2};
            }
        }
        return std::unexpected(WireError::invalid);
    }

    auto derive_auth_token(
        crypto::Hash hash,
        std::span<std::uint8_t const> exporter_master,
        std::span<std::uint8_t const, 16> uuid,
        std::string_view password) -> std::expected<std::array<std::uint8_t, 32>, crypto::Error> {
        if (password.size() > 255) return std::unexpected(crypto::Error::invalid_length);
        std::string_view label(reinterpret_cast<char const*>(uuid.data()), uuid.size());
        std::span<std::uint8_t const> context(reinterpret_cast<std::uint8_t const*>(password.data()), password.size());
        auto secret = tls::export_keying_material(hash, exporter_master, label, context, 32);
        if (!secret) return std::unexpected(secret.error());
        if (secret->view().size() != 32) return std::unexpected(crypto::Error::backend_failure);
        std::array<std::uint8_t, 32> token{};
        std::copy_n(secret->view().begin(), 32, token.begin());
        return token;
    }

    auto encode_authenticate(Authenticate const& msg) -> std::array<std::uint8_t, authenticate_size> {
        std::array<std::uint8_t, authenticate_size> out{};
        out[0] = version;
        out[1] = static_cast<std::uint8_t>(Command::authenticate);
        std::ranges::copy(msg.uuid, out.begin() + 2);
        std::ranges::copy(msg.token, out.begin() + 18);
        return out;
    }

    auto decode_authenticate(std::span<std::uint8_t const> input)
        -> std::expected<Authenticate, WireError> {
        if (input.size() < 2) return std::unexpected(WireError::incomplete);
        if (input[0] != version) return std::unexpected(WireError::unsupported_version);
        if (input[1] != static_cast<std::uint8_t>(Command::authenticate)) return std::unexpected(WireError::unsupported_command);
        if (input.size() < authenticate_size) return std::unexpected(WireError::incomplete);
        Authenticate msg;
        std::copy_n(input.begin() + 2, 16, msg.uuid.begin());
        std::copy_n(input.begin() + 18, 32, msg.token.begin());
        return msg;
    }

    auto encode_connect(TargetAddress const& target) -> std::expected<std::vector<std::uint8_t>, WireError> {
        auto const size = encoded_address_size(target);
        if (target.type == AddressType::none || !size) return std::unexpected(WireError::invalid);
        std::vector<std::uint8_t> out(2 + *size);
        if (auto encoded = encode_connect(target, out); !encoded) return std::unexpected(encoded.error());
        return out;
    }

    auto encode_connect(TargetAddress const& target, std::span<std::uint8_t> out) noexcept
        -> std::expected<std::span<std::uint8_t const>, WireError> {
        auto const size = encoded_address_size(target);
        if (target.type == AddressType::none || !size) return std::unexpected(WireError::invalid);
        if (out.size() < 2 + *size) return std::unexpected(WireError::too_large);
        out[0] = version;
        out[1] = static_cast<std::uint8_t>(Command::connect);
        return out.first(2 + encode_address_into(target, out.data() + 2));
    }

    auto decode_connect(std::span<std::uint8_t const> input)
        -> std::expected<std::pair<TargetAddress, std::size_t>, WireError> {
        if (input.size() < 2) return std::unexpected(WireError::incomplete);
        if (input[0] != version) return std::unexpected(WireError::unsupported_version);
        if (input[1] != static_cast<std::uint8_t>(Command::connect)) return std::unexpected(WireError::unsupported_command);
        auto addr = decode_address(input.subspan(2));
        if (!addr) return std::unexpected(addr.error());
        if (addr->first.type == AddressType::none) return std::unexpected(WireError::invalid);
        return std::pair{std::move(addr->first), 2 + addr->second};
    }

    auto encode_dissociate(std::uint16_t assoc_id) noexcept -> std::array<std::uint8_t, dissociate_size> {
        return {version, static_cast<std::uint8_t>(Command::dissociate),
                static_cast<std::uint8_t>(assoc_id >> 8), static_cast<std::uint8_t>(assoc_id)};
    }

    auto decode_dissociate(std::span<std::uint8_t const> input) noexcept
        -> std::expected<std::uint16_t, WireError> {
        if (input.size() < 2) return std::unexpected(WireError::incomplete);
        if (input[0] != version) return std::unexpected(WireError::unsupported_version);
        if (input[1] != static_cast<std::uint8_t>(Command::dissociate)) return std::unexpected(WireError::unsupported_command);
        if (input.size() < dissociate_size) return std::unexpected(WireError::incomplete);
        return read_u16(input.subspan(2, 2));
    }

    auto encode_heartbeat() noexcept -> std::array<std::uint8_t, heartbeat_size> {
        return {version, static_cast<std::uint8_t>(Command::heartbeat)};
    }

    auto decode_heartbeat(std::span<std::uint8_t const> input) noexcept
        -> std::expected<void, WireError> {
        if (input.size() < 2) return std::unexpected(WireError::incomplete);
        if (input[0] != version) return std::unexpected(WireError::unsupported_version);
        if (input[1] != static_cast<std::uint8_t>(Command::heartbeat)) return std::unexpected(WireError::unsupported_command);
        return {};
    }

    auto encode_packet(
        std::uint16_t assoc_id,
        std::uint16_t packet_id,
        std::uint8_t frag_total,
        std::uint8_t frag_id,
        TargetAddress const& destination,
        std::span<std::uint8_t const> payload) -> std::expected<std::vector<std::uint8_t>, WireError> {
        if (!frag_total || frag_id >= frag_total || payload.size() > 65535) return std::unexpected(WireError::invalid);
        auto addr_len = encoded_address_size(destination);
        if (!addr_len) return std::unexpected(WireError::invalid);
        std::vector<std::uint8_t> out(10 + *addr_len + payload.size());
        encode_packet_into(out.data(), assoc_id, packet_id, frag_total, frag_id, destination, payload);
        return out;
    }

    auto decode_packet(std::span<std::uint8_t const> input)
        -> std::expected<PacketView, WireError> {
        if (input.size() < 2) return std::unexpected(WireError::incomplete);
        if (input[0] != version) return std::unexpected(WireError::unsupported_version);
        if (input[1] != static_cast<std::uint8_t>(Command::packet)) return std::unexpected(WireError::unsupported_command);
        if (input.size() < 10) return std::unexpected(WireError::incomplete);
        PacketHeader header;
        header.assoc_id = read_u16(input.subspan(2, 2));
        header.packet_id = read_u16(input.subspan(4, 2));
        header.frag_total = input[6];
        header.frag_id = input[7];
        header.payload_size = read_u16(input.subspan(8, 2));
        if (!header.frag_total || header.frag_id >= header.frag_total) return std::unexpected(WireError::invalid);
        auto addr = decode_address(input.subspan(10));
        if (!addr) return std::unexpected(addr.error());
        header.destination = std::move(addr->first);
        std::size_t payload_off = 10 + addr->second;
        if (input.size() < payload_off + header.payload_size) return std::unexpected(WireError::incomplete);
        if (input.size() != payload_off + header.payload_size) return std::unexpected(WireError::invalid);
        return PacketView{std::move(header), input.subspan(payload_off, header.payload_size)};
    }

    auto for_each_udp_fragment(
        std::uint16_t assoc_id,
        std::uint16_t packet_id,
        TargetAddress const& destination,
        std::span<std::uint8_t const> payload,
        std::size_t max_packet_size,
        functional::function_ref<bool(UdpFragment const&)> emit) -> std::expected<bool, WireError> {
        if (payload.size() > max_defrag_packet_bytes) return std::unexpected(WireError::too_large);
        auto addr_len = encoded_address_size(destination);
        if (!addr_len) return std::unexpected(WireError::invalid);
        std::size_t const header_bytes = 10 + *addr_len;
        if (max_packet_size <= header_bytes) return std::unexpected(WireError::too_large);
        std::size_t const mtu = max_packet_size - header_bytes;
        std::size_t const frag_count = payload.size() <= mtu ? std::size_t{1} : (payload.size() + mtu - 1) / mtu;
        if (frag_count > max_defrag_fragments || frag_count > 255) return std::unexpected(WireError::too_large);
        // Address and association are identical in every fragment. Only the
        // fragment number and payload length change after the first header.
        std::array<std::uint8_t, 10 + max_address_size> header;
        auto const count = static_cast<std::uint8_t>(frag_count);
        encode_packet_into(header.data(), assoc_id, packet_id, count, 0, destination, {});
        for (std::uint8_t i = 0; i < count; ++i) {
            auto const chunk = payload.first(std::min(mtu, payload.size()));
            header[7] = i;
            write_u16(header.data() + 8, static_cast<std::uint16_t>(chunk.size()));
            if (!emit(UdpFragment{std::span(header).first(header_bytes), chunk, count, i})) return false;
            payload = payload.subspan(chunk.size());
        }
        return true;
    }

    auto fragment_udp_packet(
        std::uint16_t assoc_id,
        std::uint16_t packet_id,
        TargetAddress const& destination,
        std::span<std::uint8_t const> payload,
        std::size_t max_packet_size) -> std::expected<std::vector<std::vector<std::uint8_t>>, WireError> {
        std::vector<std::vector<std::uint8_t>> result;
        auto encoded = for_each_udp_fragment(assoc_id, packet_id, destination, payload, max_packet_size,
            [&](UdpFragment const& f) {
                if (!f.index) result.reserve(f.count);
                f.assign(result.emplace_back());
                return true;
            });
        if (!encoded) return std::unexpected(encoded.error());
        return result;
    }

    auto UdpDefragmenter::erase_at(std::size_t index) noexcept -> void {
        auto const deadline = slots_[index]->expires_ns;
        if (index != --size_) slots_[index] = std::move(slots_[size_]);
        slots_[size_].reset();
        if (deadline && deadline == next_expiry_ns_) {
            next_expiry_ns_ = 0;
            for (std::size_t i = 0; i < size_; ++i) note_expiry(slots_[i]->expires_ns);
        }
    }

    auto UdpDefragmenter::prune(std::uint64_t now_ns, std::optional<std::uint16_t> assoc_id) noexcept -> void {
        // erase_at moves an unchecked entry into the gap. Compute the next
        // deadline only from surviving entries as we visit them.
        next_expiry_ns_ = 0;
        std::uint64_t next = 0;
        for (std::size_t i = 0; i < size_;) {
            auto const& slot = *slots_[i];
            if ((slot.expires_ns && now_ns >= slot.expires_ns) || slot.assoc_id == assoc_id) {
                erase_at(i);
                continue;
            }
            if (slot.expires_ns && (!next || slot.expires_ns < next)) next = slot.expires_ns;
            ++i;
        }
        next_expiry_ns_ = next;
    }

    auto UdpDefragmenter::feed(PacketView const& packet, std::uint64_t now_ns) -> std::expected<std::optional<Completed>, WireError> {
        auto const& h = packet.header;
        if (!h.frag_total || h.frag_total > max_defrag_fragments || h.frag_id >= h.frag_total)
            return std::unexpected(WireError::invalid);
        expire(now_ns);
        if (h.frag_total == 1) {
            return Completed{h.assoc_id, h.packet_id, h.destination,
                             std::vector<std::uint8_t>(packet.payload.begin(), packet.payload.end())};
        }
        // Consecutive fragments usually belong to the most recent insertion.
        // Victim selection is needed only on a miss in a full table.
        std::size_t index = size_;
        while (index) {
            auto const& slot = *slots_[index - 1];
            if (slot.assoc_id == h.assoc_id && slot.packet_id == h.packet_id) break;
            --index;
        }
        if (!index) {
            // Allocate before evicting an older packet or publishing a new slot.
            if (packet.payload.size() > max_defrag_packet_bytes) return std::unexpected(WireError::too_large);
            Entry fresh;
            fresh.assoc_id = h.assoc_id;
            fresh.packet_id = h.packet_id;
            if (now_ns) fresh.expires_ns = std::min(now_ns, std::numeric_limits<std::uint64_t>::max() - defrag_entry_ttl_ns) + defrag_entry_ttl_ns;
            fresh.frag_total = h.frag_total;
            fresh.destination = h.destination;
            fresh.fragments.resize(h.frag_total);
            fresh.fragments[h.frag_id].assign(packet.payload.begin(), packet.payload.end());
            fresh.stamp = ++clock_;
            fresh.received_mask = std::uint64_t{1} << h.frag_id;
            fresh.total_bytes = packet.payload.size();
            fresh.received_count = 1;
            if (size_ == slots_.size()) {
                std::size_t oldest = 0;
                for (std::size_t i = 1; i < size_; ++i)
                    if (slots_[i]->stamp < slots_[oldest]->stamp) oldest = i;
                erase_at(oldest);
            }
            note_expiry(fresh.expires_ns);
            slots_[size_++].emplace(std::move(fresh));
            return std::optional<Completed>{};
        }
        auto& entry = *slots_[--index];
        if (entry.frag_total != h.frag_total) { erase_at(index); return std::unexpected(WireError::conflict); }
        if (h.destination.type != AddressType::none) {
            if (entry.destination.type == AddressType::none) entry.destination = h.destination;
            else if (entry.destination != h.destination) { erase_at(index); return std::unexpected(WireError::conflict); }
        }
        if ((entry.received_mask >> h.frag_id) & 1u) return std::unexpected(WireError::duplicate);
        if (packet.payload.size() > max_defrag_packet_bytes - entry.total_bytes) {
            erase_at(index);
            return std::unexpected(WireError::too_large);
        }
        if (entry.received_count + 1 < entry.frag_total) {
            entry.fragments[h.frag_id].assign(packet.payload.begin(), packet.payload.end());
            entry.stamp = ++clock_;
            entry.received_mask |= std::uint64_t{1} << h.frag_id;
            entry.total_bytes += packet.payload.size();
            ++entry.received_count;
            return std::optional<Completed>{};
        }
        // The last arrival can be at any position in the original packet.
        Completed completed;
        completed.assoc_id = entry.assoc_id;
        completed.packet_id = entry.packet_id;
        completed.payload.reserve(entry.total_bytes + packet.payload.size());
        for (std::size_t i = 0; i < entry.fragments.size(); ++i) {
            auto part = i == h.frag_id ? packet.payload : std::span<std::uint8_t const>(entry.fragments[i]);
            if (!part.empty()) completed.payload.insert(completed.payload.end(), part.begin(), part.end());
        }
        completed.destination = std::move(entry.destination);
        erase_at(index);
        return std::optional<Completed>{std::move(completed)};
    }
}
