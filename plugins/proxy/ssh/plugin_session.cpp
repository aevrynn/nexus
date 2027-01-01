module;
#include <nexus/protocol_multiplex.h>
#include <nexus/protocol_keyed.h>
module plugin.ssh.session;
import std;
import plugin.ssh.wire;

namespace ssh {
    auto Session::open(this Session& self, nx_destination const& destination, std::uint64_t deadline,
                       std::uint64_t& handle, std::uint64_t& ticket) -> int {
        ticket = 0;
        if (self.clock() >= deadline || !self.authenticated_) return -1;
        if (handle) {
            auto* channel = self.channels_.find(handle);
            if (!channel || channel->remote_close) return -1;
            return channel->opening ? NX_WAIT : channel->confirmed ? NX_READY : -1;
        }
        if (!self.channels_.available() || destination.network != NX_TCP || !destination.port ||
            !destination.length) return -1;
        std::array<char, 46> numeric;
        std::string_view host;
        if (!destination.family) {
            host = {reinterpret_cast<char const*>(destination.host), destination.length};
            if (host.contains('\0')) return -1;
        } else {
            if ((destination.family == 4 && destination.length != 4) ||
                (destination.family == 6 && destination.length != 16) ||
                (destination.family != 4 && destination.family != 6)) return -1;
            auto size = self.config_.host.keys->format_ip(destination.family, destination.host,
                                                          numeric.data(), numeric.size());
            if (size <= 0 || static_cast<std::size_t>(size) >= numeric.size()) return -1;
            host = {numeric.data(), static_cast<std::size_t>(size)};
        }
        if (!self.ready_to_write(54 + host.size())) return NX_WAIT;
        auto& channel = self.channels_.reserve();
        Writer packet(54 + host.size());
        packet.message(Message::open).string("direct-tcpip").u32(channel.id).u32(window_size).u32(max_chunk)
              .string(host).u32(destination.port).string("127.0.0.1").u32(0);
        if (!self.tx_.seal(self.wire_, packet.buf)) {
            self.failed_ = true;
            return -1;
        }
        handle = std::uint64_t{channel.id} + 1;
        ticket = self.committed_ + 1;
        return NX_WAIT;
    }

    auto Session::write(this Session& self, std::uint64_t handle, Bytes data, std::size_t& used,
                        std::uint64_t& ticket) -> int {
        ticket = 0;
        used = 0;
        auto* channel = self.channels_.find(handle);
        if (!channel || !channel->confirmed || channel->remote_close ||
            channel->local_eof || channel->local_close || data.empty()) return -1;
        auto count = std::min<std::size_t>(data.size(), std::min(channel->credit, channel->limit));
        if (!count || !self.ready_to_write(count + data_header)) return NX_WAIT;
        if (!self.tx_.seal(self.wire_, data.first(count), channel->peer)) {
            self.failed_ = true;
            return -1;
        }
        channel->credit -= static_cast<std::uint32_t>(count);
        used = count;
        ticket = self.committed_ + 1;
        return NX_READY;
    }

    auto Session::finish(this Session& self, std::uint64_t handle, std::uint64_t& ticket) -> int {
        ticket = 0;
        auto* channel = self.channels_.find(handle);
        if (!channel || !channel->confirmed) return -1;
        if (channel->local_eof || channel->local_close || channel->remote_close) return NX_READY;
        if (!self.ready_to_write(5)) return NX_WAIT;
        std::array<Byte, 5> payload;
        payload[0] = std::to_underlying(Message::eof);
        write_be32(std::span(payload).last<4>(), channel->peer);
        if (!self.tx_.seal(self.wire_, payload)) {
            self.failed_ = true;
            return -1;
        }
        self.channels_.half_close(*channel);
        ticket = self.committed_ + 1;
        return NX_READY;
    }
}
