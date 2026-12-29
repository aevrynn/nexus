// Executor-local streams. Only integer handles and leased buffers cross the ABI.
export module relay.plugin_tcp;
import std;
import capy;
import corosio;
import net.tcp_connect;
import relay.plugin;
import relay.plugin_udp;
import relay.session_quota;

export namespace relay::plugin::tcp {
    enum class Kind { accept, dial, read, write };

    inline auto endpoint(SocketAddress const& addr) -> std::optional<corosio::endpoint> {
        if (addr.ip.family == 4 && !addr.scope_id) {
            corosio::ipv4_address::bytes_type bytes;
            std::copy_n(addr.ip.bytes, 4, bytes.begin());
            return corosio::endpoint(corosio::ipv4_address(bytes), addr.port);
        }
        if (addr.ip.family != 6) return {};
        corosio::ipv6_address::bytes_type bytes;
        std::copy_n(addr.ip.bytes, 16, bytes.begin());
        return corosio::endpoint(corosio::ipv6_address(bytes, addr.scope_id), addr.port);
    }

    struct Channel {
        SessionQuota::Lease quota;
        std::variant<corosio::tcp_socket, corosio::tcp_acceptor> io;
        std::uint64_t reader = 0, writer = 0;
        bool half_closed = false;
        template<class Socket>
        Channel(SessionQuota::Lease lease, Socket&& socket)
            : quota(std::move(lease)), io(std::forward<Socket>(socket)) {}
        auto socket() noexcept { return std::get_if<corosio::tcp_socket>(&io); }
        auto listener() noexcept { return std::get_if<corosio::tcp_acceptor>(&io); }
        auto pending(Kind k) noexcept -> std::uint64_t& { return k == Kind::write ? writer : reader; }
    };

    struct Registry {
        std::map<std::uint64_t, std::shared_ptr<Channel>> channels;
        std::uint64_t next = 1;
        auto find(std::uint64_t id) const noexcept -> std::shared_ptr<Channel> const* {
            auto it = channels.find(id);
            return it == channels.end() ? nullptr : &it->second;
        }
        auto insert(std::shared_ptr<Channel> ch) -> std::uint64_t {
            if (!next) return 0;
            channels.emplace(next, std::move(ch));
            return next++;
        }
        auto shutdown(std::uint64_t id) noexcept -> bool {
            auto ch = find(id);
            if (!ch || (*ch)->writer || (*ch)->half_closed || !(*ch)->socket()) return false;
            if ((*ch)->socket()->shutdown(corosio::shutdown_send)) return false;
            (*ch)->half_closed = true;
            return true;
        }
    };

    struct Operation {
        Kind kind;
        TcpDone done;
        std::uint64_t handle;
        std::shared_ptr<Channel> channel;
        std::shared_ptr<Channel> result;
        udp::Pool::Pins pins;
        std::size_t bytes = 0;
        std::optional<corosio::endpoint> peer;
        // A single block is inline. Extra descriptors are only needed for
        // scatter/gather. No payload is copied into the coroutine frame.
        capy::mutable_buffer first;
        std::vector<capy::mutable_buffer> batch;

        Operation(Kind kind, TcpDone done, std::uint64_t handle) : kind(kind), done(done), handle(handle) {}
        auto prepare(udp::Pool& pool, std::span<BlockLease const> views) -> bool {
            if (!pool.pin(views, nullptr, kind == Kind::write, pins)) return false;
            if (views.size() > 1) batch.reserve(views.size());
            for (auto const& v : views) {
                auto const& b = v.buffer;
                auto data = b.base + b.offset;
                auto part = kind == Kind::write ? capy::mutable_buffer(data, b.length) :
                    capy::mutable_buffer(data + b.length, b.capacity - b.offset - b.length);
                if (views.size() == 1) first = part;
                else batch.push_back(part);
            }
            return true;
        }

        auto run(udp::Deadline deadline, platform::TcpSocketOptions const& options) -> capy::task<int> {
            if (std::chrono::steady_clock::now() >= deadline) co_return task_timeout;
            auto failure = [](std::error_code ec) { return capy::is_timeout(ec) ? task_timeout : task_failed; };
            if (kind == Kind::accept) {
                auto [ec, socket] = co_await corosio::timeout(channel->listener()->accept(), deadline);
                if (ec) co_return failure(ec);
                *result->socket() = std::move(socket);
            } else if (kind == Kind::dial) {
                auto& socket = *result->socket();
                auto address = net::apply_link_local_scope(*peer, options);
                if (net::prepare_tcp_socket(socket, address, options, deadline)) co_return task_failed;
                auto [ec] = co_await corosio::timeout(socket.connect(address), deadline);
                if (ec) co_return failure(ec);
            } else {
                auto& socket = *channel->socket();
                auto buffers = batch.empty() ? std::span(&first, 1) : std::span(batch);
                if (kind == Kind::write) {
                    auto [ec, n] = co_await corosio::timeout(socket.write_some(buffers), deadline);
                    bytes = n;
                    if (ec) co_return failure(ec);
                    if (!n) co_return task_failed;
                } else {
                    auto [ec, n] = co_await corosio::timeout(socket.read_some(buffers), deadline);
                    bytes = n;
                    if (capy::is_eof(ec) || (!ec && !n)) co_return task_eof;
                    if (ec) co_return failure(ec);
                }
            }
            co_return task_ok;
        }
    };
}
