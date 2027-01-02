module;
#include "../../../include/nexus/protocol_multiplex.h"

module relay:multiplex_session;
import std;
import capy;
import corosio;
import relay.plugin;
import :types;
import :relay_pool;

namespace relay::multiplex {
    using plugin::Bytes;
    using plugin::Input;
    using plugin::Deadline;
    using Target = nx_destination;
    using Time = Clock::time_point;
    using Index = std::uint64_t;
    using State = std::unique_ptr<void, void (*)(void*)>;
    enum class Error { closed, timeout, protocol };
    using Read = capy::task<std::expected<std::size_t, Error>>;

    class Channel;
    class Connection {
        friend class Channel;
        nx_multiplex_v1 const& api_;
        nx_multiplex_policy limits_;
        State state_;
        plugin::StreamIo stream_;
        DirectBufferPool* buffers_;
        std::uint32_t (*stream_flags_)(void const*, Index);
        nx_multiplex_state view_{};
        capy::async_event changed_, wake_, space_;
        std::vector<std::uint8_t> initial_;
        bool stopped_ = false, blocked_ = false;

        auto progress(this Connection&, bool notify = true) -> bool;
        auto wait(this Connection&, capy::async_event&, Deadline) -> capy::task<bool>;
        auto receive(this Connection&) -> capy::task<capy::results<>>;
        auto transmit(this Connection&) -> capy::task<capy::results<>>;
        auto handshake_input(this Connection&, Bytes& input) -> bool;
        auto resume(this Connection& self) noexcept -> void {
            if (self.blocked_) self.space_.set();
        }
    public:
        Connection(nx_multiplex_v1 const& api, nx_multiplex_policy limits, void* worker,
                   plugin::StreamIo const& stream, DirectBufferPool* buffers,
                   std::uint32_t (*flags)(void const*, Index) = nullptr)
            : api_(api), limits_(limits), state_(api_.create(worker), api_.destroy), stream_(stream), buffers_(buffers),
              stream_flags_(flags) {}
        Connection(plugin::Profile const& p, void* worker, plugin::StreamIo const& stream, DirectBufferPool* buffers)
            : Connection(*p.multiplex, p.limits, worker, stream, buffers) {}
        Connection(Connection const&) = delete;
        ~Connection() { cancel(); }

        auto start(this Connection&, Time, Bytes initial = {}) -> capy::task<bool>;
        auto run(this Connection&) -> capy::task<capy::results<>>;
        auto accept(this Connection&) -> capy::task<std::optional<Index>>;
        auto cancel(this Connection&) noexcept -> void;

        auto principal(this Connection const& self) noexcept -> std::size_t { return self.view_.principal; }
        auto usable(this Connection const& self) noexcept -> bool {
            return !self.stopped_ && (self.view_.flags & NX_MULTIPLEX_READY);
        }
        auto exhausted(this Connection const& self) noexcept -> bool {
            return (self.view_.flags & NX_MULTIPLEX_EXHAUSTED) != 0;
        }
        auto available(this Connection const& self) noexcept -> bool {
            return self.usable() && (self.view_.flags & NX_MULTIPLEX_AVAILABLE);
        }
    };

    // A lease owns its channel through the last I/O completion. Cancellation
    // interrupts only waiters for this logical stream, including a pending open.
    class Channel {
        Connection& parent_;
        Index id_;
        bool cancelled_ = false;

        auto flushed(this Channel&, Index ticket, Deadline) -> capy::task<bool>;
        auto waiting(this Channel&, Deadline) -> capy::task<bool>;
        auto stopped(this Channel const& self) noexcept -> bool {
            return self.cancelled_ || self.parent_.stopped_;
        }

    public:
        explicit Channel(Connection& parent, Index id = 0) : parent_(parent), id_(id) {}
        Channel(Channel const&) = delete;
        Channel(Channel&& other) noexcept
            : parent_(other.parent_), id_(std::exchange(other.id_, 0)), cancelled_(other.cancelled_) {}
        ~Channel();

        auto open(this Channel&, Target const&, Time deadline) -> capy::task<bool>;
        auto target(this Channel&, Time deadline) -> capy::task<std::optional<Target>>;
        auto result(this Channel&, bool connected, Time deadline) -> capy::task<bool>;
        auto read(this Channel&, Bytes, Deadline = {}) -> Read;
        auto send(this Channel&, Input, Deadline = {}) -> capy::task<bool>;
        auto close_output(this Channel&, Deadline = {}) -> capy::task<bool>;
        auto wait_closed(this Channel&) -> capy::task<bool>;
        auto cancel(this Channel&) noexcept -> void;
        auto flags(this Channel const& self) noexcept -> std::uint32_t {
            auto& owner = self.parent_;
            return owner.stream_flags_ ? owner.stream_flags_(owner.state_.get(), self.id_) : 0;
        }
        auto closed(this Channel const& self) noexcept -> bool {
            return self.stopped() || self.parent_.api_.closed(self.parent_.state_.get(), self.id_);
        }
    };
}
