export module platform.netlink_watch;
import std;
import platform.netlink_abi;
import platform.netlink_codec;

export namespace platform::netlink {
    struct WatchProgress {
        std::size_t count=0;
        bool drained=false;
    };

    namespace watch_detail {
        // Only an empty nonblocking receive proves the queue is drained. Yield
        // between complete datagrams so the kernel retains every unread event.
        auto consume(auto&& receive,auto&& visitor,auto&& yield) -> std::expected<WatchProgress,Failure> {
            WatchProgress progress;
            for (;;) {
                auto bytes=receive();
                if (!bytes) {
                    auto code=bytes.error().system;
                    if (code==std::errc::resource_unavailable_try_again || code==std::errc::operation_would_block) {
                        progress.drained=true;
                        return progress;
                    }
                    if (code!=std::errc::interrupted) return std::unexpected(bytes.error());
                } else {
                    auto parsed=messages(*bytes,[&](Message message) -> std::expected<void,Failure> {
                        if (message.header.nlmsg_type==abi::NLMSG_OVERRUN) return fail(Error::uncertain);
                        ++progress.count;
                        return visitor(message);
                    });
                    if (!parsed) return std::unexpected(parsed.error());
                }
                if (yield()) return progress;
            }
        }
    }

    // Private multicast monitor. Kernel sender identity is separate from each
    // message header's originating port/sequence, used by ownership journals.
    class Watch {
        int fd_=-1;
        std::uint32_t port_=0,groups_=0;
        static auto error() noexcept -> std::error_code {return {*abi::__errno_location(),std::generic_category()};}
        auto receive(std::span<std::uint8_t> input) -> std::expected<std::span<std::uint8_t const>,Failure>;
      public:
        // A processing slice, never a wait. A datagram is always consumed whole.
        static constexpr auto poll_slice=std::chrono::milliseconds(1);
        Watch()=default;
        Watch(Watch const&)=delete;
        auto operator=(Watch const&) -> Watch& = delete;
        ~Watch(){close();}
        auto close() noexcept -> void {if(fd_>=0){abi::close(fd_);fd_=-1;}port_=groups_=0;}
        [[nodiscard]] auto native_handle() const noexcept -> int{return fd_;}
        [[nodiscard]] auto port_id() const noexcept -> std::uint32_t{return port_;}
        [[nodiscard]] auto open(std::span<int const> groups) noexcept -> std::expected<void,Failure>;
        [[nodiscard]] auto poll(std::span<std::uint8_t> input,auto&& visitor,std::chrono::steady_clock::time_point deadline)
            -> std::expected<WatchProgress,Failure> {
            if(fd_<0)return fail(Error::closed);
            if(input.size()<65536)return fail(Error::configuration);
            return watch_detail::consume([&]{return receive(input);},visitor,
                [&]{return std::chrono::steady_clock::now()>=deadline;});
        }
    };
}
