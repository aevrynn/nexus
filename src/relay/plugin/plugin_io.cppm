// Borrow a connected carrier. The caller owns it through the last completion.
// Adapt the awaiter, not the payload or the coroutine running the operation.
export module relay.plugin_io;
import std;
import capy;
import net.socket_stream;
#ifdef NEXUS_PLUGIN_TLS
import tls.byte_stream;
import tls.corosio_application_io;
#endif

export namespace relay::plugin {
    inline constexpr std::string_view read_timeout = "plugin read timed out";
    using Deadline = net::StreamDeadline;
    using Bytes = std::span<std::uint8_t>;
    using Input = std::span<std::uint8_t const>;

    class StreamIo {
        using Native = capy::task<std::expected<std::size_t, std::error_code>>;
#ifdef NEXUS_PLUGIN_TLS
        using Secure = capy::task<std::expected<std::size_t, tls::detail::ByteStreamError>>;

        // Both task types transfer directly to the operation's coroutine.
        // Preserve timeout identity across raw, upgraded and TLS carriers.
        class Read {
            std::variant<Native, Secure> task_;
        public:
            Read(Native task) noexcept : task_(std::move(task)) {}
            Read(Secure task) noexcept : task_(std::move(task)) {}
            auto await_ready() const noexcept -> bool {
                return task_.index() ? std::get<1>(task_).await_ready() : std::get<0>(task_).await_ready();
            }
            auto await_suspend(std::coroutine_handle<> h, capy::await_context const* env) -> std::coroutine_handle<> {
                return task_.index() ? std::get<1>(task_).await_suspend(h, env)
                                     : std::get<0>(task_).await_suspend(h, env);
            }
            auto await_resume() -> std::expected<std::size_t,std::error_code> {
                if (!task_.index()) return std::get<0>(task_).await_resume();
                auto n = std::get<1>(task_).await_resume();
                if (n) return *n;
                return std::unexpected(std::make_error_code(n.error() == tls::detail::ByteStreamError::timeout
                    ? std::errc::timed_out : std::errc::io_error));
            }
        };
#else
        using Read = Native;
#endif
        struct Operations {
            Read (*read)(void*, Bytes, Deadline, bool);
            capy::task<bool> (*send)(void*, Input, Deadline);
            capy::task<bool> (*close_output)(void*);
            void (*cancel)(void*) noexcept;
            bool (*detach_input)(void*);
            capy::task<bool> (*detach_output)(void*, Deadline);
        };
        static auto unsupported() -> capy::task<bool> { co_return false; }
        void* object_;
        Operations const* ops_;
    public:
        template<class Carrier> requires (!std::same_as<std::remove_cvref_t<Carrier>, StreamIo>)
        explicit StreamIo(Carrier& stream) noexcept : object_(&stream) {
            static constexpr Operations table{
                [](void* p, Bytes b, Deadline d, bool preserve) -> Read {
                    auto& carrier = *static_cast<Carrier*>(p);
#ifdef NEXUS_PLUGIN_TLS
                    using enum tls::detail::ReadTimeoutPolicy;
                    if constexpr (requires { carrier.read(b, d, preserve_connection); })
                        return carrier.read(b, d, preserve ? preserve_connection : cancel_connection);
#endif
                    if constexpr (requires { carrier.read(b, d, preserve); })
                        return carrier.read(b, d, preserve);
                    return carrier.read(b, d);
                },
                [](void* p, Input b, Deadline d) { return static_cast<Carrier*>(p)->send(b, d); },
                [](void* p) { return static_cast<Carrier*>(p)->close_output(); },
                [](void* p) noexcept { static_cast<Carrier*>(p)->cancel(); },
                [](void* p) -> bool {
                    auto& raw = *static_cast<Carrier*>(p);
                    if constexpr (requires { { raw.detach_input() } -> std::same_as<bool>; })
                        return raw.detach_input();
                    else return false;
                },
                [](void* p, Deadline d) -> capy::task<bool> {
                    auto& raw = *static_cast<Carrier*>(p);
                    if constexpr (requires { { raw.detach_output(d) } -> std::same_as<capy::task<bool>>; })
                        return raw.detach_output(d);
                    else return unsupported();
                }
            };
            ops_ = &table;
        }
        auto read(Bytes out, Deadline until, bool preserve = false) const -> Read {
            return ops_->read(object_, out, until, preserve);
        }
        auto send(Input in, Deadline until) const -> capy::task<bool> { return ops_->send(object_, in, until); }
        auto close_output() const -> capy::task<bool> { return ops_->close_output(object_); }
        auto detach_input() const -> bool { return ops_->detach_input(object_); }
        auto detach_output(Deadline until) const -> capy::task<bool> { return ops_->detach_output(object_, until); }
        auto cancel() const noexcept -> void { ops_->cancel(object_); }
    };
}
