export module functional;
import std;
import proxy.v5;

export namespace functional {
    namespace detail {
        inline constexpr std::size_t callable_sbo_bytes = 4 * sizeof(void*);

        template<class T>
        [[nodiscard]] auto is_null_target(T const& value) noexcept -> bool {
            using U = std::decay_t<T>;
            if constexpr (std::is_pointer_v<U> || std::is_member_pointer_v<U>) {
                return value == nullptr;
            } else if constexpr (requires { typename U::functional_callable_tag; }) {
                return !static_cast<bool>(value);
            } else {
                return false;
            }
        }

        template<bool IsConst, bool Noexcept, class R, class... Args>
        using call_overload_t = std::conditional_t<IsConst, R(Args...) const noexcept(Noexcept), R(Args...) noexcept(Noexcept)>;

        template<bool Noexcept, class R, class... Args>
        struct view_callable_facade : pro::facade_builder
            ::template add_convention<pro::operator_dispatch<"()">, call_overload_t<true, Noexcept, R, Args...>>
            ::template restrict_layout<sizeof(void*), alignof(void*)>
            ::template support_copy<pro::lifetime_requirement::trivial>
            ::template support_relocation<pro::lifetime_requirement::trivial>
            ::template support_destruction<pro::lifetime_requirement::trivial>
            ::build {};

        template<bool Copyable, bool IsConst, bool Noexcept, class R, class... Args>
        struct owning_callable_facade : pro::facade_builder
            ::template add_convention<pro::operator_dispatch<"()">, call_overload_t<IsConst, Noexcept, R, Args...>>
            ::template restrict_layout<callable_sbo_bytes, alignof(std::max_align_t)>
            ::template support_copy<Copyable ? pro::lifetime_requirement::supported : pro::lifetime_requirement::none>
            ::template support_relocation<pro::lifetime_requirement::nothrow>
            ::build {};

        template<bool IsConst, bool Noexcept, class R, class T, class... Args>
        inline constexpr bool callable_as = [] {
            using Target = std::conditional_t<IsConst, T const&, T&>;
            if constexpr (Noexcept) return std::is_nothrow_invocable_r_v<R, Target, Args...>;
            else return std::is_invocable_r_v<R, Target, Args...>;
        }();

        template<class Base, bool IsConst, bool Noexcept, class R, class F, class... Args>
        concept view_callable_target =
            (!std::is_base_of_v<Base, std::remove_cvref_t<F>>) &&
            (!std::is_pointer_v<std::remove_cvref_t<F>>) &&
            (!std::is_function_v<std::remove_reference_t<F>>) &&
            (!std::is_member_pointer_v<std::remove_cvref_t<F>>) &&
            callable_as<IsConst, Noexcept, R, std::remove_reference_t<F>, Args...>;

        template<class Base, bool Copyable, bool IsConst, bool Noexcept, class R, class F, class... Args>
        concept owning_callable_target =
            (!std::is_base_of_v<Base, std::decay_t<F>>) &&
            (!std::is_member_pointer_v<std::decay_t<F>>) &&
            callable_as<IsConst, Noexcept, R, std::decay_t<F>, Args...> &&
            std::constructible_from<std::decay_t<F>, F> &&
            (!Copyable || std::copy_constructible<std::decay_t<F>>);

        template<bool IsConst, bool Noexcept, class R, class... Args>
        class function_ref_impl {
            using Facade = view_callable_facade<Noexcept, R, Args...>;
            pro::proxy<Facade, pro::inline_metadata> proxy_;

            template<class Obj>
            static auto make_target_ptr(Obj& obj) noexcept {
                if constexpr (IsConst) {
                    return static_cast<Obj const*>(std::addressof(obj));
                } else {
                    return std::addressof(obj);
                }
            }

        public:
            template<class Fn>
                requires std::is_function_v<Fn> &&
                    (Noexcept ? std::is_nothrow_invocable_r_v<R, Fn*, Args...> : std::is_invocable_r_v<R, Fn*, Args...>)
            function_ref_impl(Fn* fn) noexcept : proxy_(pro::make_proxy_inplace<Facade, Fn*, pro::inline_metadata>(fn)) {}

            template<class F>
                requires view_callable_target<function_ref_impl, IsConst, Noexcept, R, F, Args...>
            function_ref_impl(F&& f) noexcept
                : proxy_(make_target_ptr(f)) {}

            function_ref_impl(function_ref_impl const&) noexcept = default;
            auto operator=(function_ref_impl const&) noexcept -> function_ref_impl& = default;

            auto operator()(Args... args) const noexcept(Noexcept) -> R {
                return (*proxy_)(std::forward<Args>(args)...);
            }
        };
    }

    template<class Sig>
    class function_ref;

    template<bool Noexcept, class R, class... Args>
    class function_ref<R(Args...) noexcept(Noexcept)> : public detail::function_ref_impl<false, Noexcept, R, Args...> {
        using Base = detail::function_ref_impl<false, Noexcept, R, Args...>;
    public:
        using Base::Base;
        using Base::operator();
    };
    template<bool Noexcept, class R, class... Args>
    class function_ref<R(Args...) const noexcept(Noexcept)> : public detail::function_ref_impl<true, Noexcept, R, Args...> {
        using Base = detail::function_ref_impl<true, Noexcept, R, Args...>;
    public:
        using Base::Base;
        using Base::operator();
    };

    namespace detail {
        template<bool Copyable, bool IsConst, bool Noexcept, class R, class... Args>
        class owning_fn_impl {
            using Facade = owning_callable_facade<Copyable, IsConst, Noexcept, R, Args...>;
            pro::proxy<Facade> proxy_;

        public:
            using functional_callable_tag = void;

            owning_fn_impl() noexcept = default;
            owning_fn_impl(std::nullptr_t) noexcept {}
            owning_fn_impl(owning_fn_impl const&) requires Copyable = default;
            owning_fn_impl(owning_fn_impl&&) noexcept = default;
            auto operator=(owning_fn_impl const&) -> owning_fn_impl& requires Copyable = default;
            auto operator=(owning_fn_impl&&) noexcept -> owning_fn_impl& = default;

            auto operator=(std::nullptr_t) noexcept -> owning_fn_impl& {
                proxy_.reset();
                return *this;
            }

            template<class F>
                requires owning_callable_target<owning_fn_impl, Copyable, IsConst, Noexcept, R, F, Args...>
            owning_fn_impl(F&& fn)
                : proxy_(is_null_target(fn) ? pro::proxy<Facade>{}
                                            : pro::make_proxy<Facade, std::decay_t<F>>(std::forward<F>(fn))) {}

            auto reset() noexcept -> void { proxy_.reset(); }
            [[nodiscard]] explicit operator bool() const noexcept { return proxy_.has_value(); }
            friend auto operator==(owning_fn_impl const& f, std::nullptr_t) noexcept -> bool {
                return !f.proxy_.has_value();
            }

            auto operator()(Args... args) noexcept(Noexcept) -> R requires (!IsConst) {
                return (*proxy_)(std::forward<Args>(args)...);
            }
            auto operator()(Args... args) const noexcept(Noexcept) -> R requires IsConst {
                return (*proxy_)(std::forward<Args>(args)...);
            }
        };
    }

    template<class Sig>
    class move_only_function;

    template<bool Noexcept, class R, class... Args>
    class move_only_function<R(Args...) noexcept(Noexcept)> : public detail::owning_fn_impl<false, false, Noexcept, R, Args...> {
        using Base = detail::owning_fn_impl<false, false, Noexcept, R, Args...>;
    public:
        using Base::Base;
        using Base::operator();
        move_only_function(move_only_function&&) noexcept = default;
        auto operator=(move_only_function&&) noexcept -> move_only_function& = default;
        auto operator=(std::nullptr_t) noexcept -> move_only_function& {
            this->reset();
            return *this;
        }
        template<class F> requires detail::owning_callable_target<Base, false, false, Noexcept, R, F, Args...>
        auto operator=(F&& fn) -> move_only_function& {
            return *this = move_only_function(std::forward<F>(fn));
        }
    };
    template<bool Noexcept, class R, class... Args>
    class move_only_function<R(Args...) const noexcept(Noexcept)> : public detail::owning_fn_impl<false, true, Noexcept, R, Args...> {
        using Base = detail::owning_fn_impl<false, true, Noexcept, R, Args...>;
    public:
        using Base::Base;
        using Base::operator();
        move_only_function(move_only_function&&) noexcept = default;
        auto operator=(move_only_function&&) noexcept -> move_only_function& = default;
        auto operator=(std::nullptr_t) noexcept -> move_only_function& {
            this->reset();
            return *this;
        }
        template<class F> requires detail::owning_callable_target<Base, false, true, Noexcept, R, F, Args...>
        auto operator=(F&& fn) -> move_only_function& {
            return *this = move_only_function(std::forward<F>(fn));
        }
    };

    template<class Sig>
    class copyable_function;

    template<bool Noexcept, class R, class... Args>
    class copyable_function<R(Args...) noexcept(Noexcept)> : public detail::owning_fn_impl<true, false, Noexcept, R, Args...> {
        using Base = detail::owning_fn_impl<true, false, Noexcept, R, Args...>;
    public:
        using Base::Base;
        using Base::operator();
        copyable_function(copyable_function const&) = default;
        copyable_function(copyable_function&&) noexcept = default;
        auto operator=(copyable_function const&) -> copyable_function& = default;
        auto operator=(copyable_function&&) noexcept -> copyable_function& = default;
        auto operator=(std::nullptr_t) noexcept -> copyable_function& {
            this->reset();
            return *this;
        }
        template<class F> requires detail::owning_callable_target<Base, true, false, Noexcept, R, F, Args...>
        auto operator=(F&& fn) -> copyable_function& {
            return *this = copyable_function(std::forward<F>(fn));
        }
    };
    template<bool Noexcept, class R, class... Args>
    class copyable_function<R(Args...) const noexcept(Noexcept)> : public detail::owning_fn_impl<true, true, Noexcept, R, Args...> {
        using Base = detail::owning_fn_impl<true, true, Noexcept, R, Args...>;
    public:
        using Base::Base;
        using Base::operator();
        copyable_function(copyable_function const&) = default;
        copyable_function(copyable_function&&) noexcept = default;
        auto operator=(copyable_function const&) -> copyable_function& = default;
        auto operator=(copyable_function&&) noexcept -> copyable_function& = default;
        auto operator=(std::nullptr_t) noexcept -> copyable_function& {
            this->reset();
            return *this;
        }
        template<class F> requires detail::owning_callable_target<Base, true, true, Noexcept, R, F, Args...>
        auto operator=(F&& fn) -> copyable_function& {
            return *this = copyable_function(std::forward<F>(fn));
        }
    };
}
