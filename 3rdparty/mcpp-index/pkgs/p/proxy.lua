-- Fixed upstream commit and archive; the interface below is byte-identical to
-- include/proxy/v5/proxy.ixx (SHA-256 ac3b7637312e557dccd85c620cff06a38c5b67dfaf0a8fda4d85090153645357).
-- Materializes upstream proxy.ixx as .cppm for uniform C++26 module builds.
-- Update it together with the pinned source archive.
package = {
    spec = "1", name = "proxy",
    description = "Pinned ngcpp proxy library", licenses = { "MIT" },
    repo = "https://github.com/ngcpp/proxy", type = "package",
    xpm = {
        linux = { ["5.0.0-alpha.1"] = {
            url = "https://github.com/ngcpp/proxy/archive/8b8254c3b90aec0186a76142b9ede613d609663d.tar.gz",
            sha256 = "9e52989ef03306c5b81ba3f6a9865977304da4b2e6c287ce32d2a9aabb01266c",
        } },
        macosx = { ref = "linux" },
        windows = { ref = "linux" },
    },
    mcpp = {
        language = "c++23", import_std = false,
        include_dirs = { "*/include" },
        -- Exact copy of upstream proxy.ixx at the pinned source commit.
        generated_files = { ["mcpp_generated/proxy.cppm"] = [=[module;

#include <proxy/v5/proxy.h>

export module proxy.v5;

export namespace pro::inline v5 {

#if __STDC_HOSTED__
using v5::allocate_proxy;
using v5::allocate_proxy_shared;
using v5::make_proxy;
using v5::make_proxy_shared;
#endif // __STDC_HOSTED__

#if __cpp_rtti >= 199711L
using v5::bad_proxy_cast;
#endif // __cpp_rtti >= 199711L

using v5::basic_facade_builder;
using v5::compact_metadata;
using v5::constraint_level;
using v5::conversion_dispatch;
using v5::explicit_conversion_access;
using v5::explicit_conversion_dispatch;
using v5::facade;
using v5::facade_builder;
using v5::free_access;
using v5::free_dispatch;
using v5::implicit_conversion_access;
using v5::implicit_conversion_dispatch;
using v5::inline_metadata;
using v5::inplace_proxiable_target;
using v5::is_bitwise_trivially_relocatable;
using v5::is_bitwise_trivially_relocatable_v;
using v5::lifetime_requirement;
using v5::make_proxy_inplace;
using v5::make_proxy_view;
using v5::member_access;
using v5::member_dispatch;
using v5::not_implemented;
using v5::operator_access;
using v5::operator_dispatch;
using v5::proxiable;
using v5::proxiable_target;
using v5::proxy;
using v5::proxy_dependent_signature;
using v5::proxy_indirect_accessor;
using v5::proxy_invoke;
using v5::proxy_operation;
using v5::proxy_reflect;
using v5::proxy_reflection;
using v5::proxy_view;
using v5::view_facade;
using v5::weak_dispatch;
using v5::weak_facade;
using v5::weak_proxy;

namespace skills {

#ifdef PRO5D_HAS_FORMAT
using skills::format;
using skills::wformat;
#endif // PRO5D_HAS_FORMAT

#if __cpp_rtti >= 199711L
using skills::direct_rtti;
using skills::indirect_rtti;
using skills::rtti;
#endif // __cpp_rtti >= 199711L

using skills::as_view;
using skills::as_weak;
using skills::slim;

} // namespace skills

} // namespace pro::inline v5

#ifdef PRO5D_HAS_FORMAT
export namespace std {

using std::formatter;

} // namespace std
#endif // PRO5D_HAS_FORMAT
]=] },
        sources = { "mcpp_generated/proxy.cppm" },
        modules = { "proxy.v5" },
        targets = { ["proxy"] = { kind = "lib" } }, deps = {},
    },
}
