module;
#include <string>
#include <string_view>
#include <glaze/kdl.hpp>
#include <glaze/beve.hpp>

export module glaze;

export namespace glaze {
    using ::glz::raw_json_view;
    using ::glz::read;
    using ::glz::read_json;
    // Non-template out-of-line overloads keep `glz::detail::get_source_info`'s
    // constrained template out of downstream module BMIs (avoids a Clang 23.1.6
    // ASTReader segfault when deserializing ConceptSpecializationExpr from glaze.pcm).
    [[nodiscard]] auto format_error(::glz::error_ctx const& err, std::string_view buffer) -> std::string {
        return ::glz::format_error(err, buffer);
    }
    [[nodiscard]] auto format_error(::glz::error_ctx const& err, std::string const& buffer) -> std::string {
        return ::glz::format_error(err, std::string_view{buffer});
    }
    using ::glz::opts;
    using ::glz::read_beve_at;
    using ::glz::read_kdl;
    using ::glz::beve_size;
    using ::glz::write_padding_bytes;
    using ::glz::write_beve;
    using ::glz::write_json;
    using ::glz::write_kdl;
    using Context = ::glz::context;
    using KdlDocument = ::glz::kdl::document;
    using KdlNode = ::glz::kdl::node;
    using KdlValue = ::glz::kdl::value;

    // Instantiate the document writer once, outside consuming module units.
    [[nodiscard]] auto write_kdl_document(KdlDocument const& doc) {
        return ::glz::write_kdl(doc);
    }
}
