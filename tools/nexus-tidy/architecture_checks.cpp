#include "checks.hpp"

#include <clang/AST/DeclCXX.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Lex/PPCallbacks.h>
#include <clang/Lex/Token.h>

namespace nexus::tidy {
namespace {

using namespace clang;
using namespace clang::ast_matchers;

bool is_project_location(SourceManager const& sm, SourceLocation loc) {
    if (loc.isInvalid()) return false;
    auto exp = sm.getExpansionLoc(loc);
    if (sm.isInSystemHeader(exp)) return false;
    auto path = sm.getFilename(exp);
    if (path.empty()) return false;
    if (path.contains("/3rdparty/") || path.contains("\\3rdparty\\")) return false;
    if (path.contains("/.mcpp/") || path.contains("\\.mcpp\\")) return false;
    if (path.contains("/tests/") || path.contains("\\tests\\")) return false;
    return path.contains("/src/") || path.contains("\\src\\") ||
           path.starts_with("src/") || path.starts_with("desktop/src/");
}

bool overrides_external_virtual(CXXMethodDecl const* method, SourceManager const& sm) {
    if (!method || method->size_overridden_methods() == 0) return false;
    for (auto const* base : method->overridden_methods()) {
        if (is_project_location(sm, base->getLocation())) return false;
    }
    return true;
}

class AssertMacroCallback final : public PPCallbacks {
public:
    AssertMacroCallback(clang::tidy::ClangTidyCheck& check, SourceManager const& sm)
        : check_(check), sm_(sm) {}

    void MacroExpands(
        Token const& macro_name_tok, MacroDefinition const&,
        SourceRange range, MacroArgs const*) override {
        auto const* ii = macro_name_tok.getIdentifierInfo();
        if (!ii || ii->getName() != "assert") return;
        if (!is_project_location(sm_, range.getBegin())) return;
        check_.diag(
            range.getBegin(),
            "avoid C assert() macro in Nexus code; use C++26 contract_assert or static_assert");
    }

private:
    clang::tidy::ClangTidyCheck& check_;
    SourceManager const& sm_;
};

bool parse_bool_option(
    clang::tidy::ClangTidyCheck::OptionsView const& opts,
    llvm::StringRef key, bool fallback) {
    auto val = opts.get(key);
    if (!val) return fallback;
    if (val->equals_insensitive("false") || *val == "0" || val->equals_insensitive("no")) {
        return false;
    }
    if (val->equals_insensitive("true") || *val == "1" || val->equals_insensitive("yes")) {
        return true;
    }
    return fallback;
}

} // namespace

void NoVirtualDispatchCheck::registerMatchers(MatchFinder* finder) {
    finder->addMatcher(
        cxxMethodDecl(isVirtual(), unless(isImplicit())).bind("vmethod"),
        this);
    finder->addMatcher(
        cxxRecordDecl(isDefinition(), hasAnyBase(isVirtual())).bind("vbase_record"),
        this);
}

void NoVirtualDispatchCheck::check(MatchFinder::MatchResult const& result) {
    auto const& sm = *result.SourceManager;
    if (auto const* m = result.Nodes.getNodeAs<CXXMethodDecl>("vmethod")) {
        if (!is_project_location(sm, m->getLocation())) return;
        if (overrides_external_virtual(m, sm)) return;
        diag(
            m->getLocation(),
            "avoid virtual dispatch in Nexus-owned types; prefer ngcpp/proxy facade, static ops tables, or templates");
        return;
    }
    if (auto const* r = result.Nodes.getNodeAs<CXXRecordDecl>("vbase_record")) {
        if (!is_project_location(sm, r->getLocation())) return;
        for (auto const& base : r->bases()) {
            if (base.isVirtual()) {
                diag(
                    base.getBeginLoc(),
                    "avoid virtual inheritance in Nexus-owned types; prefer composition or static dispatch");
            }
        }
    }
}

void NoPimplImplCheck::registerMatchers(MatchFinder* finder) {
    finder->addMatcher(
        cxxRecordDecl(hasName("Impl"), isDefinition(), unless(isImplicit())).bind("impl_rec"),
        this);
}

void NoPimplImplCheck::check(MatchFinder::MatchResult const& result) {
    auto const* rec = result.Nodes.getNodeAs<CXXRecordDecl>("impl_rec");
    if (!rec || !is_project_location(*result.SourceManager, rec->getLocation())) return;
    diag(
        rec->getLocation(),
        "avoid 'struct/class Impl' Pimpl indirection in Nexus-owned code; prefer value semantics, SBO, or explicit state types");
}

void NoStdFunctionCheck::registerMatchers(MatchFinder* finder) {
    auto std_fn = hasDeclaration(cxxRecordDecl(hasName("::std::function")));
    finder->addMatcher(
        typeLoc(loc(qualType(hasUnqualifiedDesugaredType(recordType(std_fn))))).bind("stdfn"),
        this);
}

void NoStdFunctionCheck::check(MatchFinder::MatchResult const& result) {
    auto const* tl = result.Nodes.getNodeAs<TypeLoc>("stdfn");
    if (!tl || !is_project_location(*result.SourceManager, tl->getBeginLoc())) return;
    auto path = result.SourceManager->getFilename(result.SourceManager->getExpansionLoc(tl->getBeginLoc()));
    if (path.contains("/desktop/src/") || path.contains("\\desktop\\src\\") || path.starts_with("desktop/src/")) return;
    diag(
        tl->getBeginLoc(),
        "avoid std::function; use functional::function_ref, functional::move_only_function, functional::copyable_function, or templates");
}

NoNodeHashMapCheck::NoNodeHashMapCheck(
    llvm::StringRef name, clang::tidy::ClangTidyContext* context)
    : ClangTidyCheck(name, context),
      hot_path_only_(parse_bool_option(Options, "HotPathOnly", true)) {}

void NoNodeHashMapCheck::storeOptions(clang::tidy::ClangTidyOptions::OptionMap& opts) {
    Options.store(opts, "HotPathOnly", llvm::StringRef(hot_path_only_ ? "true" : "false"));
}

void NoNodeHashMapCheck::registerMatchers(MatchFinder* finder) {
    auto node_hash = hasDeclaration(cxxRecordDecl(hasAnyName(
        "::std::unordered_map", "::std::unordered_set",
        "::std::unordered_multimap", "::std::unordered_multiset")));
    finder->addMatcher(
        typeLoc(loc(qualType(hasUnqualifiedDesugaredType(recordType(node_hash))))).bind("nodehash"),
        this);
}

void NoNodeHashMapCheck::check(MatchFinder::MatchResult const& result) {
    auto const* tl = result.Nodes.getNodeAs<TypeLoc>("nodehash");
    if (!tl) return;
    auto const& sm = *result.SourceManager;
    if (!is_project_location(sm, tl->getBeginLoc())) return;
    if (hot_path_only_) {
        auto path = sm.getFilename(sm.getExpansionLoc(tl->getBeginLoc()));
        if (path.contains("/src/app/") || path.contains("\\src\\app\\") ||
            path.starts_with("src/app/") ||
            path.contains("/desktop/src/") || path.contains("\\desktop\\src\\") ||
            path.starts_with("desktop/src/") ||
            path.contains("/base/state/") || path.contains("\\base\\state\\")) {
            return;
        }
    }
    diag(
        tl->getBeginLoc(),
        "avoid node-based std::unordered_{map,set}; prefer containers::FlatHashMap, FlatStringMap, or FlatHashSet");
}

void NoCAssertCheck::registerPPCallbacks(
    SourceManager const& sm, Preprocessor* pp, Preprocessor*) {
    if (!pp) return;
    pp->addPPCallbacks(std::make_unique<AssertMacroCallback>(*this, sm));
}

} // namespace nexus::tidy
