#pragma once

#include <clang-tidy/ClangTidyCheck.h>
#include <clang/AST/ASTContext.h>
#include <clang/ASTMatchers/ASTMatchFinder.h>
#include <clang/Basic/SourceManager.h>
#include <clang/Lex/Preprocessor.h>

namespace nexus::tidy {

inline bool is_project_location(clang::SourceManager const& sm, clang::SourceLocation loc) {
    if (loc.isInvalid()) return false;
    auto exp = sm.getExpansionLoc(loc);
    if (sm.isInSystemHeader(exp)) return false;
    auto path = sm.getFilename(exp);
    if (path.empty()) return false;
    if (path.contains("/3rdparty/") || path.contains("\\3rdparty\\")) return false;
    if (path.contains("/.mcpp/") || path.contains("\\.mcpp\\")) return false;
    if (path.contains("/tests/") || path.contains("\\tests\\")) return false;
    return path.contains("/src/") || path.contains("\\src\\") ||
           path.contains("/plugins/") || path.contains("\\plugins\\") ||
           path.starts_with("src/") || path.starts_with("src\\") ||
           path.starts_with("plugins/") || path.starts_with("plugins\\");
}

class NoVirtualDispatchCheck final : public clang::tidy::ClangTidyCheck {
public:
    using ClangTidyCheck::ClangTidyCheck;
    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override;
    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override;
};

class NoPimplImplCheck final : public clang::tidy::ClangTidyCheck {
public:
    using ClangTidyCheck::ClangTidyCheck;
    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override;
    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override;
};

class NoStdFunctionCheck final : public clang::tidy::ClangTidyCheck {
public:
    using ClangTidyCheck::ClangTidyCheck;
    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override;
    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override;
};

class NoNodeHashMapCheck final : public clang::tidy::ClangTidyCheck {
public:
    NoNodeHashMapCheck(llvm::StringRef name, clang::tidy::ClangTidyContext* context);
    void storeOptions(clang::tidy::ClangTidyOptions::OptionMap& opts) override;
    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override;
    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override;

private:
    bool hot_path_only_ = true;
};

class NoCAssertCheck final : public clang::tidy::ClangTidyCheck {
public:
    using ClangTidyCheck::ClangTidyCheck;
    void registerPPCallbacks(
        clang::SourceManager const& sm, clang::Preprocessor* pp,
        clang::Preprocessor* module_expander_pp) override;
};

class NoCoroNestedTryCheck final : public clang::tidy::ClangTidyCheck {
public:
    using ClangTidyCheck::ClangTidyCheck;
    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override;
    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override;
};

class NoCrossModuleMemberPtrCheck final : public clang::tidy::ClangTidyCheck {
public:
    using ClangTidyCheck::ClangTidyCheck;
    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override;
    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override;
};

class UncheckedExpectedAccessCheck final : public clang::tidy::ClangTidyCheck {
public:
    using ClangTidyCheck::ClangTidyCheck;
    void registerMatchers(clang::ast_matchers::MatchFinder* finder) override;
    void check(clang::ast_matchers::MatchFinder::MatchResult const& result) override;
};

} // namespace nexus::tidy
