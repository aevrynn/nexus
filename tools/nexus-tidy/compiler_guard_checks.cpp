#include "checks.hpp"

#include <clang/AST/DeclCXX.h>
#include <clang/AST/Expr.h>
#include <clang/AST/ExprCXX.h>
#include <clang/AST/StmtCXX.h>
#include <clang/Basic/Module.h>
#include <clang/Basic/SourceManager.h>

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
    if (path.contains("/tests/") || path.contains("\\tests\\")) return false;
    return path.contains("/src/") || path.contains("\\src\\") ||
           path.starts_with("src/") || path.starts_with("desktop/src/");
}

bool is_cppm_location(SourceManager const& sm, SourceLocation loc) {
    if (loc.isInvalid()) return false;
    auto path = sm.getFilename(sm.getExpansionLoc(loc));
    return path.ends_with(".cppm") || path.ends_with(".ixx");
}

std::string owning_module_name(Decl const* decl) {
    if (!decl) return {};
    if (auto const* mod = decl->getOwningModule()) return mod->getFullModuleName();
    return {};
}

} // namespace

void NoCoroNestedTryCheck::registerMatchers(MatchFinder* finder) {
    // Guards llvm/llvm-project#226735: nested try/catch inside a coroutine's outer try block
    // triggers invalid .corodispatch PHIs in CoroSplitPass under WinEH (x86_64-pc-windows-msvc).
    finder->addMatcher(
        cxxTryStmt(
            hasAncestor(cxxTryStmt().bind("outer_try")),
            hasAncestor(coroutineBodyStmt().bind("coro_body")))
            .bind("inner_try"),
        this);
}

void NoCoroNestedTryCheck::check(MatchFinder::MatchResult const& result) {
    auto const* inner = result.Nodes.getNodeAs<CXXTryStmt>("inner_try");
    auto const* outer = result.Nodes.getNodeAs<CXXTryStmt>("outer_try");
    if (!inner || !outer) return;
    auto const& sm = *result.SourceManager;
    if (!is_project_location(sm, inner->getTryLoc())) return;

    // Ensure outer_try and inner_try belong to the same enclosing function (not a nested lambda).
    auto& ctx = *result.Context;
    auto const* inner_fn = [&]() -> FunctionDecl const* {
        auto parents = ctx.getParents(*inner);
        while (!parents.empty()) {
            if (auto const* fn = parents[0].get<FunctionDecl>()) return fn;
            if (parents[0].get<LambdaExpr>()) return nullptr;
            parents = ctx.getParents(parents[0]);
        }
        return nullptr;
    }();
    auto const* outer_fn = [&]() -> FunctionDecl const* {
        auto parents = ctx.getParents(*outer);
        while (!parents.empty()) {
            if (auto const* fn = parents[0].get<FunctionDecl>()) return fn;
            parents = ctx.getParents(parents[0]);
        }
        return nullptr;
    }();
    if (!inner_fn || inner_fn != outer_fn) return;

    diag(
        inner->getTryLoc(),
        "avoid nested try/catch inside a coroutine's outer try block (triggers llvm/llvm-project#226735 WinEH CoroSplitPass crash); hoist inner try/catch into a [[gnu::noinline]] noexcept helper");
    diag(outer->getTryLoc(), "enclosing outer try block is here", DiagnosticIDs::Note);
}

void NoCrossModuleMemberPtrCheck::registerMatchers(MatchFinder* finder) {
    // Guards llvm/llvm-project#167638: taking &ForeignModuleStruct::member inside an
    // exported/inline function in a module interface crashes Clang-MSVC (missing MSInheritanceAttr).
    finder->addMatcher(
        unaryOperator(
            hasOperatorName("&"),
            hasType(memberPointerType()),
            hasUnaryOperand(declRefExpr().bind("member_ref")),
            hasAncestor(functionDecl().bind("enclosing_fn")))
            .bind("addr_of"),
        this);
}

void NoCrossModuleMemberPtrCheck::check(MatchFinder::MatchResult const& result) {
    auto const* op = result.Nodes.getNodeAs<UnaryOperator>("addr_of");
    auto const* fn = result.Nodes.getNodeAs<FunctionDecl>("enclosing_fn");
    if (!op || !fn) return;
    auto const& sm = *result.SourceManager;
    if (!is_project_location(sm, op->getOperatorLoc())) return;
    if (!is_cppm_location(sm, op->getOperatorLoc())) return;

    auto const* mpt = op->getType()->getAs<MemberPointerType>();
    if (!mpt) return;
    auto const* cls = mpt->getMostRecentCXXRecordDecl();
    if (!cls) return;

    auto cls_mod = owning_module_name(cls);
    auto fn_mod = owning_module_name(fn);
    if (cls_mod.empty() || cls_mod == fn_mod) return;
    if (cls_mod == "std" || cls_mod.starts_with("std.")) return;

    diag(
        op->getOperatorLoc(),
        "avoid pointer-to-member expression on type '%0' from foreign module '%1' inside a module interface (triggers llvm/llvm-project#167638 on Clang-MSVC); use a lambda instead")
        << cls->getQualifiedNameAsString() << cls_mod;
}

} // namespace nexus::tidy
