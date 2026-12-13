#include "checks.hpp"

#include <clang/AST/DeclCXX.h>
#include <clang/AST/Expr.h>
#include <clang/AST/ExprCXX.h>
#include <clang/AST/RecursiveASTVisitor.h>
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
    if (path.contains("/.mcpp/") || path.contains("\\.mcpp\\")) return false;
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

namespace {

bool is_std_expected_type(QualType qt) {
    auto const* rd = qt.getNonReferenceType().getCanonicalType()->getAsCXXRecordDecl();
    if (!rd || !rd->isInStdNamespace()) return false;
    return rd->getName() == "expected";
}

class ExpectedGuardFinder final : public RecursiveASTVisitor<ExpectedGuardFinder> {
public:
    ExpectedGuardFinder(VarDecl const* target, SourceManager const& sm, SourceLocation deref_loc)
        : target_(target), sm_(sm), deref_loc_(deref_loc) {}

    bool found() const noexcept { return guarded_; }
    bool shouldVisitImplicitCode() const noexcept { return true; }

    bool VisitCXXMemberCallExpr(CXXMemberCallExpr const* call) {
        if (guarded_) return false;
        auto const* md = call->getMethodDecl();
        if (!md) return true;
        bool is_check = isa<CXXConversionDecl>(md) && md->getReturnType()->isBooleanType();
        if (!is_check) {
            auto name = md->getNameAsString();
            is_check = (name == "has_value" || name == "error");
        }
        if (is_check && refers_to_target(call->getImplicitObjectArgument()) &&
            precedes_or_encloses(call->getBeginLoc()))
            guarded_ = true;
        return !guarded_;
    }

    bool VisitCXXOperatorCallExpr(CXXOperatorCallExpr const* op) {
        if (guarded_) return false;
        if (op->getOperator() == OO_Exclaim && op->getNumArgs() >= 1) {
            if (refers_to_target(op->getArg(0)) && precedes_or_encloses(op->getBeginLoc()))
                guarded_ = true;
        }
        return !guarded_;
    }

    bool VisitUnaryOperator(UnaryOperator const* op) {
        if (guarded_) return false;
        if (op->getOpcode() == UO_LNot && refers_to_target(op->getSubExpr()) &&
            precedes_or_encloses(op->getBeginLoc()))
            guarded_ = true;
        return !guarded_;
    }

    bool VisitBinaryOperator(BinaryOperator const* bo) {
        if (guarded_) return false;
        if (bo->getOpcode() == BO_LAnd || bo->getOpcode() == BO_LOr) {
            if ((refers_to_target(bo->getLHS()) && precedes_or_encloses(bo->getLHS()->getBeginLoc())) ||
                (refers_to_target(bo->getRHS()) && precedes_or_encloses(bo->getRHS()->getBeginLoc())))
                guarded_ = true;
        }
        return !guarded_;
    }

    bool VisitIfStmt(IfStmt const* s) {
        if (guarded_) return false;
        if (s->getCond() && refers_to_target(s->getCond()) && precedes_or_encloses(s->getCond()->getBeginLoc()))
            guarded_ = true;
        return !guarded_;
    }

    bool VisitConditionalOperator(ConditionalOperator const* c) {
        if (guarded_) return false;
        if (c->getCond() && refers_to_target(c->getCond()) && precedes_or_encloses(c->getCond()->getBeginLoc()))
            guarded_ = true;
        return !guarded_;
    }

    bool VisitImplicitCastExpr(ImplicitCastExpr const* cast) {
        if (guarded_) return false;
        if (cast->getType()->isBooleanType() && refers_to_target(cast->getSubExpr()) &&
            precedes_or_encloses(cast->getBeginLoc()))
            guarded_ = true;
        return !guarded_;
    }

private:
    bool refers_to_target(Expr const* expr) const {
        while (expr) {
            expr = expr->IgnoreParenImpCasts();
            if (auto const* ewc = dyn_cast<ExprWithCleanups>(expr)) { expr = ewc->getSubExpr(); continue; }
            if (auto const* mat = dyn_cast<MaterializeTemporaryExpr>(expr)) { expr = mat->getSubExpr(); continue; }
            if (auto const* fc = dyn_cast<CXXFunctionalCastExpr>(expr)) { expr = fc->getSubExpr(); continue; }
            if (auto const* conv = dyn_cast<CXXMemberCallExpr>(expr)) {
                if (auto const* md = conv->getMethodDecl();
                    md && isa<CXXConversionDecl>(md) && md->getReturnType()->isBooleanType()) {
                    expr = conv->getImplicitObjectArgument();
                    continue;
                }
            }
            if (auto const* uo = dyn_cast<UnaryOperator>(expr); uo && uo->getOpcode() == UO_LNot) {
                expr = uo->getSubExpr();
                continue;
            }
            if (auto const* dre = dyn_cast<DeclRefExpr>(expr))
                return dre->getDecl() == target_;
            return false;
        }
        return false;
    }

    bool precedes_or_encloses(SourceLocation loc) const {
        if (loc.isInvalid() || deref_loc_.isInvalid()) return false;
        return sm_.isBeforeInTranslationUnit(sm_.getExpansionLoc(loc), sm_.getExpansionLoc(deref_loc_));
    }

    VarDecl const* target_;
    SourceManager const& sm_;
    SourceLocation deref_loc_;
    bool guarded_ = false;
};

} // namespace

void UncheckedExpectedAccessCheck::registerMatchers(MatchFinder* finder) {
    finder->addMatcher(
        cxxOperatorCallExpr(
            anyOf(hasOverloadedOperatorName("*"), hasOverloadedOperatorName("->")),
            argumentCountIs(1),
            hasArgument(0, ignoringParenImpCasts(declRefExpr(to(varDecl().bind("exp_var"))))))
            .bind("exp_deref"),
        this);
}

void UncheckedExpectedAccessCheck::check(MatchFinder::MatchResult const& result) {
    auto const* op = result.Nodes.getNodeAs<CXXOperatorCallExpr>("exp_deref");
    auto const* var = result.Nodes.getNodeAs<VarDecl>("exp_var");
    if (!op || !var) return;
    if (!is_std_expected_type(var->getType())) return;
    auto const& sm = *result.SourceManager;
    if (!is_project_location(sm, op->getOperatorLoc())) return;

    // Only check local variables (excluding parameters that may carry preconditions
    // from callers) initialized from a call/expression that can hold an error.
    if (isa<ParmVarDecl>(var) || !var->isLocalVarDecl()) return;
    auto const* owner_fn = dyn_cast_or_null<FunctionDecl>(var->getParentFunctionOrMethod());
    if (!owner_fn || !owner_fn->hasBody()) return;
    if (auto const* init = var->getInit()) {
        auto const* stripped = init->IgnoreParenImpCasts();
        if (isa<CXXConstructExpr>(stripped)) {
            auto const* ctor = cast<CXXConstructExpr>(stripped);
            // Default-constructed std::expected<T, E> is always engaged; direct construction
            // from a non-expected, non-unexpected value (e.g. std::expected<int, E> e{42}) is also engaged.
            if (ctor->getNumArgs() == 0) return;
            if (!is_std_expected_type(ctor->getArg(0)->getType())) {
                bool is_unexp = false;
                if (auto const* rd = ctor->getArg(0)->getType().getNonReferenceType().getCanonicalType()->getAsCXXRecordDecl())
                    is_unexp = rd->isInStdNamespace() && rd->getName() == "unexpected";
                if (!is_unexp) return;
            }
        }
    }

    ExpectedGuardFinder finder(var, sm, op->getOperatorLoc());
    finder.TraverseStmt(owner_fn->getBody());
    if (finder.found()) return;

    diag(
        op->getOperatorLoc(),
        "unchecked access to 'std::expected' variable '%0'; check 'if (!%0)' or '%0.has_value()' before dereferencing")
        << var->getName();
}

} // namespace nexus::tidy
