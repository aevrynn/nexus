#include "checks.hpp"

#include <clang-tidy/ClangTidyModule.h>

namespace nexus::tidy {

class NexusTidyModule final : public clang::tidy::ClangTidyModule {
public:
    void addCheckFactories(clang::tidy::ClangTidyCheckFactories& factories) override {
        factories.registerCheck<NoVirtualDispatchCheck>("nexus-no-virtual-dispatch");
        factories.registerCheck<NoPimplImplCheck>("nexus-no-pimpl-impl");
        factories.registerCheck<NoStdFunctionCheck>("nexus-no-std-function");
        factories.registerCheck<NoNodeHashMapCheck>("nexus-no-node-hash-map");
        factories.registerCheck<NoCAssertCheck>("nexus-no-c-assert");
        factories.registerCheck<NoCoroNestedTryCheck>("nexus-no-coro-nested-try");
        factories.registerCheck<NoCrossModuleMemberPtrCheck>("nexus-no-cross-module-member-ptr");
        factories.registerCheck<UncheckedExpectedAccessCheck>("nexus-unchecked-expected-access");
    }
};

} // namespace nexus::tidy

namespace clang::tidy {
static ClangTidyModuleRegistry::Add<::nexus::tidy::NexusTidyModule>
    X("nexus-module", "Adds Nexus architecture and Clang-MSVC compiler-guard checks.");
} // namespace clang::tidy
