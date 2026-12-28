// 模块：识别异步 RCU 注册与回调载荷，注册观察不代表回调已执行或完成。
#pragma once
#include <llvm/IR/Instructions.h>
#include <llvm/IR/GlobalVariable.h>
#include <llvm/IR/Module.h>
#include <llvm/Support/JSON.h>
#include <optional>

namespace percpu {
// 只识别正常异步提交 API；不把提交动作当同步等待，也不推断回调运行上下文。
inline std::optional<llvm::json::Object> asyncRCU(llvm::CallBase &call) {
    auto *callee = call.getCalledFunction();
    if (!callee || (callee->getName() != "call_rcu" && callee->getName() != "call_srcu"))
        return std::nullopt;
    bool srcu = callee->getName() == "call_srcu";
    auto unknown = [](const char *reason) {
        return llvm::json::Object{{"kind", "UNKNOWN"}, {"reason", reason}};
    };
    if (!llvm::isa<llvm::CallInst>(call) || !callee->isDeclaration() || callee->hasLocalLinkage() ||
        callee->isWeakForLinker() || callee->isVarArg() || !call.getType()->isVoidTy() ||
        call.arg_size() != (srcu ? 3u : 2u))
        return unknown("ASYNC_RCU_API_IDENTITY_OR_SIGNATURE_UNSUPPORTED");
    auto *callback =
        llvm::dyn_cast<llvm::Function>(call.getArgOperand(srcu ? 2 : 1)->stripPointerCasts());
    if (!callback || callback->isVarArg() || !callback->getReturnType()->isVoidTy() ||
        callback->arg_size() != 1 || !callback->getArg(0)->getType()->isPointerTy() ||
        callback->isWeakForLinker())
        return unknown("ASYNC_RCU_CALLBACK_NOT_EXACT");
    if (call.getModule()->getDataLayout().getPointerSize() != 8)
        return unknown("ASYNC_RCU_HEAD_ABI_UNSUPPORTED");
    // 当前目标的 callback_head 是 next/func 两个 64 位指针；这些字段由队列实现写入。
    llvm::json::Object result{
        {"head_bytes", int64_t(16)},
        {"kind", "DEFERRED_ENQUEUE"},
        {"flavor", srcu ? "SRCU" : "RCU"},
        {"callback", callback->getName()},
        {"callback_linkage", callback->hasLocalLinkage() ? "local" : "external"},
        {"callback_defined", !callback->isDeclaration()},
        {"execution_context", "UNKNOWN"},
        {"registration_execution", "MAY_EXECUTE"},
        {"callback_signature", "VOID_POINTER_SINGLE"}};
    if (srcu) {
        auto *domain =
            llvm::dyn_cast<llvm::GlobalVariable>(call.getArgOperand(0)->stripPointerCasts());
        if (!domain)
            return unknown("SRCU_DOMAIN_IDENTITY_NOT_EXACT");
        result["domain_symbol"] = domain->getName();
        result["domain_linkage"] = domain->hasLocalLinkage() ? "local" : "external";
    }
    return result;
}
} // namespace percpu
