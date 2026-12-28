// 模块：恢复生命周期相关控制条件，未支持路径不能归并为安全分支。
#pragma once
#include <llvm/IR/Instructions.h>
#include <llvm/Support/JSON.h>
#include <optional>

namespace percpu {
// V1/V2 共用控制 API 契约，不因展开调用而改变锁/宽限期语义。
inline std::optional<llvm::json::Object> lifetimeControl(llvm::CallBase &call) {
    auto *callee = call.getCalledFunction();
    if (!callee)
        return std::nullopt;
    auto name = callee->getName();
    if (name == "mutex_lock" || name == "mutex_unlock") {
        if (!callee->isDeclaration() || call.arg_size() != 1) {
            return llvm::json::Object{{"kind", "UNKNOWN"},
                                      {"reason", "LIFETIME_MUTEX_IMPLEMENTATION_NOT_MODELED"}};
        }
        auto *lock =
            llvm::dyn_cast<llvm::GlobalVariable>(call.getArgOperand(0)->stripPointerCasts());
        if (!lock)
            return llvm::json::Object{{"kind", "UNKNOWN"},
                                      {"reason", "LIFETIME_LOCK_IDENTITY_NOT_EXACT"}};
        return llvm::json::Object{{"kind", name == "mutex_lock" ? "LOCK" : "UNLOCK"},
                                  {"lock_symbol", lock->getName()},
                                  {"lock_linkage", lock->hasLocalLinkage() ? "local" : "external"}};
    }
    // SRCU 的域和 token 均须精确匹配；快速/NMI/异步变体不借用此契约。
    bool srcuLock = name == "srcu_read_lock" || name == "__srcu_read_lock";
    bool srcuUnlock = name == "srcu_read_unlock" || name == "__srcu_read_unlock";
    bool srcuSync = name == "synchronize_srcu" || name == "synchronize_srcu_expedited";
    if (srcuLock || srcuUnlock || srcuSync) {
        if (!callee->isDeclaration() || call.arg_size() != (srcuUnlock ? 2u : 1u) ||
            (srcuLock ? !call.getType()->isIntegerTy(32) : !call.getType()->isVoidTy()) ||
            (srcuUnlock && !call.getArgOperand(1)->getType()->isIntegerTy(32)))
            return llvm::json::Object{
                {"kind", "UNKNOWN"},
                {"reason", "SRCU_API_SIGNATURE_OR_IMPLEMENTATION_UNSUPPORTED"}};
        auto *domain =
            llvm::dyn_cast<llvm::GlobalVariable>(call.getArgOperand(0)->stripPointerCasts());
        if (!domain)
            return llvm::json::Object{{"kind", "UNKNOWN"},
                                      {"reason", "SRCU_DOMAIN_IDENTITY_NOT_EXACT"}};
        llvm::json::Object result{
            {"kind", srcuLock     ? "SRCU_READ_LOCK"
                     : srcuUnlock ? "SRCU_READ_UNLOCK"
                                  : "SRCU_SYNC"},
            {"domain_symbol", domain->getName()},
            {"domain_linkage", domain->hasLocalLinkage() ? "local" : "external"}};
        if (srcuLock) {
            result["scalar_width"] = int64_t(32);
            result["scalar_range"] =
                llvm::json::Object{{"low_unsigned", "0"}, {"high_unsigned", "2"}};
        }
        return result;
    }
    // 回调屏障等待既存回调完成，不提供独立的读者宽限期保证。
    if (name == "rcu_barrier" || name == "srcu_barrier") {
        bool srcu = name == "srcu_barrier";
        if (!callee->isDeclaration() || callee->isVarArg() || !call.getType()->isVoidTy() ||
            call.arg_size() != (srcu ? 1u : 0u)) {
            return llvm::json::Object{
                {"kind", "UNKNOWN"},
                {"reason", "RCU_BARRIER_API_SIGNATURE_OR_IMPLEMENTATION_UNSUPPORTED"}};
        }
        llvm::json::Object result{{"kind", srcu ? "SRCU_BARRIER" : "RCU_BARRIER"}};
        if (srcu) {
            auto *domain =
                llvm::dyn_cast<llvm::GlobalVariable>(call.getArgOperand(0)->stripPointerCasts());
            if (!domain) {
                return llvm::json::Object{{"kind", "UNKNOWN"},
                                          {"reason", "SRCU_DOMAIN_IDENTITY_NOT_EXACT"}};
            }
            result["domain_symbol"] = domain->getName();
            result["domain_linkage"] = domain->hasLocalLinkage() ? "local" : "external";
        }
        return result;
    }
    const char *kind = nullptr;
    if (name == "cpus_read_lock")
        kind = "CPU_READ_LOCK";
    if (name == "cpus_read_unlock")
        kind = "CPU_READ_UNLOCK";
    if (name == "cpus_write_lock")
        kind = "CPU_WRITE_LOCK";
    if (name == "cpus_write_unlock")
        kind = "CPU_WRITE_UNLOCK";
    if (name == "rcu_read_lock" || name == "__rcu_read_lock")
        kind = "RCU_READ_LOCK";
    if (name == "rcu_read_unlock" || name == "__rcu_read_unlock")
        kind = "RCU_READ_UNLOCK";
    if (name == "synchronize_rcu")
        kind = "RCU_SYNC";
    if (kind && call.arg_empty() && callee->isDeclaration())
        return llvm::json::Object{{"kind", kind}};
    return std::nullopt;
}
} // namespace percpu
