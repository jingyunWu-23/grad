// 模块：恢复有限分配 API 与返回来源，分配失败、代次及释放类别保持区分。
#pragma once
#include <llvm/IR/Constants.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Operator.h>
#include <llvm/Support/JSON.h>
#include <optional>

namespace percpu {
// 只接受正常声明和固定正尺寸；未建模的 token/node/重分配变体不套用本契约。
inline std::optional<llvm::json::Object> heapAllocation(llvm::CallBase &call) {
    auto *callee = call.getCalledFunction();
    if (!callee)
        return std::nullopt;
    auto name = callee->getName();
    bool ordinary = name == "kmalloc" || name == "kzalloc" || name == "__kmalloc_noprof" ||
                    name == "__kmalloc_large_noprof";
    bool cached = name == "__kmalloc_cache_noprof";
    if (!ordinary && !cached)
        return std::nullopt;
    auto unknown = [](const char *reason) {
        return llvm::json::Object{{"kind", "UNKNOWN"}, {"reason", reason}};
    };
    if (!llvm::isa<llvm::CallInst>(call) || !callee->isDeclaration() || callee->hasLocalLinkage() ||
        callee->isWeakForLinker() || callee->isVarArg() || !call.getType()->isPointerTy() ||
        call.arg_size() != (cached ? 3u : 2u))
        return unknown("HEAP_ALLOCATION_API_IDENTITY_OR_SIGNATURE_UNSUPPORTED");
    if (call.getModule()->getDataLayout().getPointerSize() != 8 ||
        !call.getArgOperand(cached ? 2 : 0)->getType()->isIntegerTy(64) ||
        !call.getArgOperand(1)->getType()->isIntegerTy(32) ||
        (cached && !call.getArgOperand(0)->getType()->isPointerTy()))
        return unknown("HEAP_ALLOCATION_API_SIGNATURE_OR_ABI_UNSUPPORTED");
    auto *size = llvm::dyn_cast<llvm::ConstantInt>(call.getArgOperand(cached ? 2 : 0));
    if (!size || size->getBitWidth() > 64 || size->isZero() || size->isNegative() ||
        size->getZExtValue() > 4096)
        return unknown("HEAP_ALLOCATION_FIXED_POSITIVE_SIZE_REQUIRED");
    return llvm::json::Object{{"kind", "ALLOCATE"},
                              {"allocation_family", "HEAP"},
                              {"object_size", int64_t(size->getZExtValue())},
                              {"pointer_initialization", "EXPLICIT_STORE_REQUIRED"}};
}
// 真实 kmalloc 头文件会读取 kmalloc_caches；仅把专供已识别分配调用的查表纳入 API 抽象。
inline bool heapCacheLookup(llvm::LoadInst &load) {
    if (load.isAtomic() || load.isVolatile() || !load.getType()->isPointerTy() || load.use_empty())
        return false;
    auto *gep = llvm::dyn_cast<llvm::GEPOperator>(load.getPointerOperand());
    auto *global = gep ? llvm::dyn_cast<llvm::GlobalVariable>(gep->getPointerOperand()) : nullptr;
    if (!global || global->getName() != "kmalloc_caches" || global->hasLocalLinkage() ||
        global->isWeakForLinker() || !global->getValueType()->isSized())
        return false;
    auto &layout = load.getModule()->getDataLayout();
    llvm::APInt offset(layout.getIndexSizeInBits(gep->getPointerAddressSpace()), 0);
    auto bytes = layout.getTypeAllocSize(global->getValueType());
    if (!gep->accumulateConstantOffset(layout, offset) || offset.isNegative() ||
        offset.getActiveBits() > 64 || bytes.isScalable() || bytes.getFixedValue() < 8 ||
        offset.getZExtValue() > bytes.getFixedValue() - 8)
        return false;
    for (auto *user : load.users()) {
        auto *call = llvm::dyn_cast<llvm::CallBase>(user);
        if (!call || !call->getCalledFunction() ||
            call->getCalledFunction()->getName() != "__kmalloc_cache_noprof" ||
            call->arg_size() != 3 || call->getArgOperand(0) != &load)
            return false;
        auto contract = heapAllocation(*call);
        if (!contract || contract->getString("kind") != "ALLOCATE")
            return false;
    }
    return true;
}
} // namespace percpu
