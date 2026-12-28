// 模块：只解析全局存储的固定布局地址，不推断写入到达或动态对象身份。
#pragma once

#include <llvm/IR/DataLayout.h>
#include <llvm/IR/GlobalVariable.h>
#include <llvm/IR/Operator.h>
#include <optional>

namespace percpu {

struct SharedFlowSlot {
    llvm::GlobalVariable *storage;
    int64_t offset;
};

// 只接受全局对象加常量偏移，变量下标或未知地址空间保持未解析。
inline std::optional<SharedFlowSlot> sharedFlowSlot(llvm::Value *pointer,
                                                   const llvm::DataLayout &layout) {
    if (layout.getIndexSizeInBits(0) != 64)
        return std::nullopt;
    llvm::APInt offset(64, 0);
    while (pointer->getType()->isPointerTy() && pointer->getType()->getPointerAddressSpace() == 0) {
        if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(pointer)) {
            return SharedFlowSlot{global, offset.getSExtValue()};
        }
        if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(pointer)) {
            llvm::APInt delta(64, 0);
            if (!gep->accumulateConstantOffset(layout, delta))
                return std::nullopt;
            offset += delta;
            pointer = gep->getPointerOperand();
        } else if (auto *cast = llvm::dyn_cast<llvm::BitCastOperator>(pointer)) {
            pointer = cast->getOperand(0);
        } else {
            return std::nullopt;
        }
    }
    return std::nullopt;
}


} // namespace percpu
