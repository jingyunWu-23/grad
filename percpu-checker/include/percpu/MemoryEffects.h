// 模块：分析有限调用内存效果；不透明调用不得当作无写入函数。
#pragma once

#include <llvm/IR/Constants.h>
#include <llvm/IR/Instructions.h>
#include <optional>
#include <vector>

namespace percpu {

struct PointerWrite {
    llvm::Value *destination;
    llvm::Value *value;
};

// 首版只接受能完整解释的内部直线函数，保证写入顺序和不逃逸结论可靠。
class MemoryEffects {
  public:
    static std::optional<std::vector<PointerWrite>> instantiate(llvm::CallBase &call) {
        auto *function = call.getCalledFunction();
        if (!function || !function->hasLocalLinkage() || function->size() != 1 ||
            function->isVarArg() || !function->getReturnType()->isVoidTy()) {
            return std::nullopt;
        }
        std::vector<PointerWrite> effects;
        for (auto &instruction : function->front()) {
            if (llvm::isa<llvm::ReturnInst>(instruction)) {
                continue;
            }
            auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction);
            if (!store || store->isAtomic() || store->isVolatile() ||
                !store->getValueOperand()->getType()->isPointerTy()) {
                return std::nullopt;
            }
            auto *destination = llvm::dyn_cast<llvm::Argument>(store->getPointerOperand());
            if (!destination) {
                return std::nullopt;
            }
            auto *value = store->getValueOperand();
            if (auto *argument = llvm::dyn_cast<llvm::Argument>(value)) {
                value = call.getArgOperand(argument->getArgNo());
            } else if (!llvm::isa<llvm::Constant>(value)) {
                return std::nullopt;
            }
            effects.push_back({call.getArgOperand(destination->getArgNo()), value});
        }
        return effects;
    }
};

} // namespace percpu
