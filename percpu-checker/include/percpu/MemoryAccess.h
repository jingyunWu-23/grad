// 模块：分类真实内存访问及宽度，原子和 volatile 属性不能被普通访问覆盖。
#pragma once

#include <llvm/IR/Instructions.h>
#include "ArchitectureMemory.h"

namespace percpu {

struct MemoryAccess {
    llvm::Value *address = nullptr;
    llvm::Type *type = nullptr;
    llvm::StringRef operation;
    llvm::Value *storedValue = nullptr;
    bool gsRelative = false;
};

// 统一访问解码，扫描器与参数摘要共享宽度、读写种类及架构模式。
inline MemoryAccess memoryAccess(llvm::Instruction &instruction) {
    if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
        return {load->getPointerOperand(), load->getType(), "read"};
    }
    if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
        return {store->getPointerOperand(), store->getValueOperand()->getType(), "write",
                store->getValueOperand()};
    }
    if (auto *rmw = llvm::dyn_cast<llvm::AtomicRMWInst>(&instruction)) {
        return {rmw->getPointerOperand(), rmw->getValOperand()->getType(), "rmw"};
    }
    if (auto *cmp = llvm::dyn_cast<llvm::AtomicCmpXchgInst>(&instruction)) {
        return {cmp->getPointerOperand(), cmp->getCompareOperand()->getType(), "cmpxchg"};
    }
    if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
        if (auto *address = x86PerCPURead(*call)) {
            auto *type = call->getParamElementType(0);
            return {address, type && type->isPointerTy() ? type : call->getType(), "read", nullptr,
                    true};
        }
        auto write = x86PerCPUWrite(*call);
        if (write.address) {
            auto *elementType = call->getParamElementType(0);
            auto *type = elementType && elementType->isPointerTy()
                             ? elementType
                             : llvm::IntegerType::get(call->getContext(), write.width);
            return {write.address, type, write.operation, write.storedValue, true};
        }
    }
    return {};
}

} // namespace percpu
