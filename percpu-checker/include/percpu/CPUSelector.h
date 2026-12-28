// 模块：区分获取时与访问时的 CPU 选择，避免将 raw 指针默认绑定同一 CPU。
#pragma once

#include <llvm/IR/InlineAsm.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Operator.h>
#include "ArchitectureMemory.h"

namespace percpu {

enum class CPUSelection { Unknown, Current, Explicit, CurrentAccess };

struct CPUOffset {
    CPUSelection selection = CPUSelection::Unknown;
    llvm::Value *cpu = nullptr;
};

// 只接受与目标内核模板一致的 offset 读取；普通整数不是 CPU 偏移。
inline CPUOffset cpuOffset(llvm::Value *value) {
    if (auto *call = llvm::dyn_cast<llvm::CallBase>(value)) {
        if (call->getType()->isIntegerTy(64)) {
            auto *address = x86PerCPURead(*call);
            auto *global = address ? llvm::dyn_cast<llvm::GlobalVariable>(address->stripPointerCasts()) : nullptr;
            if (global && global->getName() == "this_cpu_off" &&
                global->getSection().contains("percpu") && global->getValueType()->isIntegerTy(64)) {
                return {CPUSelection::Current, nullptr};
            }
        }
    }
    auto *load = llvm::dyn_cast<llvm::LoadInst>(value);
    if (!load || !load->getType()->isIntegerTy(64)) {
        return {};
    }
    auto *gep = llvm::dyn_cast<llvm::GEPOperator>(load->getPointerOperand());
    if (!gep || (gep->getNumIndices() != 1 && gep->getNumIndices() != 2)) {
        return {};
    }
    auto *global = llvm::dyn_cast<llvm::GlobalVariable>(gep->getPointerOperand());
    auto *zero = llvm::dyn_cast<llvm::ConstantInt>(gep->getOperand(1));
    bool canonicalArray = gep->getNumIndices() == 2 && zero && zero->isZero();
    auto stride = load->getModule()->getDataLayout().getTypeAllocSize(gep->getSourceElementType());
    bool optimizedStride =
        gep->getNumIndices() == 1 && !stride.isScalable() && stride.getFixedValue() == 8;
    if (global && global->getName() == "__per_cpu_offset" && (canonicalArray || optimizedStride) &&
        global->getValueType()->isArrayTy() &&
        global->getValueType()->getArrayElementType()->isIntegerTy(64)) {
        return {CPUSelection::Explicit, gep->getOperand(gep->getNumOperands() - 1)};
    }
    return {};
}

inline const char *cpuSelectionName(CPUSelection selection) {
    switch (selection) {
    case CPUSelection::Current:
        return "CURRENT_AT_ACQUIRE";
    case CPUSelection::Explicit:
        return "EXPLICIT";
    case CPUSelection::CurrentAccess:
        return "CURRENT_AT_ACCESS";
    default:
        return "UNKNOWN";
    }
}

} // namespace percpu
