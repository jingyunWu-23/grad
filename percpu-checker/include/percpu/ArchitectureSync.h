// 模块：识别目标架构的 IRQ 与计数模板，未知指令不能产生保护证明。
#pragma once

#include "ArchitectureMemory.h"
#include "SyncControl.h"

namespace percpu {

enum class ArchitectureSync {
    Unknown,
    IRQDisable,
    IRQEnable,
    Preserve,
    PreemptDisable,
    PreemptEnable,
    SaveFlags
};

// 仅匹配目标架构的完整指令/约束模板；未识别的复合汇编不推断效果。
inline ArchitectureSync architectureSync(const llvm::CallBase &call) {
    auto *assembly = llvm::dyn_cast<llvm::InlineAsm>(call.getCalledOperand());
    if (!assembly || !call.getModule()->getTargetTriple().isX86()) {
        return ArchitectureSync::Unknown;
    }
    if (x86PerCPURead(call)) {
        return ArchitectureSync::Preserve;
    }
    auto code = llvm::StringRef(assembly->getAsmString()).trim();
    auto constraints = assembly->getConstraintString();
    if (call.getModule()->getTargetTriple().getArch() == llvm::Triple::x86_64 && call.arg_empty() &&
        call.getType()->isIntegerTy(64) && assembly->hasSideEffects() &&
        code == "# __raw_save_flags\n\tpushf ; pop $0" &&
        constraints == "=r,~{memory},~{dirflag},~{fpsr},~{flags}") {
        return ArchitectureSync::SaveFlags;
    }
    if (call.arg_empty() && call.getType()->isVoidTy() && assembly->hasSideEffects()) {
        if (code == "cli") {
            return ArchitectureSync::IRQDisable;
        }
        if (code == "sti") {
            return ArchitectureSync::IRQEnable;
        }
        if (code.empty() && constraints == "~{memory},~{dirflag},~{fpsr},~{flags}") {
            return ArchitectureSync::Preserve;
        }
    }
    if (call.getModule()->getTargetTriple().getArch() == llvm::Triple::x86_64 &&
        call.arg_size() == 2 && call.getArgOperand(0) == call.getArgOperand(1)) {
        auto *global = llvm::dyn_cast<llvm::GlobalVariable>(call.getArgOperand(0));
        if (global && global->getName() == "__preempt_count" &&
            global->getSection().contains("percpu") && global->getValueType()->isIntegerTy(32)) {
            if (code == "incl %gs:$0" && call.getType()->isVoidTy() &&
                constraints == "=*m,*m,~{dirflag},~{fpsr},~{flags}") {
                return ArchitectureSync::PreemptDisable;
            }
            if (code == "decl %gs:$0" && call.getType()->isIntegerTy(8) &&
                constraints == "=*m,={@cce},*m,~{memory},~{dirflag},~{fpsr},~{flags}") {
                return ArchitectureSync::PreemptEnable;
            }
        }
    }
    auto write = x86PerCPUWrite(call);
    if (auto *global = llvm::dyn_cast_or_null<llvm::GlobalVariable>(write.address)) {
        if (global->getSection().contains("percpu") && !isCPUControlGlobal(*global)) {
            return ArchitectureSync::Preserve;
        }
    }
    return ArchitectureSync::Unknown;
}

inline const char *architectureSyncName(ArchitectureSync effect) {
    switch (effect) {
    case ArchitectureSync::IRQDisable:
        return "IRQ_DISABLE";
    case ArchitectureSync::IRQEnable:
        return "IRQ_ENABLE";
    case ArchitectureSync::PreemptDisable:
        return "PREEMPT_DISABLE";
    case ArchitectureSync::PreemptEnable:
        return "PREEMPT_ENABLE";
    case ArchitectureSync::Preserve:
        return "PRESERVE_SYNC";
    case ArchitectureSync::SaveFlags:
        return "SAVE_IRQ_FLAGS";
    default:
        return "UNKNOWN";
    }
}

} // namespace percpu
