// 模块：合并控制流上的同步事实，仅保留所有到达路径都证明的最小深度。
#pragma once

#include <llvm/IR/GlobalVariable.h>

namespace percpu {

// 写这些已知同步/当前任务控制对象时，不能延用原有 CPU 固定证明。
inline bool isCPUControlGlobal(const llvm::GlobalVariable &global) {
    auto name = global.getName();
    return name == "__preempt_count" || name == "this_cpu_off" || name == "current_task";
}

} // namespace percpu
