// 模块：集中识别受支持的 per-CPU 分配及当前 CPU 指针 API，不凭相似名称扩展语义。
#pragma once

#include <llvm/IR/Instructions.h>

namespace percpu {

// 返回类型必须为指针，避免同名但不兼容的声明被当作分配器。
inline bool isPerCPUAllocation(const llvm::CallBase &call) {
    auto *function = call.getCalledFunction();
    return function && call.getType()->isPointerTy() &&
           (function->getName() == "__alloc_percpu" ||
            function->getName() == "__alloc_percpu_gfp" ||
            function->getName() == "pcpu_alloc_noprof");
}

// 只认证 API 角色；是否固定 CPU 仍由同步区间验证。
inline bool isCurrentPointerAPI(llvm::StringRef name) {
    return name == "this_cpu_ptr" || name == "raw_cpu_ptr" || name == "get_cpu_ptr";
}

} // namespace percpu
