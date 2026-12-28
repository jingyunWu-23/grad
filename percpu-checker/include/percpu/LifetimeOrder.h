// 模块：提取同帧分配、释放与使用关系，普通 CFG 先后不替代完整并发证明。
#pragma once

#include <llvm/IR/CFG.h>
#include <llvm/Support/JSON.h>
#include <map>
#include <optional>
#include "PerCPUAPI.h"

namespace percpu {

// 只为含分配点的函数保存结构顺序；不从 CPUHP 回调角色推断释放或对象相同。
inline std::optional<llvm::json::Object> lifetimeCFG(llvm::Function &function) {
    bool allocated = false;
    for (auto &block : function) {
        for (auto &instruction : block) {
            if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
                allocated |= isPerCPUAllocation(*call);
            }
        }
    }
    if (!allocated) {
        return std::nullopt;
    }
    std::map<llvm::BasicBlock *, unsigned> indices;
    unsigned index = 0;
    for (auto &block : function) {
        indices[&block] = index++;
    }
    llvm::json::Array blocks;
    for (auto &block : function) {
        auto *terminator = block.getTerminator();
        if (!llvm::isa<llvm::ReturnInst>(terminator) && !llvm::isa<llvm::CondBrInst>(terminator) &&
            !llvm::isa<llvm::UncondBrInst>(terminator) &&
            !llvm::isa<llvm::SwitchInst>(terminator)) {
            return llvm::json::Object{{"status", "UNKNOWN"},
                                      {"reason", "LIFETIME_TERMINATOR_NOT_SUPPORTED"}};
        }
        llvm::json::Array successors;
        for (auto *successor : llvm::successors(&block)) {
            successors.push_back(int64_t(indices[successor]));
        }
        blocks.push_back(llvm::json::Object{{"block_index", int64_t(indices[&block])},
                                            {"successors", std::move(successors)}});
    }
    return llvm::json::Object{
        {"status", "SUPPORTED_CFG"}, {"entry_block", int64_t(0)}, {"blocks", std::move(blocks)}};
}

} // namespace percpu
