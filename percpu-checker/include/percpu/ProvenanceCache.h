// 模块：缓存同一分析过程中的来源查询，避免跨模块或配置复用过期结果。
#pragma once

#include <map>
#include "MemorySlots.h"
#include "ReturnSummary.h"

namespace percpu {

// 缓存只在一个不可变 Module 的扫描期内有效；实参绑定仍由每次查询独立处理。
class ProvenanceCache {
  public:
    uint64_t slotQueries = 0;
    uint64_t slotComputations = 0;
    uint64_t returnQueries = 0;
    uint64_t returnComputations = 0;

    const SlotTargets &storedPointers(llvm::LoadInst &load) {
        return load.getType()->isPointerTy() ? storedValues(load) : unsupported;
    }

    const SlotTargets &storedValues(llvm::LoadInst &load) {
        ++slotQueries;
        auto found = slots.find(&load);
        if (found != slots.end()) {
            return found->second;
        }
        ++slotComputations;
        return slots.emplace(&load, MemorySlots::storedValues(load)).first->second;
    }

    const std::vector<llvm::Value *> &returned(llvm::Function &function) {
        ++returnQueries;
        if (returnedFunctions.insert(&function).second) {
            ++returnComputations;
        }
        return returns.get(function);
    }

  private:
    SlotTargets unsupported;
    std::map<llvm::LoadInst *, SlotTargets> slots;
    ReturnSummaries returns;
    std::set<llvm::Function *> returnedFunctions;
};

} // namespace percpu
