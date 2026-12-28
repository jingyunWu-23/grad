// 模块：识别分配、释放、使用和异步回调目标，静态角色不等于实际实例。
#pragma once

#include <set>
#include "AddressFacts.h"

namespace percpu {

// 与静态资源/参数来源共用地址、CPU offset、返回绑定和局部槽位分析。
class LifetimeTargets {
  public:
    explicit LifetimeTargets(const llvm::DataLayout &layout, ProvenanceCache *shared = nullptr)
        : analysis(layout, shared) {
    }

    std::set<llvm::CallBase *> trace(llvm::Value *value, bool requireBase = false) {
        auto facts = analysis.traceAllocations(value);
        incomplete = analysis.isIncomplete() || analysis.hasAlternatives();
        std::set<llvm::CallBase *> allocations;
        auto *instruction = llvm::dyn_cast<llvm::Instruction>(value);
        for (const auto &fact : facts) {
            allocations.insert(fact.allocation);
            incomplete |=
                !fact.offsetKnown || (requireBase && (fact.byteOffset != 0 || fact.acquire));
            // 同一工厂内的分配指令不等于工厂不同调用产生的同一对象。
            incomplete |=
                !instruction || instruction->getFunction() != fact.allocation->getFunction();
        }
        return allocations;
    }

    bool isIncomplete() const {
        return incomplete;
    }
    static bool isAllocation(const llvm::CallBase &call) {
        return isPerCPUAllocation(call);
    }

  private:
    AddressAnalysis analysis;
    bool incomplete = false;
};

} // namespace percpu
