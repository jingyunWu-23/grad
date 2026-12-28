// 模块：对有限直接调用总结同步效果，递归及无法解释的状态继续未知。
#pragma once

#include <llvm/IR/Function.h>
#include <map>
#include <tuple>
#include <vector>
#include "SyncState.h"

namespace percpu {

// 参数只绑定 IF 快照与可能写同步控制内存的别名类别，不导出被调 SSA 值。
using SyncContext =
    std::tuple<unsigned, unsigned, unsigned, IRQState, std::vector<IRQState>, std::vector<bool>>;

class SyncSummaries {
  public:
    uint64_t queries = 0;
    uint64_t computations = 0;

    const SyncEvaluation *find(llvm::Function &function, const SyncContext &context) {
        ++queries;
        auto &entries = cache[&function];
        auto found = entries.find(context);
        return found == entries.end() ? nullptr : &found->second;
    }

    const SyncEvaluation &remember(llvm::Function &function, const SyncContext &context,
                                   SyncEvaluation result) {
        ++computations;
        auto &stored = cache[&function][context];
        stored = std::move(result);
        return stored;
    }

    template <typename Visitor> void visit(Visitor visitor) const {
        for (const auto &function : cache) {
            for (const auto &entry : function.second) {
                visitor(*function.first, entry.first, entry.second);
            }
        }
    }

  private:
    std::map<llvm::Function *, std::map<SyncContext, SyncEvaluation>> cache;
};

} // namespace percpu
