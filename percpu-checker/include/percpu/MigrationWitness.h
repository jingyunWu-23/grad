// 模块：有界搜索同一次获取、调度和使用的联合 CFG 路线，不将结构路线认证为实际迁移。
#pragma once

#include "MigrationAnalysis.h"
#include <algorithm>

namespace percpu {

struct MigrationWitness {
    std::vector<llvm::Instruction *> path;
    const char *status = "UNKNOWN";
};

// 同一 SSA 布尔条件必须取值一致；其他算术谓词、调用效果和真实 CPU 变化仍需外部验证。
inline MigrationWitness migrationWitness(llvm::Instruction &start, llvm::Instruction &use,
                                          const MigrationInterval &interval, bool requireScheduling = true) {
    MigrationWitness result;
    if (start.getFunction() != use.getFunction()) {
        result.status = "CROSS_FRAME_JOINT_PATH_UNKNOWN";
        return result;
    }
    struct State {
        llvm::Instruction *site;
        bool scheduled = false;
        std::vector<llvm::Instruction *> path;
        std::map<llvm::Value *, bool> conditions;
    };
    std::vector<State> pending{{&start, false, {}, {}}};
    unsigned budget = 4096;
    while (!pending.empty() && budget) {
        --budget;
        auto state = std::move(pending.back());
        pending.pop_back();
        auto *site = state.site;
        if (std::find(state.path.begin(), state.path.end(), site) != state.path.end()) {
            continue;
        }
        state.path.push_back(site);
        state.scheduled |= std::find(interval.schedulingSites.begin(), interval.schedulingSites.end(), site) != interval.schedulingSites.end();
        if (site == &use && (state.scheduled || !requireScheduling)) {
            result.path = std::move(state.path);
            result.status = "BOUNDED_CFG_WITNESS_REQUIRES_SEMANTICS_AND_TASK_CONTEXT";
            return result;
        }
        if (auto *next = site->getNextNode()) {
            state.site = next;
            pending.push_back(std::move(state));
        } else if (auto *branch = (llvm::isa<llvm::CondBrInst>(site) || llvm::isa<llvm::UncondBrInst>(site)) ? site : nullptr) {
            for (unsigned index = 0; index < branch->getNumSuccessors(); ++index) {
                auto next = state;
                if (auto *conditional = llvm::dyn_cast<llvm::CondBrInst>(branch)) {
                    auto *condition = conditional->getCondition();
                    bool value = index == 0;
                    if (auto *constant = llvm::dyn_cast<llvm::ConstantInt>(condition)) {
                        if ((!constant->isZero()) != value) {
                            continue;
                        }
                    }
                    auto found = next.conditions.find(condition);
                    if (found != next.conditions.end() && found->second != value) {
                        continue;
                    }
                    next.conditions[condition] = value;
                }
                next.site = &branch->getSuccessor(index)->front();
                pending.push_back(std::move(next));
            }
        }
    }
    result.status = budget ? "NO_WITNESS_WITHIN_SUPPORTED_ACYCLIC_SEARCH" : "WITNESS_BUDGET_EXHAUSTED";
    return result;
}

} // namespace percpu
