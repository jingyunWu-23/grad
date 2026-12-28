// 模块：检查获取到使用期间的 CPU 固定证据，缺失保护不能自动断言发生迁移。
#pragma once

#include <llvm/IR/CFG.h>
#include <set>
#include <vector>
#include "SyncAnalysis.h"

namespace percpu {

struct MigrationInterval {
    bool reachable = false;
    bool protectedThroughout = false;
    bool hasUnprotectedSchedulingPoint = false;
    const char *scope = "SAME_FUNCTION_CFG";
    std::vector<llvm::Instruction *> schedulingSites;
    std::vector<std::pair<llvm::Instruction *, llvm::Instruction *>> segments;
    bool uniqueReturnSegments = true;
};

// 检查所有可到达 use 的 CFG 路径；只证明连续保护，不从零深度推导迁移。
inline MigrationInterval migrationInterval(llvm::Instruction &acquire, llvm::Instruction &use,
                                           SyncAnalysis &sync, bool fromEntry = false) {
    MigrationInterval result;
    if (acquire.getFunction() != use.getFunction()) {
        result.scope = "CROSS_FUNCTION_NOT_SUPPORTED";
        return result;
    }
    result.segments.push_back({&acquire, &use});
    // 按指令反向遍历并在真实获取处截断；覆盖不重新获取指针的跨迭代再次使用。
    std::set<llvm::Instruction *> reachesUse;
    std::vector<llvm::Instruction *> reverse{&use};
    while (!reverse.empty()) {
        auto *instruction = reverse.back();
        reverse.pop_back();
        if (instruction == &acquire && instruction != &use && !fromEntry) {
            continue;
        }
        if (!reachesUse.insert(instruction).second) {
            continue;
        }
        if (auto *previous = instruction->getPrevNode()) {
            reverse.push_back(previous);
        } else {
            for (auto *predecessor : llvm::predecessors(instruction->getParent())) {
                reverse.push_back(predecessor->getTerminator());
            }
        }
    }
    auto pinned = [](const SyncFact &state) {
        return state.preempt || state.migrate;
    };
    bool protectedPath = pinned(fromEntry ? sync.at(acquire) : sync.after(acquire));
    std::vector<llvm::Instruction *> pending;
    auto enqueueNext = [&](llvm::Instruction &instruction) {
        if (auto *next = instruction.getNextNode()) {
            pending.push_back(next);
        } else {
            for (auto *successor : llvm::successors(instruction.getParent())) {
                pending.push_back(&successor->front());
            }
        }
    };
    if (fromEntry) {
        pending.push_back(&acquire);
    } else {
        enqueueNext(acquire);
    }
    std::set<llvm::Instruction *> visited;
    while (!pending.empty()) {
        auto *instruction = pending.back();
        pending.pop_back();
        if (!reachesUse.count(instruction) || !visited.insert(instruction).second) {
            continue;
        }
        protectedPath &= pinned(sync.at(*instruction));
        if (instruction == &use) {
            result.reachable = true;
            // 无再次使用路线时仍以本次 use 为端点，避免把最后一次使用后的释放计入区间。
            bool repeats = false;
            if (auto *next = instruction->getNextNode()) {
                repeats = reachesUse.count(next);
            } else {
                for (auto *successor : llvm::successors(instruction->getParent())) {
                    repeats |= reachesUse.count(&successor->front());
                }
            }
            if (!repeats) {
                continue;
            }
        }
        if (auto *call = llvm::dyn_cast<llvm::CallBase>(instruction)) {
            auto *callee = call->getCalledFunction();
            if (callee && !pinned(sync.at(*instruction)) &&
                (callee->getName() == "schedule" || callee->getName() == "cond_resched" ||
                 callee->getName() == "schedule_timeout")) {
                result.hasUnprotectedSchedulingPoint = true;
                result.schedulingSites.push_back(instruction);
            }
        }
        protectedPath &= sync.pinningContinuous(*instruction);
        protectedPath &= pinned(sync.after(*instruction));
        enqueueNext(*instruction);
    }
    result.protectedThroughout = result.reachable && protectedPath;
    return result;
}

// 返回指针的直接调用链：每层检查获取/调用出口至所有可达返回点。
// 从最外层调用向内绑定入口保护和实参，不改写原始函数的独立事实。
inline MigrationInterval migrationInterval(const AddressFact &fact, llvm::Instruction &use,
                                           SyncAnalysis &sync) {
    auto *selection = fact.cpuSelectionRead ? fact.cpuSelectionRead : fact.acquire;
    if (selection->getFunction() == use.getFunction()) {
        return migrationInterval(*selection, use, sync);
    }
    MigrationInterval result;
    result.scope = "DIRECT_RETURN_CHAIN_CFG";
    auto *start = selection;
    bool protectedPath = true;
    std::set<llvm::Function *> visited;
    for (auto *call : fact.acquisitionReturns) {
        if (!llvm::isa<llvm::CallInst>(call) || call->getCalledFunction() != start->getFunction() ||
            !visited.insert(start->getFunction()).second) {
            return result;
        }
        start = call;
    }
    if (start->getFunction() != use.getFunction() || visited.count(use.getFunction())) {
        return result;
    }
    std::vector<std::unique_ptr<SyncAnalysis>> contexts;
    std::map<llvm::Function *, SyncAnalysis *> pathStates{{use.getFunction(), &sync}};
    auto *outer = &sync;
    for (auto frame = fact.acquisitionReturns.rbegin(); frame != fact.acquisitionReturns.rend();
         ++frame) {
        auto context = outer->contextForCall(**frame);
        if (!context) {
            return result;
        }
        outer = context.get();
        pathStates[(*frame)->getCalledFunction()] = outer;
        contexts.push_back(std::move(context));
    }
    start = selection;
    for (auto *call : fact.acquisitionReturns) {
        bool hasReturn = false;
        unsigned returns = 0;
        for (auto &block : *start->getFunction()) {
            if (auto *returned = llvm::dyn_cast<llvm::ReturnInst>(block.getTerminator())) {
                auto segment =
                    migrationInterval(*start, *returned, *pathStates.at(start->getFunction()));
                if (!segment.reachable) {
                    continue;
                }
                hasReturn = true;
                ++returns;
                result.segments.insert(result.segments.end(), segment.segments.begin(), segment.segments.end());
                protectedPath &= segment.protectedThroughout;
                result.hasUnprotectedSchedulingPoint |= segment.hasUnprotectedSchedulingPoint;
                result.schedulingSites.insert(result.schedulingSites.end(), segment.schedulingSites.begin(), segment.schedulingSites.end());
            }
        }
        result.uniqueReturnSegments &= returns == 1;
        if (!hasReturn) {
            return result;
        }
        start = call;
    }
    auto tail = migrationInterval(*start, use, sync);
    result.segments.insert(result.segments.end(), tail.segments.begin(), tail.segments.end());
    result.reachable = tail.reachable;
    result.protectedThroughout = protectedPath && tail.protectedThroughout;
    result.hasUnprotectedSchedulingPoint |= tail.hasUnprotectedSchedulingPoint;
    result.schedulingSites.insert(result.schedulingSites.end(), tail.schedulingSites.begin(), tail.schedulingSites.end());
    return result;
}

// 参数向下传递时，调用者区间与当前调用实参/保护状态下的被调前缀分别验证。
inline MigrationInterval parameterMigrationInterval(const AddressFact &fact, llvm::CallBase &call,
                                                    llvm::Instruction &use, SyncAnalysis &caller,
                                                    ProvenanceCache &provenance) {
    MigrationInterval result;
    result.scope = "DIRECT_PARAMETER_CALL_CFG";
    auto *function = call.getCalledFunction();
    if (!function || use.getFunction() != function || !fact.acquire) {
        return result;
    }
    SyncAnalysis contextual(&provenance);
    if (!contextual.analyzeAtCall(call, caller.at(call))) {
        return result;
    }
    // 获取在被调内部的参数（如 raw_cpu_ptr(p)）使用该调用上下文中的局部区间。
    if (fact.acquire->getFunction() == function) {
        auto local = migrationInterval(fact, use, contextual);
        local.scope = result.scope;
        return local;
    }
    auto prefix = migrationInterval(fact, call, caller);
    auto suffix = migrationInterval(function->getEntryBlock().front(), use, contextual, true);
    result.segments = prefix.segments;
    result.segments.insert(result.segments.end(), suffix.segments.begin(), suffix.segments.end());
    result.uniqueReturnSegments = prefix.uniqueReturnSegments && suffix.uniqueReturnSegments;
    result.reachable = prefix.reachable && suffix.reachable;
    result.protectedThroughout =
        result.reachable && prefix.protectedThroughout && suffix.protectedThroughout;
    result.hasUnprotectedSchedulingPoint =
        prefix.hasUnprotectedSchedulingPoint || suffix.hasUnprotectedSchedulingPoint;
    result.schedulingSites = prefix.schedulingSites;
    result.schedulingSites.insert(result.schedulingSites.end(), suffix.schedulingSites.begin(), suffix.schedulingSites.end());
    return result;
}

} // namespace percpu
