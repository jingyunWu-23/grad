// 模块：保存抢占、迁移、BH 深度及 IRQ 快照，状态合并与入口假设分开处理。
#pragma once

#include <llvm/IR/Value.h>
#include <map>
#include <vector>
#include <cstdint>

namespace llvm {
class Instruction;
class CallBase;
} // namespace llvm

namespace percpu {

enum class IRQState { Enabled, Disabled, Unknown };

// 函数内部数据流事实；保存令牌按实际 LLVM 值区分。
struct SyncFact {
    unsigned preempt = 0;
    unsigned migrate = 0;
    unsigned bh = 0;
    IRQState irq = IRQState::Unknown;
    std::map<const llvm::Value *, IRQState> saved;

    bool operator==(const SyncFact &other) const {
        return preempt == other.preempt && migrate == other.migrate && bh == other.bh &&
               irq == other.irq && saved == other.saved;
    }
};

// 访问点的深度快照，不携带可变的保存令牌表。
struct SyncSnapshot {
    unsigned preempt;
    unsigned migrate;
    unsigned bh;
    IRQState irq;
};

struct SyncSiteState {
    const llvm::Instruction *site;
    SyncSnapshot state;
};

// 同步评估同时保留出口、站点和子调用上下文，便于回溯证据。
struct SyncEvaluation {
    SyncFact exit;
    IRQState returnedFlags = IRQState::Unknown;
    bool hasExit = false;
    bool pinningThroughout = false;
    uint64_t contextIndex = 0;
    std::vector<SyncSiteState> sites;
    std::map<const llvm::CallBase *, uint64_t> children;

    // 向调用摘要只投影出口事实，避免把被调函数局部站点带入调用者。
    SyncEvaluation projected() const {
        SyncEvaluation result;
        result.exit = exit;
        result.returnedFlags = returnedFlags;
        result.hasExit = hasExit;
        result.pinningThroughout = pinningThroughout;
        result.contextIndex = contextIndex;
        return result;
    }
};

} // namespace percpu
