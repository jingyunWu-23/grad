// 模块：序列化已证明同步事实；零深度保留 Unknown，不推断入口保护已启用。
#pragma once

#include <llvm/Support/JSON.h>
#include "SyncState.h"

namespace percpu {

// Unknown 原样输出，供后端区分缺少证据与明确启用。
inline const char *syncIRQName(IRQState state) {
    return state == IRQState::Enabled    ? "ENABLED"
           : state == IRQState::Disabled ? "DISABLED"
                                         : "UNKNOWN";
}

// 只序列化已证明的最小深度，不因深度为零生成启用状态。
template <typename State> void appendSyncFields(llvm::json::Object &event, const State &state) {
    event["cpu_pinning"] = state.preempt || state.migrate ? "PROVEN_PINNED" : "UNKNOWN";
    event["preempt_min_depth"] = int64_t(state.preempt);
    event["migration_min_depth"] = int64_t(state.migrate);
    event["bh_min_depth"] = int64_t(state.bh);
    event["bh_state"] = state.bh ? "DISABLED" : "UNKNOWN";
    event["irq_state"] = syncIRQName(state.irq);
}

} // namespace percpu
