// 模块：导出有限标量读写轨迹和路径选择，为实际读取快照验证提供来源。
#pragma once

#include <llvm/Support/JSON.h>
#include "AddressFacts.h"
#include "MemoryAccess.h"
#include "SyncAnalysis.h"
#include "ScalarExpression.h"
#include "BoundedCFG.h"

namespace percpu {

inline const char *irqName(IRQState state) {
    return state == IRQState::Enabled    ? "ENABLED"
           : state == IRQState::Disabled ? "DISABLED"
                                         : "UNKNOWN";
}

// 可选导出有限直线路径；不支持的调用/内存语义使整条轨迹 Unknown。
inline llvm::json::Object traceBlockPath(llvm::Function &function,
                                         const std::vector<llvm::BasicBlock *> &path,
                                         ProvenanceCache &cache, SyncAnalysis &sync) {
    auto unsupported = [](const char *reason) {
        return llvm::json::Object{{"status", "UNKNOWN"}, {"reason", reason}};
    };
    llvm::json::Array steps;
    IRQState current = sync.at(function.front().front()).irq;
    steps.push_back(llvm::json::Object{{"kind", "IRQ_STATE"}, {"state", irqName(current)}});
    bool symbolic = false;
    auto phis = pathPHIs(path);
    std::map<llvm::BasicBlock *, unsigned> blockIndices;
    unsigned blockIndex = 0;
    for (auto &block : function) {
        blockIndices[&block] = blockIndex++;
    }
    for (auto *block : path) {
        unsigned index = 0;
        for (auto &instruction : *block) {
            auto memory = memoryAccess(instruction);
            bool control = false;
            if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
                auto architecture = architectureSync(*call);
                control = architecture == ArchitectureSync::PreemptDisable ||
                          architecture == ArchitectureSync::PreemptEnable;
                auto *callee = call->getCalledFunction();
                auto name = callee ? callee->getName() : llvm::StringRef();
                bool api = name == "local_irq_enable" || name == "local_irq_disable" ||
                           name == "preempt_disable" || name == "preempt_enable" ||
                           name == "migrate_disable" || name == "migrate_enable" ||
                           name == "local_bh_disable" || name == "local_bh_enable" ||
                           name == "this_cpu_ptr" || name == "raw_cpu_ptr" ||
                           name == "get_cpu_ptr" || name == "per_cpu_ptr";
                if (architecture == ArchitectureSync::Unknown && !api) {
                    return unsupported("CALL_OR_ASSEMBLY_EFFECT_UNKNOWN");
                }
            }
            if (llvm::isa<llvm::FenceInst>(instruction) ||
                llvm::isa<llvm::AtomicRMWInst>(instruction) ||
                llvm::isa<llvm::AtomicCmpXchgInst>(instruction)) {
                return unsupported("ATOMIC_OR_FENCE_NOT_SUPPORTED");
            }
            if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
                if (load->isAtomic()) {
                    return unsupported("ATOMIC_READ_NOT_SUPPORTED");
                }
            }
            if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
                if (store->isAtomic()) {
                    return unsupported("ATOMIC_WRITE_NOT_SUPPORTED");
                }
            }
            if (memory.address && !control) {
                if (!memory.type->isIntegerTy() || memory.type->getIntegerBitWidth() > 64 ||
                    (memory.operation != "read" && memory.operation != "write")) {
                    return unsupported("NONSCALAR_OR_RMW_ACCESS_NOT_SUPPORTED");
                }
                AddressAnalysis analysis(function.getParent()->getDataLayout(), &cache);
                auto facts = analysis.trace(memory.address);
                if (analysis.isIncomplete() || analysis.hasAlternatives() || facts.size() != 1 ||
                    !memoryLocation(facts[0], memory.gsRelative).offsetKnown) {
                    return unsupported("MEMORY_TARGET_NOT_EXACT");
                }
                llvm::json::Object step{{"kind", memory.operation == "read" ? "READ" : "WRITE"},
                                        {"instruction_index", int64_t(index)},
                                        {"block_index", int64_t(blockIndices[block])},
                                        {"symbol", facts[0].resource->getName()},
                                        {"byte_offset", facts[0].byteOffset},
                                        {"width", int64_t(memory.type->getIntegerBitWidth())}};
                if (memory.operation == "write") {
                    if (auto *value =
                            llvm::dyn_cast_or_null<llvm::ConstantInt>(memory.storedValue)) {
                        step["value_unsigned"] = std::to_string(value->getZExtValue());
                    } else {
                        auto expression = scalarExpression(memory.storedValue, 0, nullptr, &phis);
                        if (!expression) {
                            return unsupported("SYMBOLIC_WRITE_EXPRESSION_NOT_SUPPORTED");
                        }
                        symbolic = true;
                        step["value_expression"] = std::move(*expression);
                    }
                }
                steps.push_back(std::move(step));
            }
            auto after = sync.after(instruction).irq;
            if (after != current) {
                current = after;
                steps.push_back(
                    llvm::json::Object{{"kind", "IRQ_STATE"}, {"state", irqName(current)}});
            }
            ++index;
        }
    }
    return llvm::json::Object{
        {"status", "SUPPORTED"},
        {"scope", symbolic ? "SINGLE_BLOCK_SYMBOLIC_WRITES" : "SINGLE_BLOCK_CONSTANT_WRITES"},
        {"steps", std::move(steps)}};
}

// 有界枚举无环路径，不截断循环；选择路径后仍需求解全部分支条件。
inline llvm::json::Object linearTrace(llvm::Function &function, ProvenanceCache &cache,
                                      SyncAnalysis &sync) {
    if (function.size() == 1 && llvm::isa<llvm::ReturnInst>(function.front().getTerminator())) {
        return traceBlockPath(function, {&function.front()}, cache, sync);
    }
    struct Path {
        std::vector<llvm::BasicBlock *> blocks;
        std::vector<std::pair<llvm::Value *, bool>> conditions;
    };
    std::vector<Path> pending{{{&function.front()}, {}}}, completed;
    const char *reason = nullptr;
    while (!pending.empty() && !reason) {
        auto path = std::move(pending.back());
        pending.pop_back();
        auto *block = path.blocks.back();
        if (llvm::isa<llvm::ReturnInst>(block->getTerminator())) {
            completed.push_back(std::move(path));
        } else if (llvm::isa<llvm::CondBrInst>(block->getTerminator()) ||
                   llvm::isa<llvm::UncondBrInst>(block->getTerminator())) {
            auto *branch = block->getTerminator();
            for (unsigned successor = 0; successor < branch->getNumSuccessors(); ++successor) {
                auto *next = branch->getSuccessor(successor);
                if (std::find(path.blocks.begin(), path.blocks.end(), next) != path.blocks.end()) {
                    reason = "LOOP_NOT_SUPPORTED";
                    break;
                }
                auto child = path;
                child.blocks.push_back(next);
                if (auto *conditional = llvm::dyn_cast<llvm::CondBrInst>(branch)) {
                    child.conditions.push_back({conditional->getCondition(), successor == 0});
                }
                if (child.blocks.size() > 64) {
                    reason = "PATH_BLOCK_LIMIT_EXCEEDED";
                    break;
                }
                pending.push_back(std::move(child));
            }
        } else {
            reason = "TERMINATOR_NOT_SUPPORTED";
        }
        if (pending.size() + completed.size() > 16) {
            reason = "PATH_COUNT_LIMIT_EXCEEDED";
        }
    }
    if (reason) {
        return llvm::json::Object{{"status", "UNKNOWN"}, {"reason", reason}};
    }
    std::map<llvm::BasicBlock *, unsigned> indices;
    unsigned index = 0;
    for (auto &block : function) {
        indices[&block] = index++;
    }
    llvm::json::Array paths;
    for (const auto &path : completed) {
        auto trace = traceBlockPath(function, path.blocks, cache, sync);
        auto phis = pathPHIs(path.blocks);
        std::string id;
        for (auto *block : path.blocks) {
            id += (id.empty() ? "" : ".") + std::to_string(indices[block]);
        }
        llvm::json::Array conditions;
        for (const auto &condition : path.conditions) {
            auto expression = scalarExpression(condition.first, 0, nullptr, &phis);
            if (!expression) {
                trace = llvm::json::Object{{"status", "UNKNOWN"},
                                           {"reason", "BRANCH_CONDITION_NOT_SUPPORTED"}};
                break;
            }
            conditions.push_back(llvm::json::Object{{"expression", std::move(*expression)},
                                                    {"required", condition.second}});
        }
        trace["path_id"] = id;
        trace["path_conditions"] = std::move(conditions);
        paths.push_back(std::move(trace));
    }
    return llvm::json::Object{{"status", "UNKNOWN"},
                              {"reason", "EXPLICIT_PATH_SELECTION_REQUIRED"},
                              {"paths", std::move(paths)}};
}

} // namespace percpu
