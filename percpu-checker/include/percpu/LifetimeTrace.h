// 模块：导出有界生命周期轨迹及实参绑定，截断或递归时保留 Unknown。
#pragma once

#include <llvm/IR/IntrinsicInst.h>
#include <llvm/Support/JSON.h>
#include <optional>
#include "AddressFacts.h"
#include "MemoryAccess.h"
#include "ArchitectureSync.h"
#include "LifetimeControl.h"
#include "LifetimeGraph.h"

namespace percpu {

// 有限入口实例的结构化执行证据。句柄读是 SSA 快照，不随后续重绑定改变。
inline llvm::json::Object legacyLifetimeTrace(llvm::Function &function, ProvenanceCache &cache) {
    auto unknown = [](const char *reason) {
        return llvm::json::Object{{"status", "UNKNOWN"}, {"reason", reason}};
    };
    if (function.size() != 1 || !llvm::isa<llvm::ReturnInst>(function.front().getTerminator())) {
        return unknown("LIFETIME_SINGLE_BLOCK_REQUIRED");
    }
    std::map<llvm::Instruction *, unsigned> positions;
    unsigned index = 0;
    for (auto &instruction : function.front()) {
        positions[&instruction] = index++;
    }
    auto reference = [&](llvm::Instruction *site,
                         const char *kind) -> std::optional<llvm::json::Object> {
        if (!site || site->getFunction() != &function || !positions.count(site)) {
            return std::nullopt;
        }
        return llvm::json::Object{{"kind", kind}, {"instruction_index", int64_t(positions[site])}};
    };
    auto pointer = [&](llvm::Value *value, bool base) -> std::optional<llvm::json::Object> {
        if (llvm::isa<llvm::ConstantPointerNull>(value)) {
            return llvm::json::Object{{"kind", "NULL"}};
        }
        AddressAnalysis analysis(function.getParent()->getDataLayout(), &cache);
        auto allocations = analysis.traceAllocations(value);
        if (!analysis.isIncomplete() && !analysis.hasAlternatives() && allocations.size() == 1) {
            const auto &fact = allocations.front();
            if (fact.offsetKnown && (!base || (fact.byteOffset == 0 && !fact.acquire))) {
                auto root = reference(fact.allocation, "ALLOCATION");
                if (root) {
                    (*root)["byte_offset"] = fact.byteOffset;
                    (*root)["materialized"] = fact.acquire != nullptr;
                }
                return root;
            }
        }
        auto handles = analysis.traceHandles(value);
        if (!analysis.isIncomplete() && !analysis.hasAlternatives() && handles.size() == 1) {
            const auto &fact = handles.front();
            if (fact.offsetKnown && !fact.cpuOffsetConflict &&
                (!base || (fact.byteOffset == 0 && !fact.acquire))) {
                auto root = reference(fact.handleLoad, "HANDLE_LOAD");
                if (root) {
                    (*root)["byte_offset"] = fact.byteOffset;
                    (*root)["materialized"] = fact.acquire != nullptr;
                }
                return root;
            }
        }
        return std::nullopt;
    };
    auto handleFields = [](llvm::json::Object &step, llvm::GlobalVariable &storage) {
        step["handle_symbol"] = storage.getName();
        step["handle_linkage"] = storage.hasLocalLinkage() ? "local" : "external";
        step["initial_state"] = storage.hasInitializer() && llvm::isa<llvm::ConstantPointerNull>(
                                                                storage.getInitializer())
                                    ? "NULL"
                                    : "UNKNOWN";
    };
    llvm::json::Array steps;
    for (auto &instruction : function.front()) {
        llvm::json::Object step{{"instruction_index", int64_t(positions[&instruction])}};
        if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
            auto *storage = llvm::dyn_cast<llvm::GlobalVariable>(
                load->getPointerOperand()->stripPointerCasts());
            if (load->isAtomic()) {
                return unknown("LIFETIME_ATOMIC_NOT_SUPPORTED");
            }
            if (load->getType()->isPointerTy() && storage &&
                storage->getValueType()->isPointerTy()) {
                step["kind"] = "HANDLE_LOAD";
                handleFields(step, *storage);
                steps.push_back(std::move(step));
                continue;
            }
        }
        if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
            auto *storage = llvm::dyn_cast<llvm::GlobalVariable>(
                store->getPointerOperand()->stripPointerCasts());
            if (store->isAtomic()) {
                return unknown("LIFETIME_ATOMIC_NOT_SUPPORTED");
            }
            if (storage && storage->getValueType()->isPointerTy()) {
                auto value = pointer(store->getValueOperand(), true);
                if (!value) {
                    return unknown("LIFETIME_HANDLE_VALUE_NOT_EXACT");
                }
                step["kind"] = "HANDLE_STORE";
                step["value"] = std::move(*value);
                handleFields(step, *storage);
                steps.push_back(std::move(step));
                continue;
            }
        }
        if (cpuOffset(&instruction).selection != CPUSelection::Unknown) {
            continue;
        }
        auto memory = memoryAccess(instruction);
        if (memory.address) {
            if (memory.operation != "read" && memory.operation != "write") {
                return unknown("LIFETIME_MEMORY_EFFECT_NOT_SUPPORTED");
            }
            auto target = pointer(memory.address, false);
            if (!target) {
                return unknown("LIFETIME_USE_TARGET_NOT_EXACT");
            }
            step["kind"] = "USE";
            step["target"] = std::move(*target);
            step["operation"] = memory.operation;
            auto bytes = function.getParent()->getDataLayout().getTypeStoreSize(memory.type);
            if (!bytes.isScalable())
                step["memory_bytes"] = int64_t(bytes.getFixedValue());
            if (memory.operation == "read" && memory.type->isIntegerTy() &&
                memory.type->getIntegerBitWidth() <= 64)
                step["scalar_width"] = int64_t(memory.type->getIntegerBitWidth());
            steps.push_back(std::move(step));
            continue;
        }
        if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
            if (llvm::isa<llvm::DbgInfoIntrinsic>(call)) {
                continue;
            }
            if (call->isInlineAsm() && call->arg_empty() && call->getType()->isVoidTy() &&
                architectureSync(*call) == ArchitectureSync::Preserve) {
                continue;
            }
            auto *callee = call->getCalledFunction();
            if (!callee || !llvm::isa<llvm::CallInst>(call)) {
                return unknown("LIFETIME_INDIRECT_OR_ASSEMBLY_CALL");
            }
            auto name = callee->getName();
            if (callee->hasLocalLinkage() || callee->isWeakForLinker()) {
                return unknown("LIFETIME_CALL_IDENTITY_NOT_PROVEN");
            }
            if (isPerCPUAllocation(*call)) {
                step["kind"] = "ALLOCATE";
            } else if (name == "free_percpu" && call->arg_size() == 1) {
                auto target = pointer(call->getArgOperand(0), true);
                if (!target) {
                    return unknown("LIFETIME_FREE_TARGET_NOT_EXACT");
                }
                step["kind"] = "FREE";
                step["target"] = std::move(*target);
            } else if (auto control = lifetimeControl(*call)) {
                // token 可能跨包装函数返回，统一交给 V2 的标量 SSA 绑定处理。
                if (control->getString("kind").value_or("").starts_with("SRCU_"))
                    return unknown("SRCU_REQUIRES_PATH_TOKEN_BINDING");
                if (control->getString("kind") == "UNKNOWN") {
                    return llvm::json::Object{{"status", "UNKNOWN"},
                                              {"reason", *control->getString("reason")}};
                }
                for (auto &field : *control)
                    step[field.first] = std::move(field.second);
            } else if (isCurrentPointerAPI(name) || name == "per_cpu_ptr") {
                continue;
            } else {
                return unknown("LIFETIME_CALL_EFFECT_UNKNOWN");
            }
            steps.push_back(std::move(step));
        } else if (instruction.mayHaveSideEffects() && !llvm::isa<llvm::ReturnInst>(instruction)) {
            return unknown("LIFETIME_INSTRUCTION_EFFECT_UNKNOWN");
        }
    }
    llvm::json::Object result{{"status", "SUPPORTED"},
                              {"model_version", "FINITE_LIFETIME_V1"},
                              {"steps", std::move(steps)}};
    auto *returned = llvm::cast<llvm::ReturnInst>(function.front().getTerminator());
    result["return_kind"] = !returned->getReturnValue()                            ? "VOID"
                            : returned->getReturnValue()->getType()->isPointerTy() ? "POINTER"
                                                                                   : "SCALAR";
    if (returned->getReturnValue() && returned->getReturnValue()->getType()->isIntegerTy())
        if (auto value = scalarExpression(returned->getReturnValue()))
            result["return_value"] = std::move(*value);
    if (auto *constant = llvm::dyn_cast_or_null<llvm::ConstantInt>(returned->getReturnValue())) {
        if (constant->getBitWidth() <= 64) {
            result["return_integer"] = constant->getSExtValue();
        }
    }
    return result;
}

// 简单完整轨迹保留 V1；需要路径/返回/token 绑定时统一使用 V2，避免双重语义。
inline llvm::json::Object lifetimeTrace(llvm::Function &function, ProvenanceCache &cache) {
    auto legacy = legacyLifetimeTrace(function, cache);
    if (legacy.getString("status") == "SUPPORTED" && !function.getReturnType()->isPointerTy() &&
        (function.getReturnType()->isVoidTy() || legacy.get("return_value")))
        return legacy;
    return lifetimeGraph(function, cache);
}

} // namespace percpu
