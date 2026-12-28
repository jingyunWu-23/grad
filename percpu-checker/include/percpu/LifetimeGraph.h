// 模块：连接有限生命周期事件及对象来源，不自动加入跨入口时序。
#pragma once
#include <functional>
#include "BoundedCFG.h"
#include "ScalarExpression.h"
#include "LifetimeControl.h"
#include "AsyncRCU.h"
#include "HeapAllocation.h"
#include "StaticPointerSlots.h"
#include "AddressFacts.h"
#include "MemoryAccess.h"
#include "ArchitectureSync.h"

namespace percpu {

// V2 保留路径、调用及未知效果的位置；不把未展开的调用当作无副作用。
inline llvm::json::Object lifetimeGraph(llvm::Function &function, ProvenanceCache &cache) {
    auto bounded = boundedPaths(function);
    if (bounded.reason)
        return llvm::json::Object{{"status", "UNKNOWN"},
                                  {"reason", bounded.reason},
                                  {"model_version", "FINITE_LIFETIME_PATHS_V2"}};
    std::map<llvm::Instruction *, std::pair<unsigned, unsigned>> positions;
    std::map<llvm::Value *, std::pair<unsigned, unsigned>> scalarReferences;
    unsigned blockIndex = 0;
    for (auto &block : function) {
        unsigned index = 0;
        for (auto &instruction : block) {
            positions[&instruction] = {blockIndex, index++};
            if (llvm::isa<llvm::CallBase>(instruction) && instruction.getType()->isIntegerTy())
                scalarReferences[&instruction] = positions[&instruction];
        }
        ++blockIndex;
    }
    llvm::json::Array paths;
    for (const auto &path : bounded.paths) {
        auto phis = pathPHIs(path.blocks);
        auto location = [&](llvm::Instruction *site) {
            auto position = positions.at(site);
            llvm::json::Object result{{"block_index", int64_t(position.first)},
                                      {"instruction_index", int64_t(position.second)}};
            if (auto debug = site->getDebugLoc()) {
                result["file"] = debug->getFilename();
                result["directory"] = debug->getDirectory();
                result["line"] = int64_t(debug.getLine());
            }
            return result;
        };
        auto reference = [&](llvm::Instruction *site,
                             const char *kind) -> std::optional<llvm::json::Object> {
            if (!site || site->getFunction() != &function)
                return std::nullopt;
            auto result = location(site);
            result["kind"] = kind;
            return result;
        };
        std::function<std::optional<llvm::json::Object>(llvm::Value *, unsigned)> pointer;
        pointer = [&](llvm::Value *value, unsigned depth) -> std::optional<llvm::json::Object> {
            if (depth > 32)
                return std::nullopt;
            if (llvm::isa<llvm::ConstantPointerNull>(value))
                return llvm::json::Object{{"kind", "NULL"}};
            if (auto *argument = llvm::dyn_cast<llvm::Argument>(value))
                return llvm::json::Object{{"kind", "PARAMETER"},
                                          {"parameter_index", int64_t(argument->getArgNo())}};
            if (auto *phi = llvm::dyn_cast<llvm::PHINode>(value)) {
                return phis.count(phi) ? pointer(phis.at(phi), depth + 1) : std::nullopt;
            }
            if (auto *select = llvm::dyn_cast<llvm::SelectInst>(value)) {
                if (function.getParent()->getDataLayout().getPointerSize() != 8)
                    return std::nullopt;
                auto condition = scalarExpression(select->getCondition(), 0, nullptr, &phis,
                                                  &scalarReferences, true);
                auto left = pointer(select->getTrueValue(), depth + 1);
                auto right = pointer(select->getFalseValue(), depth + 1);
                if (!condition || !left || !right)
                    return std::nullopt;
                return llvm::json::Object{{"kind", "POINTER_SELECT"},
                                          {"expression", std::move(*condition)},
                                          {"left", std::move(*left)},
                                          {"right", std::move(*right)}};
            }
            if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(value)) {
                llvm::json::Object root{
                    {"kind", "STATIC_OBJECT"},
                    {"global_symbol", global->getName()},
                    {"global_linkage", global->hasLocalLinkage() ? "local" : "external"}};
                if (global->getValueType()->isSized()) {
                    auto size = function.getParent()->getDataLayout().getTypeAllocSize(
                        global->getValueType());
                    if (!size.isScalable())
                        root["object_size"] = int64_t(size.getFixedValue());
                }
                llvm::json::Array slots;
                if (global->hasInitializer())
                    nullPointerSlots(global->getInitializer(),
                                     function.getParent()->getDataLayout(), 0, slots);
                root["pointer_slots"] = std::move(slots);
                if (global->getValueType()->isPointerTy()) {
                    root["handle_symbol"] = global->getName();
                    root["handle_linkage"] = global->hasLocalLinkage() ? "local" : "external";
                }
                return root;
            }
            if (auto *address = llvm::dyn_cast<llvm::Function>(value))
                return llvm::json::Object{
                    {"kind", "STATIC_OBJECT"},
                    {"global_symbol", address->getName()},
                    {"global_linkage", address->hasLocalLinkage() ? "local" : "external"},
                    {"function_address", true}};
            if (auto *alloca = llvm::dyn_cast<llvm::AllocaInst>(value))
                return reference(alloca, "STACK_OBJECT");
            if (auto *call = llvm::dyn_cast<llvm::CallBase>(value)) {
                auto *callee = call->getCalledFunction();
                if (isPerCPUAllocation(*call))
                    return reference(call, "ALLOCATION");
                if (auto heap = heapAllocation(*call)) {
                    if (heap->getString("kind") == "ALLOCATE") {
                        auto root = reference(call, "ALLOCATION");
                        for (auto &field : *heap) {
                            if (field.first != "kind")
                                (*root)[field.first] = std::move(field.second);
                        }
                        return root;
                    }
                }
                if (callee &&
                    (isCurrentPointerAPI(callee->getName()) ||
                     callee->getName() == "per_cpu_ptr") &&
                    call->arg_size()) {
                    auto root = pointer(call->getArgOperand(0), depth + 1);
                    if (root)
                        (*root)["materialized"] = true;
                    return root;
                }
                if (callee && !callee->isWeakForLinker() && call->getType()->isPointerTy())
                    return reference(call, "CALL_RESULT");
            }
            if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(value)) {
                llvm::APInt offset(function.getParent()->getDataLayout().getIndexSizeInBits(
                                       gep->getPointerAddressSpace()),
                                   0);
                if (!gep->accumulateConstantOffset(function.getParent()->getDataLayout(), offset))
                    return std::nullopt;
                auto root = pointer(gep->getPointerOperand(), depth + 1);
                if (root)
                    (*root)["byte_offset"] =
                        int64_t(uint64_t(root->getInteger("byte_offset").value_or(0)) +
                                offset.getZExtValue());
                return root;
            }
            if (auto *cast = llvm::dyn_cast<llvm::BitCastInst>(value))
                return pointer(cast->getOperand(0), depth + 1);
            if (auto *load = llvm::dyn_cast<llvm::LoadInst>(value))
                if (load->getType()->isPointerTy()) {
                    auto *global = llvm::dyn_cast<llvm::GlobalVariable>(
                        load->getPointerOperand()->stripPointerCasts());
                    if (!global || !global->getValueType()->isPointerTy())
                        return reference(load, "SLOT_LOAD");
                }
            AddressAnalysis analysis(function.getParent()->getDataLayout(), &cache);
            auto allocations = analysis.traceAllocations(value);
            if (!analysis.isIncomplete() && !analysis.hasAlternatives() &&
                allocations.size() == 1 && allocations[0].offsetKnown) {
                const auto &fact = allocations[0];
                auto root = reference(fact.allocation, "ALLOCATION");
                if (root) {
                    (*root)["byte_offset"] = fact.byteOffset;
                    (*root)["materialized"] = fact.acquire != nullptr;
                }
                return root;
            }
            auto handles = analysis.traceHandles(value);
            if (!analysis.isIncomplete() && !analysis.hasAlternatives() && handles.size() == 1 &&
                handles[0].offsetKnown && !handles[0].cpuOffsetConflict) {
                const auto &fact = handles[0];
                auto root = reference(fact.handleLoad, "HANDLE_LOAD");
                if (root) {
                    (*root)["byte_offset"] = fact.byteOffset;
                    (*root)["materialized"] = fact.acquire != nullptr;
                }
                return root;
            }
            auto parameters = analysis.traceParameters(value);
            if (!analysis.isIncomplete() && !analysis.hasAlternatives() && parameters.size() == 1 &&
                parameters[0].offsetKnown) {
                const auto &fact = parameters[0];
                return llvm::json::Object{{"kind", "PARAMETER"},
                                          {"parameter_index", int64_t(fact.parameter->getArgNo())},
                                          {"byte_offset", fact.byteOffset},
                                          {"materialized", fact.acquire != nullptr}};
            }
            return std::nullopt;
        };
        auto scalar = [&](llvm::Value *value) {
            return scalarExpression(value, 0, nullptr, &phis, &scalarReferences, true);
        };
        auto handle = [](llvm::json::Object &step, llvm::GlobalVariable &global) {
            step["handle_symbol"] = global.getName();
            step["handle_linkage"] = global.hasLocalLinkage() ? "local" : "external";
            step["initial_state"] = global.hasInitializer() && llvm::isa<llvm::ConstantPointerNull>(
                                                                   global.getInitializer())
                                        ? "NULL"
                                        : "UNKNOWN";
        };
        llvm::json::Array steps;
        bool supported = true;
        std::optional<llvm::json::Object> returned;
        const char *returnKind = "VOID";
        std::optional<int64_t> returnInteger;
        for (size_t pathIndex = 0; pathIndex < path.blocks.size(); ++pathIndex) {
            for (auto &instruction : *path.blocks[pathIndex]) {
                auto step = location(&instruction);
                auto fail = [&](const char *reason) {
                    supported = false;
                    step["kind"] = "UNKNOWN";
                    step["reason"] = reason;
                };
                if (steps.size() >= 256) {
                    fail("LIFETIME_PATH_STEP_LIMIT");
                    steps.push_back(std::move(step));
                    break;
                }
                if (auto *branch = llvm::dyn_cast<llvm::CondBrInst>(&instruction)) {
                    if (branch->getSuccessor(0) == branch->getSuccessor(1))
                        continue;
                    step["kind"] = "GUARD";
                    step["required"] = branch->getSuccessor(0) == path.blocks.at(pathIndex + 1);
                    auto *compare = llvm::dyn_cast<llvm::ICmpInst>(branch->getCondition());
                    if (compare && compare->getOperand(0)->getType()->isPointerTy() &&
                        (compare->getPredicate() == llvm::CmpInst::ICMP_EQ ||
                         compare->getPredicate() == llvm::CmpInst::ICMP_NE)) {
                        auto left = pointer(compare->getOperand(0), 0),
                             right = pointer(compare->getOperand(1), 0);
                        if (left && right)
                            step["expression"] = llvm::json::Object{
                                {"pointer_compare",
                                 compare->getPredicate() == llvm::CmpInst::ICMP_EQ ? "EQ" : "NE"},
                                {"left", std::move(*left)},
                                {"right", std::move(*right)}};
                        else
                            fail("LIFETIME_POINTER_GUARD_NOT_EXACT");
                    } else if (auto value = scalar(branch->getCondition()))
                        step["expression"] = std::move(*value);
                    else
                        fail("LIFETIME_SCALAR_GUARD_NOT_SUPPORTED");
                    steps.push_back(std::move(step));
                    continue;
                }
                if (auto *ret = llvm::dyn_cast<llvm::ReturnInst>(&instruction)) {
                    auto *value = ret->getReturnValue();
                    if (value) {
                        returnKind = value->getType()->isPointerTy() ? "POINTER" : "SCALAR";
                        returned =
                            value->getType()->isPointerTy() ? pointer(value, 0) : scalar(value);
                        if (auto *constant = llvm::dyn_cast<llvm::ConstantInt>(value))
                            if (constant->getBitWidth() <= 64)
                                returnInteger = constant->getSExtValue();
                    }
                    continue;
                }
                if (llvm::isa<llvm::PHINode>(instruction) ||
                    llvm::isa<llvm::UncondBrInst>(instruction) ||
                    llvm::isa<llvm::DbgInfoIntrinsic>(instruction))
                    continue;
                if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
                    if (heapCacheLookup(*load))
                        continue;
                    auto *storage = llvm::dyn_cast<llvm::GlobalVariable>(
                        load->getPointerOperand()->stripPointerCasts());
                    if (load->isAtomic()) {
                        fail("LIFETIME_ATOMIC_NOT_SUPPORTED");
                        steps.push_back(std::move(step));
                        continue;
                    }
                    if (load->getType()->isPointerTy() && storage &&
                        storage->getValueType()->isPointerTy()) {
                        step["kind"] = "HANDLE_LOAD";
                        handle(step, *storage);
                        steps.push_back(std::move(step));
                        continue;
                    }
                }
                if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
                    auto *storage = llvm::dyn_cast<llvm::GlobalVariable>(
                        store->getPointerOperand()->stripPointerCasts());
                    if (store->isAtomic()) {
                        fail("LIFETIME_ATOMIC_NOT_SUPPORTED");
                        steps.push_back(std::move(step));
                        continue;
                    }
                    if (storage && storage->getValueType()->isPointerTy()) {
                        auto value = pointer(store->getValueOperand(), 0);
                        if (value) {
                            step["kind"] = "HANDLE_STORE";
                            step["value"] = std::move(*value);
                            handle(step, *storage);
                        } else
                            fail("LIFETIME_HANDLE_VALUE_NOT_EXACT");
                        steps.push_back(std::move(step));
                        continue;
                    }
                }
                if (cpuOffset(&instruction).selection != CPUSelection::Unknown)
                    continue;
                auto memory = memoryAccess(instruction);
                if (memory.address) {
                    auto target = pointer(memory.address, 0);
                    if (memory.operation != "read" && memory.operation != "write")
                        fail("LIFETIME_MEMORY_EFFECT_NOT_SUPPORTED");
                    else if (!target)
                        fail("LIFETIME_USE_TARGET_NOT_EXACT");
                    else {
                        auto kind = target->getString("kind");
                        bool pointerRead = memory.operation == "read" && memory.type->isPointerTy();
                        auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction);
                        bool pointerWrite =
                            store && store->getValueOperand()->getType()->isPointerTy();
                        step["kind"] =
                            pointerRead    ? "SLOT_LOAD"
                            : pointerWrite ? "SLOT_STORE"
                            : kind == "STATIC_OBJECT" || kind == "STACK_OBJECT"
                                ? (memory.operation == "read" ? "SCALAR_READ" : "SCALAR_WRITE")
                                : "USE";
                        step["target"] = std::move(*target);
                        step["operation"] = memory.operation;
                        auto bytes =
                            function.getParent()->getDataLayout().getTypeStoreSize(memory.type);
                        if (!bytes.isScalable())
                            step["memory_bytes"] = int64_t(bytes.getFixedValue());

                        if (memory.operation == "read" && memory.type->isIntegerTy() &&
                            memory.type->getIntegerBitWidth() <= 64)
                            step["scalar_width"] = int64_t(memory.type->getIntegerBitWidth());
                        else if (memory.operation == "read" && !pointerRead)
                            fail("LIFETIME_NONSCALAR_READ_NOT_SUPPORTED");
                        if (pointerWrite) {
                            if (auto value = pointer(store->getValueOperand(), 0))
                                step["value"] = std::move(*value);
                            else
                                fail("LIFETIME_HANDLE_VALUE_NOT_EXACT");
                        }
                    }
                    if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction))
                        if (auto range = scalarLoadRange(*load))
                            step["scalar_range"] = llvm::json::Object{
                                {"low_unsigned", std::to_string(range->first)},
                                {"high_unsigned", std::to_string(range->second)}};
                    steps.push_back(std::move(step));
                    continue;
                }
                if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
                    if (call->isInlineAsm() && call->arg_empty() && call->getType()->isVoidTy() &&
                        architectureSync(*call) == ArchitectureSync::Preserve)
                        continue;
                    auto *callee = call->getCalledFunction();
                    if (!callee || !llvm::isa<llvm::CallInst>(call)) {
                        fail("LIFETIME_INDIRECT_OR_ASSEMBLY_CALL");
                        steps.push_back(std::move(step));
                        continue;
                    }
                    auto name = callee->getName();
                    // assume 是已定义执行的路径约束，不能当普通缺失函数，也不能直接忽略。
                    if (callee->getIntrinsicID() == llvm::Intrinsic::assume) {
                        if (call->getNumOperandBundles() != 0)
                            fail("LIFETIME_ASSUME_OPERAND_BUNDLES_UNSUPPORTED");
                        else if (auto condition = scalar(call->getArgOperand(0))) {
                            step["kind"] = "GUARD";
                            step["required"] = true;
                            step["expression"] = std::move(*condition);
                            step["guard_origin"] = "LLVM_ASSUME";
                        } else
                            fail("LIFETIME_ASSUME_CONDITION_UNSUPPORTED");
                        steps.push_back(std::move(step));
                        continue;
                    }
                    if (auto asynchronous = asyncRCU(*call)) {
                        for (auto &field : *asynchronous)
                            step[field.first] = std::move(field.second);
                        if (step.getString("kind") != "UNKNOWN") {
                            auto head =
                                pointer(call->getArgOperand(name == "call_srcu" ? 1 : 0), 0);
                            if (head && head->getString("kind") != "NULL")
                                step["target"] = std::move(*head);
                            else
                                fail("ASYNC_RCU_HEAD_NOT_EXACT");
                        } else
                            supported = false;
                        steps.push_back(std::move(step));
                        continue;
                    }
                    if (auto heap = heapAllocation(*call)) {
                        for (auto &field : *heap)
                            step[field.first] = std::move(field.second);
                        if (step.getString("kind") == "UNKNOWN")
                            supported = false;
                    } else if (callee->isWeakForLinker())
                        fail("LIFETIME_CALL_IDENTITY_NOT_PROVEN");
                    else if (isPerCPUAllocation(*call) && !callee->hasLocalLinkage())
                        step["kind"] = "ALLOCATE";
                    else if ((name == "free_percpu" ||
                              (name == "kfree" && callee->isDeclaration())) &&
                             !callee->hasLocalLinkage() && call->arg_size() == 1) {
                        auto target = pointer(call->getArgOperand(0), 0);
                        if (target) {
                            step["kind"] = "FREE";
                            step["allocation_family"] = name == "kfree" ? "HEAP" : "PERCPU";
                            step["target"] = std::move(*target);
                        } else
                            fail("LIFETIME_FREE_TARGET_NOT_EXACT");
                    } else if (!callee->hasLocalLinkage() && lifetimeControl(*call)) {
                        auto control = lifetimeControl(*call);
                        for (auto &field : *control)
                            step[field.first] = std::move(field.second);
                        if (step.getString("kind") == "SRCU_READ_UNLOCK") {
                            // 保留原始标量引用，展开器负责跨调用映射，后端要求 token 身份一致。
                            if (auto token = scalar(call->getArgOperand(1)))
                                step["expression"] = std::move(*token);
                            else
                                fail("SRCU_UNLOCK_TOKEN_NOT_EXACT");
                        }
                        if (step.getString("kind") == "UNKNOWN")
                            supported = false;
                    } else if (isCurrentPointerAPI(name) || name == "per_cpu_ptr")
                        continue;
                    else if (callee->isIntrinsic() && call->doesNotAccessMemory() &&
                             call->getType()->isIntegerTy() &&
                             call->getType()->getIntegerBitWidth() <= 64) {
                        step["kind"] = "SCALAR_READ";
                        step["scalar_width"] = int64_t(call->getType()->getIntegerBitWidth());
                        step["scalar_origin"] = "PURE_INTRINSIC_ABSTRACTION";
                    } else {
                        step["kind"] = "CALL";
                        step["callee"] = name;
                        step["callee_linkage"] = callee->hasLocalLinkage() ? "local" : "external";
                        step["callee_defined"] = !callee->isDeclaration();
                        llvm::json::Array args;
                        for (auto &arg : call->args()) {
                            auto value = arg->getType()->isPointerTy() ? pointer(arg.get(), 0)
                                                                       : scalar(arg.get());
                            args.push_back(llvm::json::Object{
                                {"type", arg->getType()->isPointerTy() ? "POINTER" : "SCALAR"},
                                {"value", value ? llvm::json::Value(std::move(*value))
                                                : llvm::json::Value(nullptr)}});
                        }
                        step["arguments"] = std::move(args);
                        if (call->getType()->isIntegerTy() &&
                            call->getType()->getIntegerBitWidth() <= 64)
                            step["scalar_width"] = int64_t(call->getType()->getIntegerBitWidth());
                        step["returns_pointer"] = call->getType()->isPointerTy();
                    }
                    steps.push_back(std::move(step));
                    continue;
                }
                if (instruction.mayHaveSideEffects()) {
                    fail("LIFETIME_INSTRUCTION_EFFECT_UNKNOWN");
                    steps.push_back(std::move(step));
                }
            }
        }
        std::string id;
        for (auto *block : path.blocks)
            id += (id.empty() ? "" : ".") + std::to_string(positions.at(&block->front()).first);
        llvm::json::Object result{{"path_id", id},
                                  {"status", supported ? "SUPPORTED" : "UNKNOWN"},
                                  {"steps", std::move(steps)},
                                  {"return_kind", returnKind}};
        if (returned)
            result["return_value"] = std::move(*returned);
        if (returnInteger)
            result["return_integer"] = *returnInteger;
        paths.push_back(std::move(result));
    }
    return llvm::json::Object{{"status", "PATHS"},
                              {"model_version", "FINITE_LIFETIME_PATHS_V2"},
                              {"paths", std::move(paths)}};
}
} // namespace percpu
