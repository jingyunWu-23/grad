// 模块：导出任务内摘要所需的局部指针传递与调用接口，控制可达性仍需独立验证。
#pragma once

#include <functional>
#include "ResourceFlow.h"
#include "MemoryAccess.h"
#include "HeapAllocation.h"
#include "BoundedCFG.h"
#include "ScalarExpression.h"
#include "ArchitectureSync.h"
#include "SeqcountRegions.h"

namespace percpu {

// 摘要只描述有限指针来源，不把普通 CFG 的可能来源当作对象或同步证明。
inline llvm::json::Object functionPointerFlow(llvm::Function &function,
                                               ProvenanceCache &cache,
                                               const FlowPositions &positions) {
    const auto &layout = function.getParent()->getDataLayout();
    llvm::json::Array parameters, values, transfers, calls, returns, accesses, gaps;
    std::set<llvm::Value *> described;
    std::function<void(llvm::Value *)> describe;
    auto transfer = [&](llvm::Value *source, llvm::Value *target, llvm::StringRef relation,
                        std::optional<int64_t> offset, llvm::Instruction *site) {
        describe(source);
        describe(target);
        llvm::json::Object item{{"source", flowValue(source, {}, positions)},
                                {"target", flowValue(target, {}, positions)},
                                {"relation", relation},
                                {"offset_status", offset ? "KNOWN" : "UNKNOWN"}};
        if (offset)
            item["byte_offset"] = *offset;
        if (site)
            item["site"] = flowSite(*site, positions);
        transfers.push_back(std::move(item));
    };
    describe = [&](llvm::Value *value) {
        if (!described.insert(value).second)
            return;
        values.push_back(flowValue(value, {}, positions));
        if (auto *expression = llvm::dyn_cast<llvm::ConstantExpr>(value)) {
            if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(expression)) {
                llvm::APInt offset(layout.getIndexSizeInBits(gep->getPointerAddressSpace()), 0);
                bool known = gep->accumulateConstantOffset(layout, offset);
                transfer(gep->getPointerOperand(), value, "CONSTANT_FIELD_ADDRESS",
                         known ? std::optional<int64_t>(offset.getSExtValue()) : std::nullopt, nullptr);
            } else if (expression->isCast()) {
                transfer(expression->getOperand(0), value, "CONSTANT_ADDRESS_CAST", std::nullopt, nullptr);
            }
        }
    };
    for (auto &argument : function.args()) {
        if (argument.getType()->isPointerTy()) {
            describe(&argument);
            parameters.push_back(flowValue(&argument, {}, positions));
        }
    }
    for (auto &block : function) {
        for (auto &instruction : block) {
            if (instruction.getType()->isPointerTy())
                describe(&instruction);
            auto memory = memoryAccess(instruction);
            if (memory.address) {
                describe(memory.address);
                llvm::json::Object access{{"site", flowSite(instruction, positions)},
                                          {"pointer", flowValue(memory.address, {}, positions)},
                                          {"operation", memory.operation},
                                          {"gs_relative", memory.gsRelative}};
                auto width = layout.getTypeStoreSize(memory.type);
                if (!width.isScalable())
                    access["access_bytes"] = int64_t(width.getFixedValue());
                if (memory.storedValue) {
                    access["pointer_store"] = memory.storedValue->getType()->isPointerTy();
                    describe(memory.storedValue);
                    access["stored_value"] = flowValue(memory.storedValue, {}, positions);
                }
                if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
                    access["atomic"] = load->isAtomic();
                    access["volatile"] = load->isVolatile();
                } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
                    access["atomic"] = store->isAtomic();
                    access["volatile"] = store->isVolatile();
                } else {
                    access["atomic"] = instruction.isAtomic();
                }
                if (memory.type->isIntegerTy() && memory.type->getIntegerBitWidth() <= 64)
                    access["scalar_width"] = int64_t(memory.type->getIntegerBitWidth());
                if (memory.storedValue && memory.storedValue->getType()->isIntegerTy())
                    if (auto expression = scalarExpression(memory.storedValue))
                        access["stored_expression"] = std::move(*expression);
                accesses.push_back(std::move(access));
            }
            if (auto *gep = llvm::dyn_cast<llvm::GetElementPtrInst>(&instruction)) {
                llvm::APInt offset(layout.getIndexSizeInBits(gep->getPointerAddressSpace()), 0);
                bool known = gep->accumulateConstantOffset(layout, offset);
                transfer(gep->getPointerOperand(), gep, "FIELD_ADDRESS",
                         known ? std::optional<int64_t>(offset.getSExtValue()) : std::nullopt, gep);
            } else if (auto *cast = llvm::dyn_cast<llvm::CastInst>(&instruction)) {
                if (cast->getType()->isPointerTy() || cast->getOperand(0)->getType()->isPointerTy())
                    transfer(cast->getOperand(0), cast, "ADDRESS_CAST",
                             cast->getOpcode() == llvm::Instruction::BitCast ? std::optional<int64_t>(0) : std::nullopt,
                             cast);
            } else if (auto *phi = llvm::dyn_cast<llvm::PHINode>(&instruction)) {
                if (phi->getType()->isPointerTy())
                    for (auto &incoming : phi->incoming_values())
                        transfer(incoming.get(), phi, "PHI_ALTERNATIVE", 0, phi);
            } else if (auto *select = llvm::dyn_cast<llvm::SelectInst>(&instruction)) {
                if (select->getType()->isPointerTy())
                    for (auto *operand : {select->getTrueValue(), select->getFalseValue()})
                        transfer(operand, select, "SELECT_ALTERNATIVE", 0, select);
            } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
                if (load->getType()->isPointerTy()) {
                    const auto &targets = cache.storedPointers(*load);
                    for (auto *stored : targets.values)
                        transfer(stored, load, "PRIVATE_SLOT_REACHING_VALUE", 0, load);
                    if (!targets.supported || targets.mayBeUninitialized)
                        gaps.push_back(llvm::json::Object{{"reason", "POINTER_LOAD_REACHING_VALUE_UNKNOWN"},
                                                          {"site", flowSite(*load, positions)}});
                }
            }
            if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
                auto *callee = call->getCalledFunction();
                if (!callee || call->isInlineAsm()) {
                    gaps.push_back(llvm::json::Object{{"reason", "CALL_TARGET_OR_ASM_EFFECT_UNKNOWN"},
                                                      {"site", flowSite(*call, positions)}});
                    continue;
                }
                auto name = callee->getName();
                bool acquisition = isCurrentPointerAPI(name) || name == "per_cpu_ptr";
                if (acquisition && call->getType()->isPointerTy() && call->arg_size())
                    transfer(call->getArgOperand(0), call, "CPU_POINTER_ACQUISITION", 0, call);
                llvm::json::Object item{{"site", flowSite(*call, positions)},
                                        {"callee", name},
                                        {"callee_linkage", callee->hasLocalLinkage() ? "local" : "external"},
                                        {"callee_defined", !callee->isDeclaration()},
                                        {"kernel_api_identity", !callee->hasLocalLinkage() && !callee->isWeakForLinker()},
                                        {"acquisition_api", acquisition},
                                        {"percpu_allocation", isPerCPUAllocation(*call)},
                                        {"percpu_free", name == "free_percpu" && call->arg_size() == 1 &&
                                                        call->getType()->isVoidTy() && !callee->hasLocalLinkage()}};
                llvm::json::Array arguments;
                for (unsigned index = 0; index < call->arg_size(); ++index) {
                    auto *argument = call->getArgOperand(index);
                    if (argument->getType()->isPointerTy()) {
                        describe(argument);
                        arguments.push_back(llvm::json::Object{{"index", int64_t(index)},
                                                               {"value", flowValue(argument, {}, positions)}});
                    }
                }
                item["arguments"] = std::move(arguments);
                llvm::json::Array scalars;
                for (unsigned index = 0; index < call->arg_size(); ++index)
                    if (call->getArgOperand(index)->getType()->isIntegerTy())
                        if (auto expression = scalarExpression(call->getArgOperand(index)))
                            scalars.push_back(llvm::json::Object{{"index", int64_t(index)},
                                                               {"expression", std::move(*expression)}});
                item["scalar_arguments"] = std::move(scalars);
                if (call->getType()->isPointerTy())
                    item["result"] = flowValue(call, {}, positions);
                calls.push_back(std::move(item));
            }
            if (auto *returned = llvm::dyn_cast<llvm::ReturnInst>(&instruction)) {
                if (auto *value = returned->getReturnValue()) {
                    if (value->getType()->isPointerTy()) {
                        describe(value);
                        returns.push_back(llvm::json::Object{{"site", flowSite(*returned, positions)},
                                                             {"value", flowValue(value, {}, positions)}});
                    }
                }
            }
        }
    }
    // 指令顺序来自完整有界 CFG 路径，循环或截断时不输出安全子集。
    auto bounded = boundedPaths(function);
    llvm::json::Array executionPaths;
    if (!bounded.reason) {
        unsigned pathIndex = 0;
        for (const auto &path : bounded.paths) {
            llvm::json::Array steps;
            auto phis = pathPHIs(path.blocks);
            for (size_t blockIndex = 0; blockIndex < path.blocks.size(); ++blockIndex) {
                for (auto &instruction : *path.blocks[blockIndex]) {
                    llvm::json::Object step{{"site", flowSite(instruction, positions)},
                                            {"opcode", instruction.getOpcodeName()}};
                    if (instruction.getType()->isPointerTy())
                        step["result"] = flowValue(&instruction, {}, positions);
                    if (auto *phi = llvm::dyn_cast<llvm::PHINode>(&instruction))
                        if (phi->getType()->isPointerTy() && phis.count(phi))
                            step["phi_source"] = flowValue(phis.at(phi), {}, positions);
                    if (auto *branch = llvm::dyn_cast<llvm::CondBrInst>(&instruction);
                        branch && branch->getSuccessor(0) != branch->getSuccessor(1)) {
                        auto expression = scalarExpression(branch->getCondition(), 0, nullptr, &phis);
                        if (expression)
                            step["guard"] = std::move(*expression);
                        step["guard_required"] = blockIndex + 1 < path.blocks.size() &&
                                                  branch->getSuccessor(0) == path.blocks[blockIndex + 1];
                    }
                    if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction))
                        if (call->isInlineAsm() && architectureSync(*call) == ArchitectureSync::Preserve)
                            step["preserves_execution_state"] = true;
                    steps.push_back(std::move(step));
                }
            }
            executionPaths.push_back(llvm::json::Object{{"path_index", int64_t(pathIndex++)},
                                                        {"steps", std::move(steps)}});
        }
    }
    return llvm::json::Object{{"model", "FINITE_POINTER_INTERFACE_V1"},
                              {"protocol_regions", seqcountRegions(function, positions)},
                              {"execution_paths", std::move(executionPaths)},
                              {"execution_path_status", bounded.reason ? bounded.reason : "COMPLETE_BOUNDED_ACYCLIC_CFG"},
                              {"parameters", std::move(parameters)}, {"values", std::move(values)},
                              {"transfers", std::move(transfers)}, {"calls", std::move(calls)},
                              {"returns", std::move(returns)}, {"accesses", std::move(accesses)},
                              {"gaps", std::move(gaps)}};
}

} // namespace percpu
