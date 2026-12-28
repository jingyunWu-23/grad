// 模块：恢复 per-CPU 地址的资源、常量位移及获取来源；别名冲突保留不确定性。
#pragma once

#include <llvm/IR/DataLayout.h>
#include <llvm/IR/GlobalVariable.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Operator.h>
#include <set>
#include <map>
#include <llvm/IR/Constants.h>
#include <vector>
#include "MemorySlots.h"
#include "ProvenanceCache.h"
#include "CPUSelector.h"
#include "PerCPUAPI.h"
#include "PointerStorage.h"

namespace percpu {

// 来源链仅供证据导出；调用栈属于静态调用实例，不是运行时对象身份。
struct AddressFlowStep {
    llvm::StringRef relation;
    llvm::Value *source;
    llvm::Value *target;
    llvm::Instruction *site;
    std::vector<llvm::CallBase *> sourceCalls;
    std::vector<llvm::CallBase *> targetCalls;
};

struct AddressFact {
    llvm::GlobalVariable *resource;
    bool offsetKnown;
    int64_t byteOffset;
    llvm::Instruction *acquire = nullptr;
    CPUSelection cpuSelection = CPUSelection::Unknown;
    llvm::Value *cpu = nullptr;
    llvm::Argument *parameter = nullptr;
    llvm::CallBase *allocation = nullptr;
    bool cpuOffsetConflict = false;
    // 从获取所在函数向外排列的返回调用链，仅记录来源实际经过的调用点。
    std::vector<llvm::CallBase *> acquisitionReturns;
    llvm::GlobalVariable *handleStorage = nullptr;
    llvm::LoadInst *handleLoad = nullptr;
    // 宏展开先读取 CPU 偏移再物化地址，旧 CPU 身份从读取时开始。
    llvm::Instruction *cpuSelectionRead = nullptr;
    std::vector<AddressFlowStep> flowSteps;
    llvm::GlobalVariable *flowSlotStorage = nullptr;
    int64_t flowSlotOffset = 0;
    llvm::LoadInst *flowSlotLoad = nullptr;
    std::vector<llvm::CallBase *> flowSlotCalls;
};

inline void invalidateCPUOffset(AddressFact &fact) {
    fact.cpuOffsetConflict = true;
    fact.offsetKnown = false;
    fact.cpuSelection = CPUSelection::Unknown;
    fact.cpu = nullptr;
}

inline void applyCPUAcquisition(AddressFact &fact, llvm::Instruction *site, CPUSelection selection,
                                llvm::Value *cpu) {
    if (fact.acquire || fact.cpuOffsetConflict) {
        invalidateCPUOffset(fact);
    } else {
        fact.acquire = site;
        fact.cpuSelection = selection;
        fact.cpu = cpu;
    }
}

inline AddressFact memoryLocation(AddressFact fact, bool gsRelative) {
    if (gsRelative) {
        if (fact.acquire || fact.cpuOffsetConflict) {
            // 已经物化的实例地址不能再次叠加 GS CPU 基址。
            invalidateCPUOffset(fact);
        } else {
            fact.cpuSelection = CPUSelection::CurrentAccess;
            fact.cpu = nullptr;
        }
    }
    return fact;
}

inline llvm::Value *bindCPUOperand(llvm::Value *value,
                                   const std::map<llvm::Argument *, llvm::Value *> &bindings,
                                   std::set<llvm::Value *> &active) {
    if (!value || !active.insert(value).second) {
        return nullptr;
    }
    llvm::Value *result = value;
    if (auto *argument = llvm::dyn_cast<llvm::Argument>(value)) {
        auto found = bindings.find(argument);
        if (found != bindings.end() && found->second != value) {
            result = bindCPUOperand(found->second, bindings, active);
        }
    } else if (auto *cast = llvm::dyn_cast<llvm::CastInst>(value)) {
        if (cast->getSrcTy()->isIntegerTy() && cast->getDestTy()->isIntegerTy()) {
            auto *operand = bindCPUOperand(cast->getOperand(0), bindings, active);
            if (auto *constant = llvm::dyn_cast_or_null<llvm::ConstantInt>(operand)) {
                result =
                    llvm::ConstantExpr::getCast(cast->getOpcode(), constant, cast->getDestTy());
            } else if (operand != cast->getOperand(0)) {
                result = nullptr;
            }
        }
    }
    active.erase(value);
    return result;
}

inline llvm::Value *bindCPUOperand(llvm::Value *value,
                                   const std::map<llvm::Argument *, llvm::Value *> &bindings) {
    std::set<llvm::Value *> active;
    return bindCPUOperand(value, bindings, active);
}

// 按来源分别保存偏移，避免 PHI 合并后把不同字段误作同一地址。
class AddressAnalysis {
  public:
    explicit AddressAnalysis(const llvm::DataLayout &layout, ProvenanceCache *shared = nullptr,
                             bool exportFlow = false)
        : exportFlow(exportFlow), layout(layout), cache(shared ? *shared : localCache) {
    }

    std::vector<AddressFact> trace(llvm::Value *value) {
        incomplete = false;
        alternatives = false;
        remainingNodes = 4096;
        std::set<llvm::Value *> active;
        return trace(value, active);
    }

    std::vector<AddressFact> traceParameters(llvm::Value *value) {
        captureParameters = true;
        auto facts = trace(value);
        captureParameters = false;
        std::vector<AddressFact> parameters;
        for (auto &fact : facts) {
            if (fact.parameter) {
                parameters.push_back(fact);
            }
        }
        return parameters;
    }

    std::vector<AddressFact> traceAllocations(llvm::Value *value) {
        captureAllocations = true;
        auto facts = trace(value);
        captureAllocations = false;
        std::vector<AddressFact> allocations;
        for (auto &fact : facts) {
            if (fact.allocation) {
                allocations.push_back(fact);
            }
        }
        return allocations;
    }

    std::vector<AddressFact> traceHandles(llvm::Value *value) {
        captureHandles = true;
        auto facts = trace(value);
        captureHandles = false;
        std::vector<AddressFact> handles;
        for (auto &fact : facts) {
            if (fact.handleStorage) {
                handles.push_back(fact);
            }
        }
        return handles;
    }

    // 共享槽位只提供未知到达值的符号来源，不与静态 Per-CPU 来源混淆。
    std::vector<AddressFact> traceSharedSlots(llvm::Value *value) {
        captureSlotFlows = true;
        auto facts = trace(value);
        captureSlotFlows = false;
        std::vector<AddressFact> slots;
        for (auto &fact : facts)
            if (fact.flowSlotStorage)
                slots.push_back(std::move(fact));
        return slots;
    }

    bool isIncomplete() const {
        return incomplete;
    }
    bool hasAlternatives() const {
        return alternatives;
    }

  private:
    bool exportFlow = false;
    bool incomplete = false;
    bool captureParameters = false;
    bool captureAllocations = false;
    bool captureHandles = false;
    bool captureSlotFlows = false;
    bool alternatives = false;
    unsigned remainingNodes = 4096;
    const llvm::DataLayout &layout;
    ProvenanceCache localCache;
    ProvenanceCache &cache;
    std::map<llvm::Argument *, llvm::Value *> bindings;
    std::vector<llvm::CallBase *> flowCalls;
    std::map<llvm::Argument *, std::vector<llvm::CallBase *>> bindingCalls;

    // 只在显式导出时追加证据；不改变来源求解、CPU 语义与缓存结果。
    void flow(std::vector<AddressFact> &facts, llvm::StringRef relation,
              llvm::Value *source, llvm::Value *target, llvm::Instruction *site,
              const std::vector<llvm::CallBase *> &sourceCalls,
              const std::vector<llvm::CallBase *> &targetCalls) {
        if (exportFlow)
            for (auto &fact : facts)
                fact.flowSteps.push_back({relation, source, target, site, sourceCalls, targetCalls});
    }

    std::vector<AddressFact> trace(llvm::Value *value, std::set<llvm::Value *> &active) {
        // SSA 共享子表达式可能反复展开；预算耗尽必须标记来源不完整。
        if (!remainingNodes || active.size() >= 128) {
            incomplete = true;
            return {};
        }
        --remainingNodes;
        if (!active.insert(value).second) {
            incomplete = true;
            return {};
        }
        std::vector<AddressFact> facts;
        if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(value)) {
            if (global->getSection().contains("percpu")) {
                facts.push_back({global, true, 0});
            }
        } else if (auto *argument = llvm::dyn_cast<llvm::Argument>(value)) {
            auto found = bindings.find(argument);
            if (found != bindings.end()) {
                auto calleeCalls = flowCalls;
                if (exportFlow)
                    flowCalls = bindingCalls[argument];
                facts = trace(found->second, active);
                flow(facts, "ACTUAL_TO_FORMAL", found->second, argument,
                     calleeCalls.empty() ? nullptr : calleeCalls.back(), flowCalls, calleeCalls);
                flowCalls = std::move(calleeCalls);
            } else if (captureParameters) {
                facts.push_back(
                    {nullptr, true, 0, nullptr, CPUSelection::Unknown, nullptr, argument});
            } else {
                incomplete = true;
            }
        } else if (auto *call = llvm::dyn_cast<llvm::CallBase>(value)) {
            auto *callee = call->getCalledFunction();
            auto name = callee ? callee->getName() : llvm::StringRef();
            bool currentAPI = isCurrentPointerAPI(name);
            if (captureAllocations && isPerCPUAllocation(*call)) {
                facts.push_back(
                    {nullptr, true, 0, nullptr, CPUSelection::Unknown, nullptr, nullptr, call});
            } else if (callee && call->getType()->isPointerTy() &&
                       ((currentAPI && call->arg_size() == 1) ||
                        (name == "per_cpu_ptr" && call->arg_size() == 2))) {
                facts = trace(call->getArgOperand(0), active);
                flow(facts, "CPU_POINTER_ACQUISITION", call->getArgOperand(0), call, call,
                     flowCalls, flowCalls);
                for (auto &fact : facts) {
                    applyCPUAcquisition(
                        fact, call, currentAPI ? CPUSelection::Current : CPUSelection::Explicit,
                        currentAPI ? nullptr : bindCPUOperand(call->getArgOperand(1), bindings));
                    incomplete |= fact.cpuOffsetConflict;
                }
            } else if (!callee || callee->isDeclaration() || callee->isVarArg()) {
                incomplete = true;
            } else {
                // 每个调用点独立绑定形参，不把两个调用的实参混在一起。
                auto previous = bindings;
                auto previousCalls = bindingCalls;
                auto callerCalls = flowCalls;
                for (auto &argument : callee->args()) {
                    bindings[&argument] = call->getArgOperand(argument.getArgNo());
                    if (exportFlow)
                        bindingCalls[&argument] = callerCalls;
                }
                if (exportFlow)
                    flowCalls.push_back(call);
                const auto &returnedValues = cache.returned(*callee);
                alternatives |= returnedValues.size() > 1;
                for (auto *returned : returnedValues) {
                    auto branch = trace(returned, active);
                    flow(branch, "RETURN_TO_CALL", returned, call, call, flowCalls, callerCalls);
                    for (auto &fact : branch) {
                        auto *origin = fact.acquisitionReturns.empty()
                                           ? fact.acquire
                                           : fact.acquisitionReturns.back();
                        if (origin && origin->getFunction() == callee) {
                            fact.acquisitionReturns.push_back(call);
                        }
                    }
                    facts.insert(facts.end(), branch.begin(), branch.end());
                }
                bindings = std::move(previous);
                bindingCalls = std::move(previousCalls);
                flowCalls = std::move(callerCalls);
            }
        } else if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(value)) {
            facts = trace(gep->getPointerOperand(), active);
            flow(facts, "FIELD_ADDRESS", gep->getPointerOperand(), value,
                 llvm::dyn_cast<llvm::Instruction>(value), flowCalls, flowCalls);
            llvm::APInt offset(layout.getIndexSizeInBits(gep->getPointerAddressSpace()), 0);
            bool known = gep->accumulateConstantOffset(layout, offset);
            for (auto &fact : facts) {
                fact.offsetKnown &= known;
                if (fact.offsetKnown) {
                    // APInt 按目标地址宽度处理偏移相加，避免宿主整数溢出。
                    llvm::APInt total(offset.getBitWidth(), fact.byteOffset, true);
                    fact.byteOffset = (total + offset).getSExtValue();
                }
            }
        } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(value)) {
            auto *storage = llvm::dyn_cast<llvm::GlobalVariable>(
                load->getPointerOperand()->stripPointerCasts());
            if (captureHandles && load->getType()->isPointerTy() && storage &&
                storage->getValueType()->isPointerTy() &&
                !storage->getSection().contains("percpu")) {
                // 仅保存“从哪个句柄读取”，绝不把存储单元身份当成动态对象身份。
                AddressFact handle{nullptr, true, 0};
                handle.handleStorage = storage;
                handle.handleLoad = load;
                facts.push_back(std::move(handle));
                active.erase(value);
                return facts;
            }
            if (captureSlotFlows && load->getType()->isPointerTy()) {
                if (auto slot = sharedFlowSlot(load->getPointerOperand(), layout)) {
                    AddressFact fact{nullptr, true, 0};
                    fact.flowSlotStorage = slot->storage;
                    fact.flowSlotOffset = slot->offset;
                    fact.flowSlotLoad = load;
                    fact.flowSlotCalls = flowCalls;
                    facts.push_back(std::move(fact));
                    incomplete = true;
                    active.erase(value);
                    return facts;
                }
            }
            const auto &targets = cache.storedPointers(*load);
            incomplete |= !targets.supported || targets.mayBeUninitialized;
            alternatives |= targets.values.size() > 1 || targets.mayBeUninitialized;
            for (auto *stored : targets.values) {
                auto branch = trace(stored, active);
                flow(branch, "PRIVATE_SLOT_REACHING_VALUE", stored, load, load,
                     flowCalls, flowCalls);
                facts.insert(facts.end(), branch.begin(), branch.end());
            }
        } else if (auto *phi = llvm::dyn_cast<llvm::PHINode>(value)) {
            alternatives = true;
            for (auto &incoming : phi->incoming_values()) {
                auto branch = trace(incoming.get(), active);
                flow(branch, "PHI_ALTERNATIVE", incoming.get(), phi, phi, flowCalls, flowCalls);
                facts.insert(facts.end(), branch.begin(), branch.end());
            }
        } else if (auto *select = llvm::dyn_cast<llvm::SelectInst>(value)) {
            alternatives = true;
            for (auto *operand : {select->getTrueValue(), select->getFalseValue()}) {
                auto branch = trace(operand, active);
                flow(branch, "SELECT_ALTERNATIVE", operand, select, select, flowCalls, flowCalls);
                facts.insert(facts.end(), branch.begin(), branch.end());
            }
        } else if (auto *op = llvm::dyn_cast<llvm::Operator>(value)) {
            // 整数转换/算术只保留来源，不能证明地址保持时不继承精确偏移。
            unsigned code = op->getOpcode();
            if (code == llvm::Instruction::Add) {
                for (unsigned side = 0; side != 2; ++side) {
                    auto offset = cpuOffset(op->getOperand(side));
                    if (offset.selection == CPUSelection::Unknown) {
                        continue;
                    }
                    facts = trace(op->getOperand(1 - side), active);
                    flow(facts, "CPU_ADDRESS_ARITHMETIC", op->getOperand(1 - side), value,
                         llvm::dyn_cast<llvm::Instruction>(value), flowCalls, flowCalls);
                    for (auto &fact : facts) {
                        applyCPUAcquisition(fact, llvm::dyn_cast<llvm::Instruction>(value),
                                            offset.selection, bindCPUOperand(offset.cpu, bindings));
                        fact.cpuSelectionRead = llvm::dyn_cast<llvm::Instruction>(op->getOperand(side));
                        incomplete |= fact.cpuOffsetConflict;
                    }
                    active.erase(value);
                    return facts;
                }
            }
            if (code == llvm::Instruction::BitCast || code == llvm::Instruction::AddrSpaceCast ||
                code == llvm::Instruction::PtrToInt || code == llvm::Instruction::IntToPtr ||
                llvm::Instruction::isBinaryOp(code)) {
                for (auto &operand : op->operands()) {
                    auto branch = trace(operand.get(), active);
                    flow(branch, "ADDRESS_CONVERSION", operand.get(), value,
                         llvm::dyn_cast<llvm::Instruction>(value), flowCalls, flowCalls);
                    for (auto &fact : branch) {
                        bool pointerRoundtrip =
                            (code == llvm::Instruction::PtrToInt ||
                             code == llvm::Instruction::IntToPtr) &&
                            ((op->getType()->isIntegerTy(layout.getPointerSizeInBits(0))) ||
                             (op->getOperand(0)->getType()->isIntegerTy(
                                 layout.getPointerSizeInBits(0))));
                        if (code != llvm::Instruction::BitCast && !pointerRoundtrip) {
                            fact.offsetKnown = false;
                        }
                    }
                    facts.insert(facts.end(), branch.begin(), branch.end());
                }
            }
        }
        // 未解析的槽位不继承其地址来源；复杂 MemoryState 后续按 CFG 求解。
        active.erase(value);
        return facts;
    }
};

} // namespace percpu
