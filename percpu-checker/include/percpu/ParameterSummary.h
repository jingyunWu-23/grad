// 模块：总结实参派生访问和调用传播，按函数模块隔离参数来源。
#pragma once

#include <llvm/IR/DataLayout.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Operator.h>
#include <map>
#include <vector>
#include "MemoryAccess.h"
#include "AddressFacts.h"

namespace percpu {

struct ParameterAccess {
    AddressFact address;
    llvm::StringRef operation;
    llvm::Instruction *site;
    llvm::Type *accessType;
    llvm::Value *storedValue;
    bool partial;
    bool alternatives;
    bool gsRelative;
};

// 复用地址/局部槽位求解参数来源；访问仍为 MAY_EXECUTE，不用于无条件写或强更新。
class ParameterSummaries {
  public:
    explicit ParameterSummaries(const llvm::DataLayout &layout, ProvenanceCache *shared = nullptr,
                                bool exportFlow = false)
        : layout(layout), shared(shared), exportFlow(exportFlow) {
    }

    const std::vector<ParameterAccess> &get(llvm::Function &function) {
        auto found = cache.find(&function);
        if (found != cache.end()) {
            return found->second;
        }
        auto &accesses = cache[&function];
        for (auto &block : function) {
            for (auto &instruction : block) {
                auto memory = memoryAccess(instruction);
                auto *pointer = memory.address;
                auto operation = memory.operation;
                if (!pointer) {
                    continue;
                }
                AddressAnalysis analysis(layout, shared, exportFlow);
                auto origins = analysis.traceParameters(pointer);
                for (const auto &origin : origins) {
                    accesses.push_back({origin, operation, &instruction, memory.type,
                                        memory.storedValue, analysis.isIncomplete(),
                                        analysis.hasAlternatives(), memory.gsRelative});
                }
            }
        }
        return accesses;
    }

    AddressFact instantiate(const ParameterAccess &effect, llvm::CallBase &call,
                            AddressFact actual) const {
        actual.offsetKnown &= effect.address.offsetKnown;
        if (actual.offsetKnown) {
            llvm::APInt offset(64, actual.byteOffset, true);
            actual.byteOffset =
                (offset + llvm::APInt(64, effect.address.byteOffset, true)).getSExtValue();
        }
        if (effect.address.acquire) {
            std::map<llvm::Argument *, llvm::Value *> bindings;
            for (auto &argument : call.getCalledFunction()->args()) {
                bindings[&argument] = call.getArgOperand(argument.getArgNo());
            }
            actual.cpuSelectionRead = effect.address.cpuSelectionRead;
            applyCPUAcquisition(actual, effect.address.acquire, effect.address.cpuSelection,
                                bindCPUOperand(effect.address.cpu, bindings));
        }
        if (effect.address.cpuOffsetConflict) {
            invalidateCPUOffset(actual);
        }
        return memoryLocation(actual, effect.gsRelative);
    }

  private:
    const llvm::DataLayout &layout;
    ProvenanceCache *shared;
    bool exportFlow;
    std::map<llvm::Function *, std::vector<ParameterAccess>> cache;
};

} // namespace percpu
