// 模块：导出有限来源链与共享槽位观测，静态调用上下文不能替代动态实例证明。
#pragma once

#include <llvm/Support/JSON.h>
#include <llvm/IR/DebugInfoMetadata.h>
#include <llvm/Support/raw_ostream.h>
#include "AddressFacts.h"

namespace percpu {

using FlowPositions = std::map<const llvm::Instruction *, std::pair<unsigned, unsigned>>;

// 坐标只引用同一模块的真实指令；函数内位置不能跨调用实例直接合并。
inline llvm::json::Object flowSite(llvm::Instruction &instruction, const FlowPositions &positions) {
    auto position = positions.at(&instruction);
    llvm::json::Object result{{"function", instruction.getFunction()->getName()},
                              {"function_linkage", instruction.getFunction()->hasLocalLinkage() ? "local" : "external"},
                              {"block_index", int64_t(position.first)},
                              {"instruction_index", int64_t(position.second)}};
    llvm::json::Array locations;
    auto *location = instruction.getDebugLoc().get();
    unsigned depth = 0;
    for (; location && depth < 32; location = location->getInlinedAt(), ++depth) {
        llvm::json::Object item{{"file", location->getFilename()},
                                {"directory", location->getDirectory()},
                                {"line", int64_t(location->getLine())},
                                {"column", int64_t(location->getColumn())},
                                {"inline_depth", int64_t(depth)}};
        if (auto *file = location->getFile()) {
            if (auto checksum = file->getChecksum()) {
                item["source_checksum_kind"] = int64_t(checksum->Kind);
                item["source_checksum"] = checksum->Value;
            }
        }
        locations.push_back(std::move(item));
    }
    result["debug_locations"] = std::move(locations);
    result["inline_chain_truncated"] = location != nullptr;
    return result;
}

// 常量表达式保留 IR；全局变量按符号身份共享，其余值额外绑定静态调用栈。
inline llvm::json::Object flowValue(llvm::Value *value,
                                    const std::vector<llvm::CallBase *> &calls,
                                    const FlowPositions &positions) {
    llvm::json::Object result;
    if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(value)) {
        result["value_kind"] = global->getSection().contains("percpu") ? "RESOURCE" : "GLOBAL";
        result["symbol"] = global->getName();
        result["linkage"] = global->hasLocalLinkage() ? "local" : "external";
        return result;
    }
    if (auto *instruction = llvm::dyn_cast<llvm::Instruction>(value)) {
        result = flowSite(*instruction, positions);
        result["value_kind"] = "INSTRUCTION";
        result["opcode"] = instruction->getOpcodeName();
    } else if (auto *argument = llvm::dyn_cast<llvm::Argument>(value)) {
        result["value_kind"] = "ARGUMENT";
        result["function"] = argument->getParent()->getName();
        result["function_linkage"] = argument->getParent()->hasLocalLinkage() ? "local" : "external";
        result["argument_index"] = int64_t(argument->getArgNo());
    } else {
        result["value_kind"] = "CONSTANT_EXPRESSION";
        std::string text;
        llvm::raw_string_ostream stream(text);
        value->printAsOperand(stream, false);
        result["operand_ir"] = stream.str();
    }
    llvm::json::Array context;
    for (auto *call : calls)
        context.push_back(flowSite(*call, positions));
    result["call_context"] = std::move(context);
    return result;
}

// 非逃逸槽位由 MemorySlots 验证；这里只重复导出固定布局，不额外证明到达关系。
inline llvm::json::Object privateFlowLocation(llvm::LoadInst &load,
                                             const std::vector<llvm::CallBase *> &calls,
                                             const FlowPositions &positions) {
    const auto &layout = load.getModule()->getDataLayout();
    auto *pointer = load.getPointerOperand();
    llvm::APInt offset(64, 0);
    while (true) {
        if (auto *root = llvm::dyn_cast<llvm::AllocaInst>(pointer))
            return llvm::json::Object{{"root", flowValue(root, calls, positions)},
                                      {"byte_offset", offset.getSExtValue()},
                                      {"width_bytes", int64_t(layout.getTypeStoreSize(load.getType()).getFixedValue())}};
        if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(pointer)) {
            llvm::APInt delta(layout.getIndexSizeInBits(gep->getPointerAddressSpace()), 0);
            if (!gep->accumulateConstantOffset(layout, delta))
                return llvm::json::Object{};
            offset += delta.sextOrTrunc(64);
            pointer = gep->getPointerOperand();
        } else if (auto *cast = llvm::dyn_cast<llvm::BitCastOperator>(pointer)) {
            pointer = cast->getOperand(0);
        } else {
            return llvm::json::Object{};
        }
    }
}

// 每条来源边保存值两端及见证指令，不把 MAY 到达描述成已验证执行路径。
inline llvm::json::Array resourceFlow(const AddressFact &fact, const FlowPositions &positions) {
    llvm::json::Array result;
    for (const auto &step : fact.flowSteps) {
        llvm::json::Object item{{"relation", step.relation},
                                {"source", flowValue(step.source, step.sourceCalls, positions)},
                                {"target", flowValue(step.target, step.targetCalls, positions)}};
        if (step.relation == "PRIVATE_SLOT_REACHING_VALUE")
            item["private_slot"] = privateFlowLocation(*llvm::cast<llvm::LoadInst>(step.target),
                                                        step.targetCalls, positions);
        if (step.site) {
            item["site"] = flowSite(*step.site, positions);
            std::string text;
            llvm::raw_string_ostream stream(text);
            step.site->print(stream);
            item["instruction_ir"] = stream.str();
        }
        result.push_back(std::move(item));
    }
    return result;
}


} // namespace percpu
