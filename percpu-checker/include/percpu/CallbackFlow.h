// 模块：导出普通 LLVM CFG 的调用、读写与必要地址信息，不证明运行时对象相等。
#pragma once

#include "ObjectCallbacks.h"
#include "ControlConditions.h"

namespace percpu {

// 函数常量与对象 SSA 分开编码；局部 SSA 身份仅在一次调用帧中有效。
inline llvm::json::Object callbackValue(llvm::Value *value) {
    value = value->stripPointerCasts();
    if (auto *function = llvm::dyn_cast<llvm::Function>(value))
        return llvm::json::Object{{"kind", "FUNCTION"},
                                  {"name", function->getName()},
                                  {"local", function->hasLocalLinkage()}};
    if (llvm::isa<llvm::PoisonValue>(value))
        return llvm::json::Object{{"kind", "POISON"}};
    if (llvm::isa<llvm::UndefValue>(value))
        return llvm::json::Object{{"kind", "UNDEF"}};
    if (llvm::isa<llvm::ConstantPointerNull>(value))
        return llvm::json::Object{{"kind", "NULL"}};
    return callbackObject(value);
}

// 条件读取保持 SSA 快照；非纯参数整数条件不复用另一时刻的内存值。
inline llvm::json::Object callbackCondition(llvm::Value *value) {
    if (auto *compare = llvm::dyn_cast<llvm::ICmpInst>(value)) {
        if (compare->getOperand(0)->getType()->isPointerTy() &&
            (compare->getPredicate() == llvm::CmpInst::ICMP_EQ ||
             compare->getPredicate() == llvm::CmpInst::ICMP_NE))
            return llvm::json::Object{{"kind", "POINTER_COMPARE"},
                                      {"equal", compare->getPredicate() == llvm::CmpInst::ICMP_EQ},
                                      {"left", callbackValue(compare->getOperand(0))},
                                      {"right", callbackValue(compare->getOperand(1))}};
    }
    auto expression = parameterOnlyInteger(value) ? scalarExpression(value) : std::nullopt;
    if (expression)
        return llvm::json::Object{{"kind", "SCALAR"}, {"expression", std::move(*expression)}};
    return llvm::json::Object{{"kind", "UNKNOWN"}};
}

// 原始常量地址只作独立证据，不绕过带类型槽位的边界和别名检查。
inline llvm::json::Object callbackRawAddress(llvm::Value *address,
                                             const llvm::DataLayout &layout) {
    llvm::APInt offset(layout.getIndexTypeSizeInBits(address->getType()), 0);
    auto *base = address->stripAndAccumulateConstantOffsets(layout, offset, true);
    return llvm::json::Object{{"base", callbackObject(base)},
                              {"byte_offset", offset.getSExtValue()},
                              {"scope", "RAW_CONSTANT_ADDRESS_NOT_TYPED_OBJECT_IDENTITY"}};
}

// 未解释的 poison 标志不得被诊断表达式静默抹掉；PHI/调用快照另行核对。
inline bool callbackIntegerFlagsSafe(
    llvm::Value *value,
    const std::map<llvm::Value *, std::pair<unsigned, unsigned>> &references) {
    llvm::SmallVector<llvm::Value *, 16> pending{value};
    std::set<llvm::Value *> visited;
    unsigned budget = 128;
    while (!pending.empty() && budget--) {
        auto *current = pending.pop_back_val();
        if (!visited.insert(current).second || references.count(current))
            continue;
        if (llvm::isa<llvm::PoisonValue>(current) || llvm::isa<llvm::UndefValue>(current))
            return false;
        if (auto *instruction = llvm::dyn_cast<llvm::Instruction>(current)) {
            if (instruction->hasPoisonGeneratingFlags())
                return false;
            if (llvm::isa<llvm::LoadInst>(instruction))
                continue;
            for (auto &operand : instruction->operands())
                if (operand->getType()->isIntegerTy())
                    pending.push_back(operand.get());
        }
    }
    return pending.empty();
}

// 状态位域的常量移位仅导出诊断树，不扩大通用 SMT 表达式的接受范围。
inline std::optional<llvm::json::Object> callbackIntegerExpression(
    llvm::Value *value,
    const std::map<llvm::Value *, std::pair<unsigned, unsigned>> &references,
    unsigned depth = 0, unsigned *remaining = nullptr) {
    unsigned budget = 64;
    if (!remaining)
        remaining = &budget;
    if (depth > 16 || !*remaining)
        return std::nullopt;
    --*remaining;
    if (!callbackIntegerFlagsSafe(value, references))
        return std::nullopt;
    if (auto expression = scalarExpression(value, 0, nullptr, nullptr, &references))
        return expression;
    auto *binary = llvm::dyn_cast<llvm::BinaryOperator>(value);
    if (!binary || !value->getType()->isIntegerTy() || value->getType()->getIntegerBitWidth() > 64)
        return std::nullopt;
    const char *operation = nullptr;
    switch (binary->getOpcode()) {
    case llvm::Instruction::And:
        operation = "BAND";
        break;
    case llvm::Instruction::Or:
        operation = "BOR";
        break;
    case llvm::Instruction::Xor:
        operation = "BXOR";
        break;
    case llvm::Instruction::Shl:
        operation = "SHL";
        break;
    case llvm::Instruction::LShr:
        operation = "LSHR";
        break;
    case llvm::Instruction::AShr:
        operation = "ASHR";
        break;
    default:
        return std::nullopt;
    }
    if (binary->isShift()) {
        auto *amount = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(1));
        if (!amount || amount->getValue().uge(value->getType()->getIntegerBitWidth()))
            return std::nullopt;
        if (binary->getOpcode() == llvm::Instruction::Shl && (binary->hasNoUnsignedWrap() || binary->hasNoSignedWrap()))
            return std::nullopt;
        if (binary->getOpcode() != llvm::Instruction::Shl && binary->isExact())
            return std::nullopt;
    }
    auto left = callbackIntegerExpression(binary->getOperand(0), references, depth + 1, remaining);
    auto right = callbackIntegerExpression(binary->getOperand(1), references, depth + 1, remaining);
    if (!left || !right)
        return std::nullopt;
    llvm::json::Array arguments;
    arguments.push_back(std::move(*left));
    arguments.push_back(std::move(*right));
    return llvm::json::Object{{"op", operation}, {"args", std::move(arguments)},
                              {"width", int64_t(value->getType()->getIntegerBitWidth())}};
}

// 导出有界 CFG 的内存/调用顺序，跨帧对象、覆盖与生命周期由独立解释器核验。
inline llvm::json::Object callbackFlow(llvm::Function &function) {
    unsigned instructions = 0;
    for (auto &block : function)
        instructions += block.size();
    if (function.size() > 256 || instructions > 4096)
        return llvm::json::Object{{"status", "Unknown"}, {"reason", "CALLBACK_FLOW_EXPORT_BUDGET"}};
    const auto &layout = function.getParent()->getDataLayout();
    std::map<llvm::BasicBlock *, unsigned> positions;
    unsigned index = 0;
    for (auto &block : function)
        positions[&block] = index++;
    llvm::json::Array parameters;
    for (auto &argument : function.args())
        if (argument.getType()->isPointerTy())
            parameters.push_back(int64_t(argument.getArgNo()));
    // 整数调用返回与 PHI 只作有作用域快照，不能按字段名猜状态 ID。
    std::map<llvm::Value *, std::pair<unsigned, unsigned>> integerReferences;
    llvm::json::Array integerSources;
    llvm::SmallVector<llvm::Value *, 16> integerOrder;
    for (auto &block : function) {
        unsigned position = 0;
        for (auto &instruction : block) {
            if (instruction.getType()->isIntegerTy() &&
                instruction.getType()->getIntegerBitWidth() <= 64 &&
                (llvm::isa<llvm::CallBase>(instruction) || llvm::isa<llvm::PHINode>(instruction))) {
                integerReferences[&instruction] = {positions[&block], position};
                integerOrder.push_back(&instruction);
            }
            ++position;
        }
    }
    for (auto *value : integerOrder) {
        auto position = integerReferences.at(value);
        auto *instruction = llvm::cast<llvm::Instruction>(value);
        llvm::json::Object source{{"block_index", int64_t(position.first)},
                                  {"instruction_index", int64_t(position.second)},
                                  {"result", callbackObject(instruction)},
                                  {"width", int64_t(instruction->getType()->getIntegerBitWidth())}};
        if (auto *call = llvm::dyn_cast<llvm::CallBase>(instruction)) {
            source["kind"] = "CALL_RETURN";
            source["target"] = callbackValue(call->getCalledOperand());
        } else {
            source["kind"] = "PHI_SNAPSHOT";
            auto *phi = llvm::cast<llvm::PHINode>(instruction);
            llvm::json::Array incoming;
            for (unsigned index = 0; index < phi->getNumIncomingValues(); ++index) {
                auto *value = phi->getIncomingValue(index);
                llvm::json::Object entry{{"predecessor", int64_t(positions[phi->getIncomingBlock(index)])},
                                         {"value", callbackValue(value)}};
                if (auto expression = callbackIntegerExpression(value, integerReferences))
                    entry["expression"] = std::move(*expression);
                incoming.push_back(std::move(entry));
            }
            source["incoming"] = std::move(incoming);
        }
        integerSources.push_back(std::move(source));
    }
    llvm::json::Array blocks;
    for (auto &block : function) {
        llvm::json::Array steps;
        llvm::json::Array phis;
        llvm::json::Array integerMemory;
        // PHI 在块入口按前驱同时取值，不作为普通顺序赋值执行。
        for (auto &phi : block.phis()) {
            if (!phi.getType()->isPointerTy())
                continue;
            llvm::json::Array incoming;
            for (unsigned position = 0; position < phi.getNumIncomingValues(); ++position)
                incoming.push_back(llvm::json::Object{
                    {"predecessor", int64_t(positions[phi.getIncomingBlock(position)])},
                    {"value", callbackValue(phi.getIncomingValue(position))}});
            phis.push_back(llvm::json::Object{{"result", callbackObject(&phi)},
                                               {"incoming", std::move(incoming)}});
        }
        unsigned instructionIndex = 0;
        for (auto &instruction : block) {
            llvm::json::Object step{{"instruction_index", int64_t(instructionIndex++)}};
            // 位域读改写单独导出，既不伪装成指针槽，也不绕过未知整数 PHI。
            llvm::Value *integerValue = nullptr;
            llvm::Value *integerAddress = nullptr;
            bool ordinaryInteger = false;
            bool volatileInteger = false;
            bool atomicInteger = false;
            const char *integerKind = "";
            if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
                integerValue = load;
                integerAddress = load->getPointerOperand();
                volatileInteger = load->isVolatile();
                atomicInteger = load->isAtomic();
                ordinaryInteger = !atomicInteger && !volatileInteger;
                integerKind = "LOAD";
            } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
                integerValue = store->getValueOperand();
                integerAddress = store->getPointerOperand();
                volatileInteger = store->isVolatile();
                atomicInteger = store->isAtomic();
                ordinaryInteger = !atomicInteger && !volatileInteger;
                integerKind = "WRITE";
            }
            if (integerValue && integerValue->getType()->isIntegerTy() &&
                integerValue->getType()->getIntegerBitWidth() <= 64) {
                llvm::json::Object memory{{"kind", integerKind},
                                          {"instruction_index", int64_t(instructionIndex - 1)},
                                          {"width", int64_t(integerValue->getType()->getIntegerBitWidth())},
                                          {"ordinary", ordinaryInteger},
                                          {"volatile", volatileInteger},
                                          {"atomic", atomicInteger},
                                          {"value", callbackObject(integerValue)}};
                // 非普通访问也保留地址身份，但不把 volatile/atomic 读取作为普通值重放。
                memory["raw_address"] = callbackRawAddress(integerAddress, layout);
                if (ordinaryInteger) {
                    if (auto expression = callbackIntegerExpression(integerValue, integerReferences))
                        memory["expression"] = std::move(*expression);
                }
                integerMemory.push_back(std::move(memory));
            }
            if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
                step["kind"] = "WRITE";
                if (!store->isAtomic() && !store->isVolatile()) {
                    step["raw_address"] = callbackRawAddress(store->getPointerOperand(), layout);
                    step["raw_bytes"] = int64_t(layout.getTypeStoreSize(store->getValueOperand()->getType()).getFixedValue());
                    if (store->getValueOperand()->getType()->isPointerTy())
                        step["raw_value"] = callbackValue(store->getValueOperand());
                }
                auto slot = callbackSlot(store->getPointerOperand(), layout);
                if (slot && !store->isAtomic() && !store->isVolatile()) {
                    step["object"] = callbackObject(slot->object);
                    step["object_type"] = slot->type;
                    step["offset"] = slot->offset;
                    step["bytes"] =
                        int64_t(layout.getTypeStoreSize(store->getValueOperand()->getType())
                                    .getFixedValue());
                    if (auto *select = llvm::dyn_cast<llvm::SelectInst>(store->getValueOperand())) {
                        if (select->getType()->isPointerTy()) {
                            step["condition"] = callbackCondition(select->getCondition());
                            step["true_value"] = callbackValue(select->getTrueValue());
                            step["false_value"] = callbackValue(select->getFalseValue());
                        }
                    } else if (store->getValueOperand()->getType()->isPointerTy())
                        step["value"] = callbackValue(store->getValueOperand());
                }
            } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
                if (!load->getType()->isPointerTy()) {
                    if (load->getType()->isIntegerTy() && load->getType()->getIntegerBitWidth() <= 64) {
                        step["kind"] = "INTEGER_LOAD";
                        steps.push_back(std::move(step));
                    }
                    continue;
                }
                step["kind"] = "LOAD";
                if (!load->isAtomic() && !load->isVolatile())
                    step["raw_address"] = callbackRawAddress(load->getPointerOperand(), layout);
                step["result"] = callbackObject(load);
                auto slot = callbackSlot(load->getPointerOperand(), layout);
                if (slot && !load->isAtomic() && !load->isVolatile()) {
                    step["object"] = callbackObject(slot->object);
                    step["object_type"] = slot->type;
                    step["offset"] = slot->offset;
                }
            } else if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
                auto *callee = call->getCalledFunction();
                if (callee && callee->getName().starts_with("llvm.dbg."))
                    continue;
                step["kind"] = "CALL";
                step["target"] = callbackValue(call->getCalledOperand());
                if (auto *load = callbackDispatchLoad(*call))
                    step["dispatch_load"] = callbackObject(load);
                auto scalarArguments = scalarCallArguments(*call);
                // 诊断实参与通用参数表达式分离，只有联合解释器消费读取/调用快照。
                for (auto &argument : scalarArguments) {
                    auto *item = argument.getAsObject();
                    auto number = item->getInteger("parameter_index");
                    if (auto expression = callbackIntegerExpression(call->getArgOperand(*number), integerReferences))
                        (*item)["diagnostic_expression"] = std::move(*expression);
                }
                step["scalar_arguments"] = std::move(scalarArguments);
                if (call->getType()->isIntegerTy() && call->getType()->getIntegerBitWidth() <= 64)
                    step["integer_result_width"] = int64_t(call->getType()->getIntegerBitWidth());
                step["external"] = callee && callee->isDeclaration();
                step["local_target"] = callee && callee->hasLocalLinkage();
                step["defined"] = callee && !callee->isDeclaration();
                // 只给出精确 kfree 声明的条件契约，skb 引用计数释放不得视为必然死亡。
                step["kfree_contract"] =
                    callee && callee->getName() == "kfree" && callee->isDeclaration() &&
                    !callee->hasLocalLinkage() && !callee->isWeakForLinker() &&
                    callee->arg_size() == 1 && callee->getReturnType()->isVoidTy() &&
                    callee->getArg(0)->getType()->isPointerTy() && call->arg_size() == 1 &&
                    call->getType()->isVoidTy() &&
                    call->getArgOperand(0)->getType()->isPointerTy() && !callee->isVarArg();
                llvm::json::Array arguments;
                for (unsigned argument = 0; argument < call->arg_size(); ++argument)
                    if (call->getArgOperand(argument)->getType()->isPointerTy())
                        arguments.push_back(llvm::json::Object{
                            {"index", int64_t(argument)},
                            {"value", callbackValue(call->getArgOperand(argument))},
                            {"raw_address", callbackRawAddress(call->getArgOperand(argument), layout)}});
                step["pointer_arguments"] = std::move(arguments);
                if (call->getType()->isPointerTy())
                    step["result"] = callbackObject(call);
                if (auto *branch = llvm::dyn_cast<llvm::CallBrInst>(call)) {
                    // 只导出 IR 明确列出的普通后继，汇编内存和同步效应仍保持未知。
                    llvm::json::Array successors;
                    for (unsigned successor = 0; successor < branch->getNumSuccessors(); ++successor)
                        successors.push_back(int64_t(positions[branch->getSuccessor(successor)]));
                    step["normal_cfg_terminator"] = "CALLBR";
                    step["normal_cfg_scope"] = "LLVM_NORMAL_CFG_ONLY";
                    step["normal_successors"] = std::move(successors);
                }
                if (!llvm::isa<llvm::CallInst>(call) || call->isInlineAsm())
                    step["unsupported"] = "EXCEPTIONAL_OR_ASM_CALL";
            } else if (auto *branch = llvm::dyn_cast<llvm::CondBrInst>(&instruction)) {
                step["kind"] = "BRANCH";
                step["condition"] = callbackCondition(branch->getCondition());
                if (auto expression = callbackIntegerExpression(branch->getCondition(), integerReferences)) {
                    auto *condition = step.getObject("condition");
                    (*condition)["diagnostic_expression"] = std::move(*expression);
                }
                step["true_block"] = int64_t(positions[branch->getSuccessor(0)]);
                step["false_block"] = int64_t(positions[branch->getSuccessor(1)]);
            } else if (auto *branch = llvm::dyn_cast<llvm::UncondBrInst>(&instruction)) {
                step["kind"] = "JUMP";
                step["block"] = int64_t(positions[branch->getSuccessor(0)]);
            } else if (auto *selection = llvm::dyn_cast<llvm::SwitchInst>(&instruction)) {
                if (selection->getNumCases() > 64 || selection->getCondition()->getType()->getIntegerBitWidth() > 64) {
                    step["kind"] = "UNSUPPORTED";
                    step["reason"] = "SWITCH_CASE_EXPORT_BUDGET";
                } else {
                    step["kind"] = "SWITCH";
                    step["default_block"] = int64_t(positions[selection->getDefaultDest()]);
                    step["selector_parameter_only"] = parameterOnlyInteger(selection->getCondition());
                    if (auto expression = callbackIntegerExpression(selection->getCondition(), integerReferences))
                        step["selector"] = std::move(*expression);
                    llvm::json::Array cases;
                    for (auto entry : selection->cases())
                        cases.push_back(llvm::json::Object{
                            {"value", std::to_string(entry.getCaseValue()->getZExtValue())},
                            {"width", int64_t(entry.getCaseValue()->getBitWidth())},
                            {"block", int64_t(positions[entry.getCaseSuccessor()])}});
                    step["cases"] = std::move(cases);
                }
            } else if (auto *returned = llvm::dyn_cast<llvm::ReturnInst>(&instruction)) {
                step["kind"] = "RETURN";
                // 返回整数保留实际表达式；跨帧绑定不能只按被调函数名字猜值。
                if (returned->getReturnValue() && returned->getReturnValue()->getType()->isIntegerTy() &&
                    returned->getReturnValue()->getType()->getIntegerBitWidth() <= 64) {
                    step["integer_width"] = int64_t(returned->getReturnValue()->getType()->getIntegerBitWidth());
                    if (auto expression = callbackIntegerExpression(returned->getReturnValue(), integerReferences))
                        step["integer_expression"] = std::move(*expression);
                }
                if (returned->getReturnValue() &&
                    returned->getReturnValue()->getType()->isPointerTy())
                    step["value"] = callbackValue(returned->getReturnValue());
            } else if (llvm::isa<llvm::UnreachableInst>(&instruction)) {
                // 只描述 LLVM 普通 CFG 的终止；不推断陷阱、异常恢复或内核运行时安全。
                step["kind"] = "UNREACHABLE";
                step["llvm_opcode"] = "unreachable";
                step["scope"] = "LLVM_NORMAL_CFG_ONLY";
            } else if (instruction.isTerminator() || instruction.mayWriteToMemory()) {
                step["kind"] = "UNSUPPORTED";
            } else
                continue;
            steps.push_back(std::move(step));
        }
        blocks.push_back(
            llvm::json::Object{{"index", int64_t(positions[&block])}, {"steps", std::move(steps)},
                               {"pointer_phis", std::move(phis)},
                               {"integer_memory", std::move(integerMemory)}});
    }
    return llvm::json::Object{{"status", "EXPORTED"},
                              {"pointer_parameters", std::move(parameters)},
                              {"integer_sources", std::move(integerSources)},
                              {"blocks", std::move(blocks)},
                              {"pointer_bytes", int64_t(layout.getPointerSize())}};
}

} // namespace percpu
