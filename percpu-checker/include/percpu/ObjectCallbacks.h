// 模块：导出回调对象、线程参数和描述表槽位，跨入口实例关系仍需验证。
#pragma once

#include <llvm/IR/Instructions.h>
#include <llvm/IR/DebugInfo.h>
#include <llvm/IR/DebugProgramInstruction.h>
#include <llvm/IR/Operator.h>
#include <llvm/Support/JSON.h>
#include <optional>
#include <llvm/IR/CFG.h>

namespace percpu {

struct CallbackSlot {
    llvm::Value *object;
    std::string type;
    int64_t offset;
};

// 只记录常量字段偏移；动态索引、整数地址转换和未知对象保留为缺口。
inline std::optional<CallbackSlot> callbackSlot(llvm::Value *value,
                                                const llvm::DataLayout &layout) {
    value = value->stripPointerCasts();
    auto *gep = llvm::dyn_cast<llvm::GEPOperator>(value);
    if (!gep)
        return std::nullopt;
    auto *type = llvm::dyn_cast<llvm::StructType>(gep->getSourceElementType());
    llvm::APInt offset(layout.getIndexTypeSizeInBits(value->getType()), 0);
    if (!gep->accumulateConstantOffset(layout, offset))
        return std::nullopt;
    if (!type && gep->getSourceElementType()->isIntegerTy(8)) {
        // 优化后的 i8 GEP 必须有唯一、无 DIExpression 的结构体指针类型证据。
        llvm::SmallVector<llvm::DbgVariableRecord *, 8> records;
        llvm::findDbgValues(gep->getPointerOperand(), records);
        std::set<std::string> names;
        for (auto *record : records) {
            if (!record->getExpression()->getElements().empty())
                continue;
            auto *debugType = record->getVariable()->getType();
            auto *pointer = llvm::dyn_cast_or_null<llvm::DIDerivedType>(debugType);
            if (!pointer || pointer->getTag() != llvm::dwarf::DW_TAG_pointer_type)
                continue;
            debugType = pointer->getBaseType();
            while (auto *derived = llvm::dyn_cast_or_null<llvm::DIDerivedType>(debugType)) {
                if (derived->getTag() != llvm::dwarf::DW_TAG_const_type &&
                    derived->getTag() != llvm::dwarf::DW_TAG_typedef)
                    break;
                debugType = derived->getBaseType();
            }
            auto *structure = llvm::dyn_cast_or_null<llvm::DICompositeType>(debugType);
            if (structure && structure->getTag() == llvm::dwarf::DW_TAG_structure_type &&
                !structure->getName().empty() && !offset.isNegative() &&
                offset.getZExtValue() + layout.getPointerSize() <= structure->getSizeInBits() / 8)
                names.insert("struct." + structure->getName().str());
        }
        if (names.size() != 1)
            return std::nullopt;
        return CallbackSlot{gep->getPointerOperand()->stripPointerCasts(), *names.begin(),
                            offset.getSExtValue()};
    }
    if (!type || !type->hasName())
        return std::nullopt;
    return CallbackSlot{gep->getPointerOperand()->stripPointerCasts(), type->getName().str(),
                        offset.getSExtValue()};
}

// 对象身份仅在当前函数调用帧内有效，跨函数相同参数序号不表示同一对象。
inline llvm::json::Object callbackObject(llvm::Value *value) {
    if (auto *argument = llvm::dyn_cast<llvm::Argument>(value))
        return llvm::json::Object{{"kind", "PARAMETER"}, {"index", int64_t(argument->getArgNo())}};
    std::string text;
    llvm::raw_string_ostream stream(text);
    value->printAsOperand(stream, false);
    return llvm::json::Object{{"kind", "LOCAL_SSA"}, {"operand", stream.str()}};
}

// 删除等值分支边后调用不可达，才能把直接分派与槽位读取的目标联系起来。
inline llvm::LoadInst *callbackDispatchLoad(llvm::CallBase &call) {
    auto *target = call.getCalledFunction();
    auto &function = *call.getFunction();
    if (!target || function.size() > 256)
        return nullptr;
    std::set<llvm::BasicBlock *> reachable;
    std::vector<llvm::BasicBlock *> roots{&function.getEntryBlock()};
    while (!roots.empty()) {
        auto *block = roots.back();
        roots.pop_back();
        if (reachable.insert(block).second)
            for (auto *next : llvm::successors(block))
                roots.push_back(next);
    }
    if (!reachable.count(call.getParent()))
        return nullptr;
    for (auto &block : function) {
        auto *branch = llvm::dyn_cast<llvm::CondBrInst>(block.getTerminator());
        auto *compare = branch ? llvm::dyn_cast<llvm::ICmpInst>(branch->getCondition()) : nullptr;
        if (!compare || (compare->getPredicate() != llvm::CmpInst::ICMP_EQ &&
                         compare->getPredicate() != llvm::CmpInst::ICMP_NE))
            continue;
        llvm::LoadInst *load = nullptr;
        for (unsigned side = 0; side < 2; ++side)
            if (compare->getOperand(side)->stripPointerCasts() == target)
                load = llvm::dyn_cast<llvm::LoadInst>(compare->getOperand(1 - side));
        if (!load || load->isAtomic() || load->isVolatile())
            continue;
        auto *destination =
            branch->getSuccessor(compare->getPredicate() == llvm::CmpInst::ICMP_EQ ? 0 : 1);
        if (branch->getSuccessor(0) == branch->getSuccessor(1))
            continue;
        std::set<llvm::BasicBlock *> seen;
        std::vector<llvm::BasicBlock *> pending{&function.getEntryBlock()};
        while (!pending.empty()) {
            auto *current = pending.back();
            pending.pop_back();
            if (!seen.insert(current).second)
                continue;
            for (auto *next : llvm::successors(current))
                if (current != &block || next != destination)
                    pending.push_back(next);
        }
        if (!seen.count(call.getParent()))
            return load;
    }
    return nullptr;
}

// 导出槽位写入和动态调用的对象关系；不推导跨帧别名、覆盖顺序或入口上下文。
inline llvm::json::Array objectCallbacks(llvm::Function &function) {
    llvm::json::Array result;
    auto &layout = function.getParent()->getDataLayout();
    unsigned blockIndex = 0;
    for (auto &block : function) {
        unsigned instructionIndex = 0;
        for (auto &instruction : block) {
            llvm::Value *address = nullptr;
            llvm::Value *assigned = nullptr;
            llvm::LoadInst *callbackLoad = nullptr;
            auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction);
            if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
                if (store->getValueOperand()->getType()->isPointerTy()) {
                    address = store->getPointerOperand();
                    assigned = store->getValueOperand();
                }
            } else if (call && !call->isInlineAsm()) {
                callbackLoad = call->getCalledFunction()
                                   ? callbackDispatchLoad(*call)
                                   : llvm::dyn_cast<llvm::LoadInst>(
                                         call->getCalledOperand()->stripPointerCasts());
                if (callbackLoad)
                    address = callbackLoad->getPointerOperand();
            }
            auto slot = address ? callbackSlot(address, layout) : std::nullopt;
            if (slot) {
                llvm::json::Object item{{"kind", assigned ? "SLOT_WRITE" : "INDIRECT_CALL"},
                                        {"type", slot->type},
                                        {"offset", slot->offset},
                                        {"object", callbackObject(slot->object)},
                                        {"block_index", int64_t(blockIndex)},
                                        {"instruction_index", int64_t(instructionIndex)}};
                if (assigned) {
                    if (auto *target =
                            llvm::dyn_cast<llvm::Function>(assigned->stripPointerCasts()))
                        item["target"] = target->getName();
                    else if (auto *select = llvm::dyn_cast<llvm::SelectInst>(assigned)) {
                        llvm::json::Array targets;
                        for (auto *value : {select->getTrueValue(), select->getFalseValue()})
                            if (auto *target =
                                    llvm::dyn_cast<llvm::Function>(value->stripPointerCasts()))
                                targets.push_back(target->getName());
                        item["conditional_targets"] = std::move(targets);
                        item["selection"] = "SELECT_CONDITION_NOT_PROVEN";
                    } else
                        item["reason"] = "NULL_OR_DYNAMIC_OVERWRITE";
                } else {
                    if (auto *target = call->getCalledFunction()) {
                        item["kind"] = "GUARDED_DIRECT_CALL";
                        item["target"] = target->getName();
                        item["dispatch_evidence"] = "NECESSARY_SLOT_TARGET_EQUALITY_EDGE";
                    }
                    llvm::json::Array arguments;
                    for (auto &argument : call->args())
                        if (argument->getType()->isPointerTy())
                            arguments.push_back(callbackObject(argument->stripPointerCasts()));
                    item["pointer_arguments"] = std::move(arguments);
                    // 同块向前找最后一个潜在写入；任何未知调用或别名写入都阻止强绑定。
                    auto *loaded = callbackLoad;
                    for (auto *previous = loaded->getParent() == instruction.getParent() &&
                                                  !loaded->isAtomic() && !loaded->isVolatile()
                                              ? loaded->getPrevNode()
                                              : nullptr;
                         previous; previous = previous->getPrevNode()) {
                        if (!previous->mayWriteToMemory())
                            continue;
                        auto *store = llvm::dyn_cast<llvm::StoreInst>(previous);
                        auto prior =
                            store ? callbackSlot(store->getPointerOperand(), layout) : std::nullopt;
                        auto *target = store ? llvm::dyn_cast<llvm::Function>(
                                                   store->getValueOperand()->stripPointerCasts())
                                             : nullptr;
                        if (prior && target && prior->object == slot->object &&
                            prior->type == slot->type && prior->offset == slot->offset &&
                            !store->isVolatile() && !store->isAtomic()) {
                            item["reaching_target"] = target->getName();
                            item["reaching_evidence"] = "SAME_BLOCK_LAST_MEMORY_WRITE";
                        }
                        break;
                    }
                }
                result.push_back(std::move(item));
            }
            ++instructionIndex;
        }
        ++blockIndex;
    }
    // 静态操作表只给出初始化候选；外部可写表和实际对象的表指针仍需独立证明。
    for (auto &global : function.getParent()->globals()) {
        auto *type = llvm::dyn_cast<llvm::StructType>(global.getValueType());
        if (!type || !global.hasInitializer())
            continue;
        std::string typeName = type->hasName() ? type->getName().str() : "";
        if (typeName.empty()) {
            // LLVM padding 可能使操作表成为匿名结构；使用尺寸一致的全局 DWARF 类型。
            llvm::SmallVector<llvm::DIGlobalVariableExpression *, 2> debug;
            global.getDebugInfo(debug);
            std::set<std::string> names;
            for (auto *expression : debug) {
                if (!expression->getExpression()->getElements().empty())
                    continue;
                auto *debugType = expression->getVariable()->getType();
                while (auto *derived = llvm::dyn_cast_or_null<llvm::DIDerivedType>(debugType)) {
                    if (derived->getTag() != llvm::dwarf::DW_TAG_const_type &&
                        derived->getTag() != llvm::dwarf::DW_TAG_typedef)
                        break;
                    debugType = derived->getBaseType();
                }
                auto *structure = llvm::dyn_cast_or_null<llvm::DICompositeType>(debugType);
                if (structure && !structure->getName().empty() &&
                    structure->getSizeInBits() == layout.getTypeAllocSize(type).getFixedValue() * 8)
                    names.insert("struct." + structure->getName().str());
            }
            if (names.size() != 1)
                continue;
            typeName = *names.begin();
        }
        auto *initializer = llvm::dyn_cast<llvm::ConstantStruct>(global.getInitializer());
        if (!initializer)
            continue;
        for (unsigned index = 0; index < initializer->getNumOperands(); ++index) {
            if (initializer->getOperand(index)->stripPointerCasts() != &function)
                continue;
            result.push_back(llvm::json::Object{
                {"kind", "SLOT_WRITE"},
                {"type", typeName},
                {"offset", int64_t(layout.getStructLayout(type)->getElementOffset(index))},
                {"object",
                 llvm::json::Object{{"kind", "GLOBAL_DESCRIPTOR"}, {"name", global.getName()}}},
                {"target", function.getName()},
                {"evidence", "STATIC_INITIALIZER_ONLY"},
                {"constant_descriptor", global.isConstant()}});
        }
    }
    return result;
}

} // namespace percpu
