// 模块：轻量导出反向调用、取地址与回调槽事实，不运行资源和生命周期全分析。
#pragma once
#include <functional>
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/GlobalAlias.h>
#include "ResourceFlow.h"
#include "ObjectCallbacks.h"
#include "ArchitectureSync.h"

namespace percpu {

// 调试类型仅恢复字段的声明类型，不能据此认定两个动态对象相等。
inline llvm::DIType *callerBaseType(llvm::DIType *type) {
    std::set<llvm::DIType *> seen;
    while (auto *derived = llvm::dyn_cast_or_null<llvm::DIDerivedType>(type)) {
        if (!seen.insert(type).second)
            return nullptr;
        type = derived->getBaseType();
    }
    return type;
}

inline std::string callerTypeName(llvm::DIType *type) {
    auto *composite = llvm::dyn_cast_or_null<llvm::DICompositeType>(callerBaseType(type));
    if (!composite || composite->getName().empty() || composite->getTag() != llvm::dwarf::DW_TAG_structure_type)
        return "";
    return "struct." + composite->getName().str();
}

// 仅解析真正的函数常量和全局别名，不把任意指针表达式猜成函数。
inline llvm::Function *callerTarget(llvm::Value *value) {
    std::set<llvm::Value *> seen;
    while (value && seen.insert(value).second) {
        value = value->stripPointerCasts();
        if (auto *function = llvm::dyn_cast<llvm::Function>(value))
            return function;
        auto *alias = llvm::dyn_cast<llvm::GlobalAlias>(value);
        value = alias ? alias->getAliasee() : nullptr;
    }
    return nullptr;
}

// PHI/select 的分支只导出可能来源，不据此断言某个函数值必然到达。
inline llvm::json::Array callerValueAlternatives(llvm::Value *value, const FlowPositions &positions) {
    llvm::json::Array result;
    std::vector<llvm::Value *> pending{value};
    std::set<llvm::Value *> seen;
    while (!pending.empty() && seen.size() < 64) {
        auto *current = pending.back()->stripPointerCasts();
        pending.pop_back();
        if (!seen.insert(current).second)
            continue;
        if (auto *phi = llvm::dyn_cast<llvm::PHINode>(current)) {
            for (auto &incoming : phi->incoming_values())
                pending.push_back(incoming.get());
        } else if (auto *select = llvm::dyn_cast<llvm::SelectInst>(current)) {
            pending.push_back(select->getTrueValue());
            pending.push_back(select->getFalseValue());
        } else {
            auto item = flowValue(current, {}, positions);
            if (auto *target = callerTarget(current)) {
                item["function_target"] = target->getName();
                item["function_target_linkage"] = target->hasLocalLinkage() ? "local" : "external";
            }
            result.push_back(std::move(item));
        }
    }
    if (!pending.empty())
        result.push_back(llvm::json::Object{{"value_kind", "UNKNOWN"}, {"reason", "CALLER_VALUE_BUDGET"}});
    return result;
}

// 并行 PHI 只有各前驱的基址相同且差值一致时才允许恢复固定偏移。
inline std::optional<int64_t> callerDifference(llvm::Value *left, llvm::Value *right,
                                               const llvm::DataLayout &layout) {
    int64_t leftOffset = 0;
    int64_t rightOffset = 0;
    auto *leftBase = llvm::GetPointerBaseWithConstantOffset(left, leftOffset, layout);
    auto *rightBase = llvm::GetPointerBaseWithConstantOffset(right, rightOffset, layout);
    if (leftBase == rightBase)
        return leftOffset - rightOffset;
    auto *a = llvm::dyn_cast<llvm::PHINode>(leftBase);
    auto *b = llvm::dyn_cast<llvm::PHINode>(rightBase);
    if (!a || !b || a->getParent() != b->getParent() || a->getNumIncomingValues() != b->getNumIncomingValues())
        return std::nullopt;
    std::optional<int64_t> difference;
    for (unsigned index = 0; index < a->getNumIncomingValues(); ++index) {
        auto *block = a->getIncomingBlock(index);
        if (b->getBasicBlockIndex(block) < 0)
            return std::nullopt;
        int64_t x = 0;
        int64_t y = 0;
        auto *xBase = llvm::GetPointerBaseWithConstantOffset(a->getIncomingValue(index), x, layout);
        auto *yBase = llvm::GetPointerBaseWithConstantOffset(b->getIncomingValueForBlock(block), y, layout);
        if (xBase != yBase || (difference && *difference != x - y))
            return std::nullopt;
        difference = x - y;
    }
    return difference ? std::optional<int64_t>(*difference + leftOffset - rightOffset) : std::nullopt;
}

// 只采用空 DIExpression 的真实指针变量，保存其相对字段偏移供源码布局交叉核验。
inline llvm::json::Array callerDebugViews(llvm::Value *pointer, llvm::Function &function,
                                          const llvm::DataLayout &layout) {
    llvm::json::Array result;
    std::set<std::tuple<std::string, std::string, int64_t>> seen;
    for (auto &block : function)
        for (auto &instruction : block)
            for (auto &record : instruction.getDbgRecordRange()) {
                auto *variable = llvm::dyn_cast<llvm::DbgVariableRecord>(&record);
                if (!variable || !variable->isDbgValue() || variable->getNumVariableLocationOps() != 1 ||
                    !variable->getExpression()->getElements().empty())
                    continue;
                auto *value = variable->getVariableLocationOp(0);
                auto type = callerTypeName(variable->getVariable()->getType());
                if (!value->getType()->isPointerTy() || type.empty())
                    continue;
                auto difference = callerDifference(pointer, value, layout);
                auto name = variable->getVariable()->getName().str();
                if (difference && seen.emplace(name, type, *difference).second)
                    result.push_back(llvm::json::Object{{"name", name}, {"type", type}, {"byte_offset", *difference}});
            }
    return result;
}

// 根对象加固定偏移只作地址事实，跨函数相同参数或同类型不能证明对象相等。
inline llvm::json::Object callerPointer(llvm::Value *value, const FlowPositions &positions,
                                        const llvm::DataLayout &layout) {
    int64_t offset = 0;
    auto *base = llvm::GetPointerBaseWithConstantOffset(value, offset, layout);
    return llvm::json::Object{{"base", flowValue(base, {}, positions)}, {"byte_offset", offset}};
}

// 全局初始化器按实际布局导出函数槽和对象链接，避免仅凭结构体类型建立回调边。
inline void callerInitializer(llvm::Constant *constant, llvm::GlobalVariable &global, uint64_t offset,
                               const llvm::DataLayout &layout,
                               const std::function<void(llvm::json::Object)> &emit, unsigned depth = 0) {
    if (depth > 32) {
        emit(llvm::json::Object{{"kind", "caller_gap"}, {"reason", "CALLER_INITIALIZER_DEPTH"}, {"global", global.getName()}});
        return;
    }
    llvm::json::Object fact{{"global", global.getName()}, {"global_linkage", global.hasLocalLinkage() ? "local" : "external"},
                            {"byte_offset", int64_t(offset)}, {"constant", global.isConstant()}, {"section", global.getSection()}};
    if (auto *type = llvm::dyn_cast<llvm::StructType>(global.getValueType()); type && type->hasName()) {
        fact["slot_type"] = type->getName();
        fact["slot_offset"] = int64_t(offset);
    }
    llvm::SmallVector<llvm::DIGlobalVariableExpression *, 2> globalDebug;
    global.getDebugInfo(globalDebug);
    std::set<std::string> declaredTypes;
    for (auto *expression : globalDebug) {
        auto type = callerTypeName(expression->getVariable()->getType());
        if (!type.empty())
            declaredTypes.insert(type);
    }
    if (declaredTypes.size() == 1 && !fact.get("slot_type")) {
        fact["slot_type"] = *declaredTypes.begin();
        fact["slot_offset"] = int64_t(offset);
    }
    if (auto *function = callerTarget(constant)) {
        fact["kind"] = "caller_callback_slot";
        fact["target"] = function->getName();
        fact["target_linkage"] = function->hasLocalLinkage() ? "local" : "external";
        emit(std::move(fact));
        return;
    }
    if (constant->getType()->isPointerTy()) {
        int64_t targetOffset = 0;
        auto *target = llvm::dyn_cast<llvm::GlobalVariable>(llvm::GetPointerBaseWithConstantOffset(constant, targetOffset, layout));
        if (target) {
            fact["kind"] = "caller_global_pointer";
            fact["target_global"] = target->getName();
            fact["target_global_linkage"] = target->hasLocalLinkage() ? "local" : "external";
            fact["target_offset"] = targetOffset;
            emit(std::move(fact));
        }
    }
    if (auto *structure = llvm::dyn_cast<llvm::ConstantStruct>(constant)) {
        auto *positions = layout.getStructLayout(structure->getType());
        for (unsigned index = 0; index < structure->getNumOperands(); ++index)
            callerInitializer(llvm::cast<llvm::Constant>(structure->getOperand(index)), global,
                               offset + positions->getElementOffset(index), layout, emit, depth + 1);
    } else if (auto *array = llvm::dyn_cast<llvm::ConstantArray>(constant)) {
        auto stride = layout.getTypeAllocSize(array->getType()->getElementType());
        if (!stride.isScalable())
            for (unsigned index = 0; index < array->getNumOperands(); ++index)
                callerInitializer(llvm::cast<llvm::Constant>(array->getOperand(index)), global,
                                   offset + index * stride.getFixedValue(), layout, emit, depth + 1);
    } else if (auto *expression = llvm::dyn_cast<llvm::ConstantExpr>(constant)) {
        if (expression->isCast())
            callerInitializer(llvm::cast<llvm::Constant>(expression->getOperand(0)), global, offset, layout, emit, depth + 1);
    }
}

// 此模式不调用来源求解器；未知间接调用、函数逃逸和汇编引用都保留为显式记录。
inline void emitCallerIndex(llvm::Module &module, const FlowPositions &positions,
                             const std::function<void(llvm::json::Object)> &emit) {
    const auto &layout = module.getDataLayout();
    emit(llvm::json::Object{{"kind", "caller_index_model"}, {"model", "LIGHTWEIGHT_CALLER_INDEX_V1"},
                            {"scope", "COMPILED_CALLS_AND_REFERENCES_NOT_EXECUTION_OR_OBJECT_PROOF"}});
    llvm::DebugInfoFinder debug;
    debug.processModule(module);
    for (auto *type : debug.types()) {
        auto *structure = llvm::dyn_cast<llvm::DICompositeType>(type);
        if (!structure || callerTypeName(structure).empty())
            continue;
        llvm::json::Array members;
        for (auto *element : structure->getElements()) {
            auto *member = llvm::dyn_cast<llvm::DIDerivedType>(element);
            if (member && member->getTag() == llvm::dwarf::DW_TAG_member && !member->getName().empty())
                members.push_back(llvm::json::Object{{"name", member->getName()}, {"byte_offset", int64_t(member->getOffsetInBits() / 8)},
                    {"target_type", callerTypeName(member->getBaseType())},
                    {"function_pointer", llvm::isa_and_nonnull<llvm::DISubroutineType>(callerBaseType(member->getBaseType()))}});
        }
        emit(llvm::json::Object{{"kind", "caller_debug_type"}, {"type", callerTypeName(structure)}, {"members", std::move(members)}});
    }
    for (const auto &fragment : module.getModuleInlineAsm())
        emit(llvm::json::Object{{"kind", "caller_module_assembly"}, {"assembly", fragment.Asm}});
    for (auto &global : module.globals())
        if (global.hasInitializer())
            callerInitializer(global.getInitializer(), global, 0, layout, emit);
    for (auto &function : module) {
        if (function.isDeclaration())
            continue;
        llvm::json::Object definition{{"kind", "caller_function"}, {"function", function.getName()},
            {"function_linkage", function.hasLocalLinkage() ? "local" : "external"},
            {"weak", function.isWeakForLinker()}, {"address_taken", function.hasAddressTaken()},
            {"section", function.getSection()}, {"source", module.getSourceFileName()}};
        if (auto *debug = function.getSubprogram()) {
            definition["file"] = debug->getFilename();
            definition["directory"] = debug->getDirectory();
            definition["line"] = int64_t(debug->getLine());
            if (auto checksum = debug->getFile()->getChecksum()) {
                definition["source_checksum_kind"] = int64_t(checksum->Kind);
                definition["source_checksum"] = checksum->Value;
            }
        }
        llvm::json::Array blocks;
        llvm::json::Array variableTypes;
        std::set<std::tuple<std::string, std::string, std::string>> typedVariables;
        for (auto &block : function) {
            llvm::json::Array successors;
            for (auto *next : llvm::successors(&block))
                successors.push_back(int64_t(positions.at(&next->front()).first));
            blocks.push_back(llvm::json::Object{{"index", int64_t(positions.at(&block.front()).first)},
                {"successors", std::move(successors)}, {"terminator", block.getTerminator()->getOpcodeName()}});
            for (auto &instruction : block)
                for (auto &record : instruction.getDbgRecordRange()) {
                    auto *variable = llvm::dyn_cast<llvm::DbgVariableRecord>(&record);
                    if (!variable)
                        continue;
                    auto *metadata = variable->getVariable();
                    auto type = callerTypeName(metadata->getType());
                    auto *scope = metadata->getScope()->getSubprogram();
                    if (!type.empty() && scope)
                        typedVariables.emplace(metadata->getName().str(), scope->getName().str(), type);
                }
        }
        for (const auto &[name, scope, type] : typedVariables)
            variableTypes.push_back(llvm::json::Object{{"name", name}, {"scope", scope}, {"type", type}});
        definition["variable_types"] = std::move(variableTypes);
        definition["blocks"] = std::move(blocks);
        emit(std::move(definition));
        for (auto &block : function)
            for (auto &instruction : block) {
                for (unsigned index = 0; index < instruction.getNumOperands(); ++index) {
                    auto *target = callerTarget(instruction.getOperand(index));
                    auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction);
                    if (target && (!call || instruction.getOperand(index) != call->getCalledOperand())) {
                        auto reference = flowSite(instruction, positions);
                        reference["kind"] = "caller_function_operand";
                        reference["target"] = target->getName();
                        reference["target_linkage"] = target->hasLocalLinkage() ? "local" : "external";
                        reference["usage"] = instruction.getOpcodeName();
                        reference["operand_index"] = int64_t(index);
                        emit(std::move(reference));
                    }
                }
                auto fact = flowSite(instruction, positions);
                if (auto location = instruction.getDebugLoc())
                    fact["lexical_function"] = location.get()->getScope()->getSubprogram()->getName();
                fact["source"] = module.getSourceFileName();
                if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
                    auto *callee = callerTarget(call->getCalledOperand());
                    fact["kind"] = "caller_call";
                    fact["call_kind"] = callee ? "DIRECT" : call->isInlineAsm() ? "INLINE_ASM" : "INDIRECT";
                    if (!callee && !call->isInlineAsm()) {
                        fact["called_value"] = flowValue(call->getCalledOperand(), {}, positions);
                        fact["called_value_alternatives"] = callerValueAlternatives(call->getCalledOperand(), positions);
                    }
                    if (callee) {
                        fact["callee"] = callee->getName();
                        fact["callee_linkage"] = callee->hasLocalLinkage() ? "local" : "external";
                        fact["callee_weak"] = callee->isWeakForLinker();
                    } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(call->getCalledOperand()->stripPointerCasts())) {
                        fact["loaded_from"] = callerPointer(load->getPointerOperand(), positions, layout);
                        if (auto slot = callbackSlot(load->getPointerOperand(), layout)) {
                            fact["slot_type"] = slot->type;
                            fact["slot_offset"] = slot->offset;
                        }
                    }
                    llvm::json::Array arguments;
                    for (unsigned index = 0; index < call->arg_size(); ++index)
                        if (call->getArgOperand(index)->getType()->isPointerTy()) {
                            auto item = callerPointer(call->getArgOperand(index), positions, layout);
                            item["index"] = int64_t(index);
                            if (auto *target = callerTarget(call->getArgOperand(index))) {
                                item["function_target"] = target->getName();
                                item["function_target_linkage"] = target->hasLocalLinkage() ? "local" : "external";
                            }
                            arguments.push_back(std::move(item));
                        }
                    fact["pointer_arguments"] = std::move(arguments);
                    if (call->isInlineAsm()) {
                        auto effect = architectureSync(*call);
                        fact["sync_effect"] = effect == ArchitectureSync::IRQDisable ? "IRQ_DISABLE" :
                            effect == ArchitectureSync::IRQEnable ? "IRQ_ENABLE" :
                            effect == ArchitectureSync::Preserve ? "PRESERVE" : "UNKNOWN";
                    }
                    emit(std::move(fact));
                } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction); load && load->getType()->isPointerTy()) {
                    fact["kind"] = "caller_pointer_load";
                    fact["value"] = flowValue(load, {}, positions);
                    fact["loaded_from"] = callerPointer(load->getPointerOperand(), positions, layout);
                    if (auto slot = callbackSlot(load->getPointerOperand(), layout)) {
                        fact["slot_type"] = slot->type;
                        fact["slot_offset"] = slot->offset;
                    }
                    emit(std::move(fact));
                } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
                    if (store->getValueOperand()->getType()->isPointerTy()) {
                        fact["kind"] = "caller_pointer_store";
                        if (auto *target = callerTarget(store->getValueOperand())) {
                            fact["kind"] = "caller_callback_store";
                            fact["target"] = target->getName();
                            fact["target_linkage"] = target->hasLocalLinkage() ? "local" : "external";
                        }
                        fact["stored_to"] = callerPointer(store->getPointerOperand(), positions, layout);
                        fact["stored_value"] = flowValue(store->getValueOperand(), {}, positions);
                        fact["stored_value_alternatives"] = callerValueAlternatives(store->getValueOperand(), positions);
                        if (auto *load = llvm::dyn_cast<llvm::LoadInst>(store->getValueOperand())) {
                            fact["loaded_value_from"] = callerPointer(load->getPointerOperand(), positions, layout);
                            fact["loaded_value_views"] = callerDebugViews(load->getPointerOperand(), function, layout);
                        }
                        if (auto slot = callbackSlot(store->getPointerOperand(), layout)) {
                            fact["slot_type"] = slot->type;
                            fact["slot_offset"] = slot->offset;
                        }
                        emit(std::move(fact));
                    }
                }
            }
    }
}
} // namespace percpu
