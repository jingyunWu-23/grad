// 模块：导出 skb 队列及引用角色，实际队列实例、所有权和最后引用需后端证据。
#pragma once

#include "ObjectCallbacks.h"

namespace percpu {

// 仅按未被优化改写的 ABI 参数表恢复结构类型，缺调试信息时不猜根布局。
inline llvm::json::Object skbRootLayout(llvm::Value *value) {
    auto *argument = llvm::dyn_cast<llvm::Argument>(value);
    auto *debug = argument ? argument->getParent()->getSubprogram() : nullptr;
    if (!debug || !debug->getType() ||
        debug->getType()->getTypeArray().size() != argument->getParent()->arg_size() + 1)
        return llvm::json::Object{{"status", "Unknown"}};
    auto *type = llvm::dyn_cast_or_null<llvm::DIType>(
        debug->getType()->getTypeArray()[argument->getArgNo() + 1]);
    auto *pointer = llvm::dyn_cast_or_null<llvm::DIDerivedType>(type);
    if (!pointer || pointer->getTag() != llvm::dwarf::DW_TAG_pointer_type)
        return llvm::json::Object{{"status", "Unknown"}};
    type = pointer->getBaseType();
    while (auto *derived = llvm::dyn_cast_or_null<llvm::DIDerivedType>(type)) {
        if (derived->getTag() != llvm::dwarf::DW_TAG_const_type &&
            derived->getTag() != llvm::dwarf::DW_TAG_typedef)
            break;
        type = derived->getBaseType();
    }
    auto *structure = llvm::dyn_cast_or_null<llvm::DICompositeType>(type);
    if (!structure || structure->getName().empty() || !structure->getSizeInBits() ||
        !structure->getFile())
        return llvm::json::Object{{"status", "Unknown"}};
    llvm::json::Object result{{"status", "DEBUG_STRUCTURE_LAYOUT"},
                              {"name", structure->getName()},
                              {"size_bits", int64_t(structure->getSizeInBits())},
                              {"file", structure->getFile()->getFilename()},
                              {"directory", structure->getFile()->getDirectory()}};
    if (auto checksum = structure->getFile()->getChecksum()) {
        result["source_checksum_kind"] = int64_t(checksum->Kind);
        result["source_checksum"] = checksum->Value;
    }
    return result;
}

// 只归一化相同地址空间的常量 GEP；相同偏移不证明跨入口根对象相同。
inline llvm::json::Object skbRelativeAddress(llvm::Value *value, const llvm::DataLayout &layout) {
    unsigned space = value->getType()->getPointerAddressSpace();
    unsigned width = layout.getIndexSizeInBits(space);
    if (!width || width > 64)
        return llvm::json::Object{{"status", "Unknown"},
                                  {"reason", "SKB_ADDRESS_WIDTH_UNSUPPORTED"}};
    llvm::APInt total(width, 0);
    for (unsigned depth = 0; depth < 32; ++depth) {
        value = value->stripPointerCasts();
        if (value->getType()->getPointerAddressSpace() != space)
            break;
        auto *gep = llvm::dyn_cast<llvm::GEPOperator>(value);
        if (!gep) {
            llvm::json::Object root = callbackObject(value);
            const char *kind =
                llvm::isa<llvm::Argument>(value) ? "PARAMETER_RELATIVE" : "OPAQUE_SSA_ROOT";
            if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(value)) {
                root = llvm::json::Object{{"kind", "GLOBAL"},
                                          {"name", global->getName()},
                                          {"local", global->hasLocalLinkage()}};
                kind = "GLOBAL_RELATIVE";
            }
            return llvm::json::Object{{"status", kind},
                                      {"root", std::move(root)},
                                      {"root_layout", skbRootLayout(value)},
                                      {"byte_offset", total.getSExtValue()},
                                      {"address_space", int64_t(space)}};
        }
        llvm::APInt offset(width, 0);
        if (!gep->accumulateConstantOffset(layout, offset))
            break;
        total += offset;
        value = gep->getPointerOperand();
    }
    return llvm::json::Object{{"status", "Unknown"}, {"reason", "SKB_DYNAMIC_OR_CAST_ADDRESS"}};
}

struct SKBInlineArguments {
    std::map<unsigned, std::set<llvm::Value *>> values;
    std::set<unsigned> invalid;
};

// 只提取受审阅 API 的位置观察；内联作用域不冒充已解析实参或完整协议。
inline llvm::json::Array skbProtocolObservations(llvm::Function &function) {
    const std::set<std::string> names{
        "skb_queue_tail",     "skb_dequeue",         "skb_get",       "consume_skb",
        "skb_orphan",         "skb_unref",           "__skb_dequeue", "__skb_queue_tail",
        "sock_queue_err_skb", "sock_dequeue_err_skb"};
    llvm::json::Array result;
    using InlineKey = std::pair<const llvm::DISubprogram *, const llvm::DILocation *>;
    std::map<InlineKey, SKBInlineArguments> argumentsByInstance;
    std::set<InlineKey> inlineSeen;
    std::map<InlineKey, unsigned> instanceIds;
    const auto &layout = function.getParent()->getDataLayout();
    // 每个内联实例独立收集形参；kill、表达式和冲突位置都不能任选一个值。
    for (auto &block : function)
        for (auto &instruction : block)
            for (auto &record : instruction.getDbgRecordRange()) {
                auto *variable = llvm::dyn_cast<llvm::DbgVariableRecord>(&record);
                if (!variable || !variable->getVariable()->getArg())
                    continue;
                auto *scope = variable->getVariable()->getScope()->getSubprogram();
                auto *inlineAt = variable->getDebugLoc().getInlinedAt();
                if (!scope || !inlineAt || !names.count(scope->getName().str()))
                    continue;
                auto &binding = argumentsByInstance[{scope, inlineAt}];
                unsigned argument = variable->getVariable()->getArg() - 1;
                if (!variable->isDbgValue() || variable->getNumVariableLocationOps() != 1 ||
                    !variable->getExpression()->getElements().empty()) {
                    binding.invalid.insert(argument);
                    continue;
                }
                auto *value = variable->getVariableLocationOp(0);
                if (!value || !value->getType()->isPointerTy() ||
                    llvm::isa<llvm::UndefValue>(value) || llvm::isa<llvm::PoisonValue>(value))
                    binding.invalid.insert(argument);
                else
                    binding.values[argument].insert(value);
            }
    unsigned blockIndex = 0;
    for (auto &block : function) {
        unsigned instructionIndex = 0;
        for (auto &instruction : block) {
            auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction);
            auto *target = call ? call->getCalledFunction() : nullptr;
            if (target && names.count(target->getName().str())) {
                llvm::json::Object fact{
                    {"api", target->getName()},
                    {"evidence", "DIRECT_NAME_SIGNATURE_OBSERVATION"},
                    {"block_index", int64_t(blockIndex)},
                    {"instruction_index", int64_t(instructionIndex)},
                    {"external_symbol", !target->hasLocalLinkage() && !target->isWeakForLinker()}};
                llvm::json::Array arguments;
                for (unsigned index = 0; index < call->arg_size(); ++index)
                    if (call->getArgOperand(index)->getType()->isPointerTy())
                        arguments.push_back(llvm::json::Object{
                            {"index", int64_t(index)},
                            {"value",
                             callbackObject(call->getArgOperand(index)->stripPointerCasts())},
                            {"address", skbRelativeAddress(call->getArgOperand(index), layout)}});
                fact["pointer_arguments"] = std::move(arguments);
                fact["argument_count"] = int64_t(call->arg_size());
                bool queuePush = target->getName() == "skb_queue_tail" ||
                                 target->getName() == "__skb_queue_tail" ||
                                 target->getName() == "sock_queue_err_skb";
                bool pointerReturn =
                    target->getName() == "skb_dequeue" || target->getName() == "__skb_dequeue" ||
                    target->getName() == "sock_dequeue_err_skb" || target->getName() == "skb_get";
                unsigned expected = queuePush ? 2 : 1;
                bool signature =
                    !target->isVarArg() && call->arg_size() == expected &&
                    target->arg_size() == expected &&
                    (pointerReturn                               ? call->getType()->isPointerTy()
                     : target->getName() == "sock_queue_err_skb" ? call->getType()->isIntegerTy(32)
                     : target->getName() == "skb_unref"          ? call->getType()->isIntegerTy(1)
                                                                 : call->getType()->isVoidTy());
                for (auto &argument : call->args())
                    signature &= argument->getType()->isPointerTy();
                fact["signature_compatible"] = signature;
                if (call->getType()->isPointerTy())
                    fact["return_value"] = callbackObject(call);
                result.push_back(std::move(fact));
            }
            for (auto *location = instruction.getDebugLoc().get(); location;
                 location = location->getInlinedAt()) {
                auto *scope = location->getScope()->getSubprogram();
                InlineKey key{scope, location->getInlinedAt()};
                if (!scope || !key.second || !names.count(scope->getName().str()) ||
                    !inlineSeen.insert(key).second)
                    continue;
                instanceIds[key] = instanceIds.size();
                llvm::json::Object fact{{"api", scope->getName()},
                                        {"evidence", "DEBUG_SCOPE_ARGUMENTS_UNRESOLVED"},
                                        {"file", scope->getFilename()},
                                        {"directory", scope->getDirectory()},
                                        {"block_index", int64_t(blockIndex)},
                                        {"instruction_index", int64_t(instructionIndex)}};
                fact["inline_instance"] = int64_t(instanceIds[key]);
                llvm::json::Array arguments;
                auto &binding = argumentsByInstance[key];
                for (auto &[index, values] : binding.values) {
                    if (binding.invalid.count(index) || values.size() != 1)
                        continue;
                    auto *value = *values.begin();
                    arguments.push_back(
                        llvm::json::Object{{"index", int64_t(index)},
                                           {"value", callbackObject(value)},
                                           {"address", skbRelativeAddress(value, layout)}});
                }
                if (!arguments.empty())
                    fact["evidence"] = "DEBUG_INLINE_UNIQUE_PARAMETER_OBSERVATION";
                fact["pointer_arguments"] = std::move(arguments);
                fact["argument_binding_scope"] = "UNIQUE_DEBUG_VALUES_NOT_FULL_EXECUTION_PROOF";
                if (auto checksum = scope->getFile()->getChecksum()) {
                    fact["source_checksum_kind"] = int64_t(checksum->Kind);
                    fact["source_checksum"] = checksum->Value;
                }
                result.push_back(std::move(fact));
            }
            ++instructionIndex;
        }
        ++blockIndex;
    }
    return result;
}

} // namespace percpu
