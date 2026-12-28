// 模块：穷尽有预算的 LLVM 地址派生用途，区分对象访问、已知地址发布与未支持用途。
#pragma once
#include <cctype>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/GlobalAlias.h>
#include "ResourceFlow.h"
#include "MemoryAccess.h"

namespace percpu {

// 汇编符号引用独立于 LLVM use-list，必须显式保留，不能据 IR 零用户声称不逃逸。
inline bool assemblyMentions(llvm::StringRef text, llvm::StringRef symbol) {
    if (symbol.empty())
        return false;
    auto identifier = [](char character) {
        return std::isalnum(static_cast<unsigned char>(character)) || character == '_' || character == '.' || character == '$';
    };
    size_t offset = 0;
    while ((offset = text.find(symbol, offset)) != llvm::StringRef::npos) {
        auto end = offset + symbol.size();
        if ((offset == 0 || !identifier(text[offset - 1])) && (end == text.size() || !identifier(text[end])))
            return true;
        offset = end;
    }
    return false;
}

// 用途审计不沿内存内容猜别名；发布后的读取必须由现有槽位/摘要模型另证到达写入。
inline llvm::json::Object resourceUseAudit(llvm::Value &root, llvm::Module &module,
                                           const FlowPositions &positions, unsigned budget = 512) {
    struct Pending {
        llvm::Value *value;
        bool aggregate;
        uint64_t offset;
    };
    std::vector<Pending> pending{{&root, false, 0}};
    std::set<std::tuple<llvm::Value *, bool, uint64_t>> seen;
    llvm::json::Array uses;
    unsigned exports = 0;
    unsigned unknown = 0;
    auto record = [&](llvm::Value *value, llvm::User *user, llvm::StringRef role, unsigned operand,
                       uint64_t offset = 0) {
        llvm::json::Object item{{"role", role}, {"operand_index", int64_t(operand)},
                                {"address_value", flowValue(role == "GLOBAL_INITIALIZER_PUBLICATION" ? &root : value, {}, positions)}};
        if (auto *instruction = llvm::dyn_cast<llvm::Instruction>(user))
            item["site"] = flowSite(*instruction, positions);
        // 完整槽位来源集合仅支持整宽、对齐、直接寻址的普通指针读写。
        if (role == "MEMORY_ADDRESS_USE") {
            llvm::Value *pointer = nullptr;
            llvm::Type *type = nullptr;
            if (auto *load = llvm::dyn_cast<llvm::LoadInst>(user)) {
                pointer = load->getPointerOperand();
                type = load->getType();
                item["alignment"] = int64_t(load->getAlign().value());
                item["operation"] = "read";
            } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(user)) {
                pointer = store->getPointerOperand();
                type = store->getValueOperand()->getType();
                item["alignment"] = int64_t(store->getAlign().value());
                item["operation"] = "write";
            }
            if (type && type->isSized()) {
                auto size = module.getDataLayout().getTypeStoreSize(type);
                if (!size.isScalable())
                    item["width_bytes"] = int64_t(size.getFixedValue());
                item["pointer_access"] = type->isPointerTy();
                item["direct_root_address"] = pointer->stripPointerCasts() == &root;
            }
        }
        if (auto *owner = llvm::dyn_cast<llvm::GlobalVariable>(user)) {
            item["owner"] = flowValue(owner, {}, positions);
            item["byte_offset"] = int64_t(offset);
        }
        if (auto *store = llvm::dyn_cast<llvm::StoreInst>(user); store && role == "ADDRESS_PUBLICATION") {
            int64_t delta = 0;
            auto *base = llvm::GetPointerBaseWithConstantOffset(store->getPointerOperand(), delta, module.getDataLayout());
            item["destination"] = flowValue(base, {}, positions);
            item["byte_offset"] = delta;
            item["width_bytes"] = int64_t(module.getDataLayout().getTypeStoreSize(store->getValueOperand()->getType()).getFixedValue());
            item["pointer_store"] = store->getValueOperand()->getType()->isPointerTy();
        }
        if (auto *call = llvm::dyn_cast<llvm::CallBase>(user)) {
            if (call->isArgOperand(&call->getOperandUse(operand)))
                item["argument_index"] = int64_t(call->getArgOperandNo(&call->getOperandUse(operand)));
            if (auto *callee = call->getCalledFunction()) {
                item["callee"] = callee->getName();
                item["callee_linkage"] = callee->hasLocalLinkage() ? "local" : "external";
            }
        }
        uses.push_back(std::move(item));
        if (role == "UNKNOWN_USE")
            ++unknown;
        if (role == "ADDRESS_PUBLICATION" || role == "CALL_ARGUMENT_EXPORT" || role == "RETURN_EXPORT" ||
            role == "GLOBAL_INITIALIZER_PUBLICATION" || role == "GLOBAL_ALIAS_EXPORT")
            ++exports;
    };
    while (!pending.empty() && seen.size() < budget) {
        auto current = pending.back();
        pending.pop_back();
        if (!seen.emplace(current.value, current.aggregate, current.offset).second)
            continue;
        for (auto &use : current.value->uses()) {
            auto *user = use.getUser();
            unsigned operand = use.getOperandNo();
            if (auto *owner = llvm::dyn_cast<llvm::GlobalVariable>(user)) {
                record(current.value, owner, "GLOBAL_INITIALIZER_PUBLICATION", operand, current.offset);
            } else if (llvm::isa<llvm::GlobalAlias>(user)) {
                record(current.value, user, "GLOBAL_ALIAS_EXPORT", operand);
            } else if (auto *structure = llvm::dyn_cast<llvm::ConstantStruct>(user)) {
                auto delta = module.getDataLayout().getStructLayout(structure->getType())->getElementOffset(operand);
                pending.push_back({structure, true, current.offset + delta});
            } else if (auto *array = llvm::dyn_cast<llvm::ConstantArray>(user)) {
                auto stride = module.getDataLayout().getTypeAllocSize(array->getType()->getElementType());
                if (stride.isScalable())
                    record(current.value, user, "UNKNOWN_USE", operand);
                else
                    pending.push_back({array, true, current.offset + operand * stride.getFixedValue()});
            } else if (current.aggregate) {
                record(current.value, user, "UNKNOWN_USE", operand);
            } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(user)) {
                record(current.value, load, operand == 0 ? "MEMORY_ADDRESS_USE" : "UNKNOWN_USE", operand);
            } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(user)) {
                record(current.value, store, operand == 1 ? "MEMORY_ADDRESS_USE" : "ADDRESS_PUBLICATION", operand);
            } else if (llvm::isa<llvm::AtomicRMWInst>(user) || llvm::isa<llvm::AtomicCmpXchgInst>(user)) {
                record(current.value, user, operand == 0 ? "MEMORY_ADDRESS_USE" : "ADDRESS_PUBLICATION", operand);
            } else if (auto *call = llvm::dyn_cast<llvm::CallBase>(user)) {
                auto memory = memoryAccess(*call);
                if (memory.gsRelative && call->isArgOperand(&use) && call->getArgOperand(0) == current.value && call->getArgOperandUse(0).getOperandNo() == operand)
                    record(current.value, call, "MEMORY_ADDRESS_USE", operand);
                else if (llvm::isa<llvm::DbgInfoIntrinsic>(call))
                    record(current.value, call, "DEBUG_ONLY", operand);
                else if (llvm::isa<llvm::MemIntrinsic>(call) && call->isArgOperand(&use) && call->getArgOperandUse(0).getOperandNo() <= operand && call->getArgOperand(operand)->getType()->isPointerTy())
                    record(current.value, call, "MEMORY_ADDRESS_USE", operand);
                else
                    record(current.value, call, "CALL_ARGUMENT_EXPORT", operand);
            } else if (llvm::isa<llvm::ReturnInst>(user)) {
                record(current.value, user, "RETURN_EXPORT", operand);
            } else if (llvm::isa<llvm::ICmpInst>(user)) {
                record(current.value, user, "ADDRESS_COMPARISON", operand);
            } else if (llvm::isa<llvm::CastInst>(user) || llvm::isa<llvm::GetElementPtrInst>(user) ||
                       llvm::isa<llvm::BinaryOperator>(user) || llvm::isa<llvm::PHINode>(user) || llvm::isa<llvm::SelectInst>(user)) {
                pending.push_back({user, false, 0});
            } else if (auto *constant = llvm::dyn_cast<llvm::ConstantExpr>(user); constant &&
                       (constant->isCast() || constant->getOpcode() == llvm::Instruction::GetElementPtr ||
                        constant->getOpcode() == llvm::Instruction::Add || constant->getOpcode() == llvm::Instruction::Sub)) {
                pending.push_back({constant, false, 0});
            } else {
                record(current.value, user, "UNKNOWN_USE", operand);
            }
        }
    }
    bool external = false;
    unsigned assemblyReferences = 0;
    if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(&root)) {
        external = !global->hasLocalLinkage() || global->isDeclaration();
        for (const auto &fragment : module.getModuleInlineAsm())
            if (assemblyMentions(fragment.Asm, global->getName()))
                ++assemblyReferences;
    }
    llvm::json::Object result{{"kind", "resource_address_uses"}, {"model", "BOUNDED_ADDRESS_USE_CENSUS_V1"},
        {"root_value", flowValue(&root, {}, positions)}, {"uses", std::move(uses)},
        {"externally_visible", external}, {"export_count", int64_t(exports)}, {"unknown_count", int64_t(unknown)},
        {"module_assembly_references", int64_t(assemblyReferences)}, {"budget_exhausted", !pending.empty()},
        {"visited_values", int64_t(seen.size())}, {"allocation_root", llvm::isa<llvm::CallBase>(root)},
        {"scope", "EXPLICIT_LLVM_ADDRESS_USES_NOT_MEMORY_CONTENTS_OR_FABRICATED_ADDRESSES"}};
    if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(&root); global && global->getValueType()->isPointerTy()) {
        result["pointer_slot_width"] = int64_t(module.getDataLayout().getPointerTypeSize(global->getValueType()));
        result["null_pointer_initializer"] = global->hasInitializer() && llvm::isa<llvm::ConstantPointerNull>(global->getInitializer());
        result["target_triple"] = module.getTargetTriple().str();
    }
    return result;
}
} // namespace percpu
