// 模块：导出可解释的标量效果及返回条件，未知调用保留残余效果。
#pragma once
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/InlineAsm.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Operator.h>
#include <llvm/IR/Constants.h>
#include <llvm/Support/JSON.h>
#include <limits>
#include <map>
#include <optional>
#include <set>

namespace percpu {
// 路径无关的充分条件：无指针参数/返回、无动态地址内存/指针写入、调用闭包也满足同一约束。
// 只用于生命周期效果；不声称返回值、循环次数或普通标量状态已精确求解。
class LifetimeScalarEffects {
  public:
    std::optional<llvm::json::Object> describe(llvm::Function &function) {
        if (!prove(function))
            return std::nullopt;
        if (!function.getReturnType()->isVoidTy() &&
            (!function.getReturnType()->isIntegerTy() ||
             function.getReturnType()->getIntegerBitWidth() > 64))
            return std::nullopt;
        llvm::json::Array dependencies;
        std::set<std::string> names;
        for (auto *callee : checked[&function])
            names.insert(callee->getName().str());
        for (const auto &name : names)
            dependencies.push_back(name);
        llvm::json::Object result{{"status", "PROVEN_STATIC_SCALAR_EFFECTS"},
                                  {"model_version", "STATIC_SCALAR_EFFECTS_V1"},
                                  {"checked_callees", std::move(dependencies)},
                                  {"value_model", "DEFINED_SCALAR_OVERAPPROXIMATION"}};
        if (function.getReturnType()->isIntegerTy())
            result["return_width"] = int64_t(function.getReturnType()->getIntegerBitWidth());
        std::optional<uint64_t> constant;
        bool allConstant = true, anyReturn = false;
        for (auto &block : function)
            if (auto *ret = llvm::dyn_cast<llvm::ReturnInst>(block.getTerminator())) {
                anyReturn = true;
                auto *value = llvm::dyn_cast_or_null<llvm::ConstantInt>(ret->getReturnValue());
                if (!value || value->getBitWidth() > 64 ||
                    (constant && *constant != value->getZExtValue()))
                    allConstant = false;
                else
                    constant = value->getZExtValue();
            }
        if (anyReturn && allConstant && constant)
            result["constant_unsigned"] = std::to_string(*constant);
        return result;
    }

  private:
    std::map<llvm::Function *, int> status;
    std::map<llvm::Function *, std::set<llvm::Function *>> checked;

    static bool scalarType(llvm::Type *type) {
        if (type->isVoidTy() || type->isIntegerTy())
            return true;
        if (auto *structure = llvm::dyn_cast<llvm::StructType>(type)) {
            if (structure->isOpaque() || structure->getNumElements() > 16)
                return false;
            for (auto *element : structure->elements())
                if (!element->isIntegerTy())
                    return false;
            return true;
        }
        return false;
    }
    // 即使通过整数别名写入，也不能把含指针的对象认作“只有标量效果”。
    static bool pointerStorage(llvm::Type *type) {
        if (type->isPointerTy())
            return true;
        if (auto *structure = llvm::dyn_cast<llvm::StructType>(type)) {
            if (structure->isOpaque())
                return true;
            for (auto *element : structure->elements())
                if (pointerStorage(element))
                    return true;
        }
        if (auto *array = llvm::dyn_cast<llvm::ArrayType>(type))
            return pointerStorage(array->getElementType());
        if (auto *vector = llvm::dyn_cast<llvm::VectorType>(type))
            return pointerStorage(vector->getElementType());
        return false;
    }
    static bool staticMemory(llvm::Value *address, uint64_t bytes, const llvm::DataLayout &layout,
                             bool stackOnly = false) {
        auto *value = address->stripPointerCasts();
        uint64_t offset = 0;
        while (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(value)) {
            llvm::APInt displacement(layout.getIndexSizeInBits(gep->getPointerAddressSpace()), 0);
            if (!gep->accumulateConstantOffset(layout, displacement) || displacement.isNegative() ||
                displacement.getActiveBits() > 64)
                return false;
            auto amount = displacement.getZExtValue();
            if (amount > std::numeric_limits<uint64_t>::max() - offset)
                return false;
            offset += amount;
            value = gep->getPointerOperand()->stripPointerCasts();
        }
        llvm::Type *type = nullptr;
        uint64_t count = 1;
        if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(value)) {
            if (stackOnly || global->getSection().contains("percpu") ||
                global->hasExternalWeakLinkage())
                return false;
            type = global->getValueType();
        } else if (auto *alloca = llvm::dyn_cast<llvm::AllocaInst>(value)) {
            auto *constant = llvm::dyn_cast<llvm::ConstantInt>(alloca->getArraySize());
            if (!constant || constant->getBitWidth() > 64)
                return false;
            count = constant->getZExtValue();
            type = alloca->getAllocatedType();
        }
        if (!type || !type->isSized() || pointerStorage(type))
            return false;
        auto size = layout.getTypeAllocSize(type);
        if (size.isScalable() ||
            (size.getFixedValue() &&
             count > std::numeric_limits<uint64_t>::max() / size.getFixedValue()))
            return false;
        uint64_t total = size.getFixedValue() * count;
        return offset <= total && bytes <= total - offset;
    }
    bool prove(llvm::Function &function) {
        if (status.count(&function))
            return status[&function] == 2;
        status[&function] = 1;
        if (function.isDeclaration() || function.isVarArg() || function.isWeakForLinker() ||
            !scalarType(function.getReturnType()))
            return false;
        for (auto &arg : function.args())
            if (!arg.getType()->isIntegerTy())
                return false;
        auto &layout = function.getParent()->getDataLayout();
        unsigned instructions = 0;
        for (auto &block : function)
            for (auto &instruction : block) {
                if (++instructions > 8192 || llvm::isa<llvm::IntToPtrInst>(instruction) ||
                    llvm::isa<llvm::InvokeInst>(instruction) ||
                    llvm::isa<llvm::FenceInst>(instruction) ||
                    llvm::isa<llvm::AtomicRMWInst>(instruction) ||
                    llvm::isa<llvm::AtomicCmpXchgInst>(instruction))
                    return false;
                if (llvm::isa<llvm::DbgInfoIntrinsic>(instruction))
                    continue;
                if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&instruction)) {
                    if (load->isAtomic() || !load->getType()->isIntegerTy())
                        return false;
                    auto bytes = layout.getTypeStoreSize(load->getType());
                    if (bytes.isScalable() ||
                        !staticMemory(load->getPointerOperand(), bytes.getFixedValue(), layout))
                        return false;
                } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
                    if (store->isAtomic() || !store->getValueOperand()->getType()->isIntegerTy())
                        return false;
                    auto bytes = layout.getTypeStoreSize(store->getValueOperand()->getType());
                    if (bytes.isScalable() ||
                        !staticMemory(store->getPointerOperand(), bytes.getFixedValue(), layout))
                        return false;
                } else if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
                    if (auto *assembly =
                            llvm::dyn_cast<llvm::InlineAsm>(call->getCalledOperand())) {
                        if (!call->getModule()->getTargetTriple().isX86() ||
                            assembly->getAsmString() != "cpuid" || !scalarType(call->getType()))
                            return false;
                        for (auto &arg : call->args())
                            if (!arg->getType()->isIntegerTy())
                                return false;
                        continue;
                    }
                    auto *callee = call->getCalledFunction();
                    if (!callee)
                        return false;
                    // 摘要不携带路径约束；只有确切 true 的无 bundle assume 可以消去。
                    if (callee->getIntrinsicID() == llvm::Intrinsic::assume) {
                        auto *condition = llvm::dyn_cast<llvm::ConstantInt>(call->getArgOperand(0));
                        if (call->getNumOperandBundles() != 0 || !condition || !condition->isOne())
                            return false;
                        continue;
                    }
                    if (callee->getIntrinsicID() == llvm::Intrinsic::lifetime_start ||
                        callee->getIntrinsicID() == llvm::Intrinsic::lifetime_end) {
                        if (!staticMemory(call->getArgOperand(call->arg_size() - 1), 0, layout,
                                          true))
                            return false;
                        continue;
                    }
                    if (callee->isIntrinsic() && call->doesNotAccessMemory() &&
                        scalarType(call->getType())) {
                        for (auto &arg : call->args())
                            if (!arg->getType()->isIntegerTy())
                                return false;
                        continue;
                    }
                    checked[&function].insert(callee);
                    if (!prove(*callee))
                        return false;
                } else if (instruction.mayHaveSideEffects() &&
                           !llvm::isa<llvm::ReturnInst>(instruction))
                    return false;
            }
        status[&function] = 2;
        return true;
    }
};
} // namespace percpu
