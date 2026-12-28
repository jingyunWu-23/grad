// 模块：恢复有静态布局证据的指针单元，区分 NULL 初始化与未解释存储。
#pragma once
#include <llvm/IR/Constants.h>
#include <llvm/IR/DataLayout.h>
#include <llvm/Support/JSON.h>

namespace percpu {
// 只导出类型布局中明确为空的指针字段；未初始化/非零字段不能凭零字节猜作 NULL。
inline void nullPointerSlots(llvm::Constant *value, const llvm::DataLayout &layout, uint64_t offset,
                             llvm::json::Array &slots, unsigned depth = 0) {
    if (!value || depth > 8 || slots.size() >= 64)
        return;
    auto *type = value->getType();
    if (llvm::isa<llvm::ConstantPointerNull>(value)) {
        slots.push_back(
            llvm::json::Object{{"byte_offset", int64_t(offset)},
                               {"width_bytes", int64_t(layout.getPointerTypeSize(type))}});
    } else if (auto *structure = llvm::dyn_cast<llvm::StructType>(type)) {
        if (!structure->isSized() || structure->getNumElements() > 64)
            return;
        auto *positions = layout.getStructLayout(structure);
        for (unsigned index = 0; index < structure->getNumElements(); ++index)
            nullPointerSlots(value->getAggregateElement(index), layout,
                             offset + positions->getElementOffset(index), slots, depth + 1);
    } else if (auto *array = llvm::dyn_cast<llvm::ArrayType>(type)) {
        auto size = layout.getTypeAllocSize(array->getElementType());
        if (size.isScalable() || array->getNumElements() > 64)
            return;
        for (unsigned index = 0; index < array->getNumElements(); ++index)
            nullPointerSlots(value->getAggregateElement(index), layout,
                             offset + index * size.getFixedValue(), slots, depth + 1);
    }
}
} // namespace percpu
