// 模块：限定地址别名和对象范围关系，不将可能别名误判为不同实例。
#pragma once

#include <llvm/ADT/APInt.h>
#include <llvm/IR/GlobalVariable.h>
#include <cstdint>

namespace percpu {

enum class InstanceRelation { Same, Different, Unknown };
enum class AliasRelation { MustAlias, MayAlias, NoAlias, Unknown };

struct StaticLocation {
    const llvm::GlobalVariable *resource;
    bool offsetKnown;
    int64_t byteOffset;
    uint64_t accessBytes;
};

// 仅比较已确认的静态 Per-CPU 全局对象；实例关系由后续 CPU 模型提供。
inline AliasRelation
compareStaticLocations(const StaticLocation &left, const StaticLocation &right,
                       InstanceRelation instances = InstanceRelation::Unknown) {
    if (!left.resource || !right.resource) {
        return AliasRelation::Unknown;
    }
    if (left.resource != right.resource || instances == InstanceRelation::Different) {
        return AliasRelation::NoAlias;
    }
    if (!left.offsetKnown || !right.offsetKnown || left.accessBytes == 0 ||
        right.accessBytes == 0) {
        return AliasRelation::Unknown;
    }
    // 用更宽位宽表示半开区间，避免偏移加访问长度在宿主整数中溢出。
    llvm::APInt leftStart(128, left.byteOffset, true);
    llvm::APInt rightStart(128, right.byteOffset, true);
    auto leftEnd = leftStart + llvm::APInt(128, left.accessBytes);
    auto rightEnd = rightStart + llvm::APInt(128, right.accessBytes);
    if (leftEnd.sle(rightStart) || rightEnd.sle(leftStart)) {
        return AliasRelation::NoAlias;
    }
    if (instances == InstanceRelation::Same && left.byteOffset == right.byteOffset &&
        left.accessBytes == right.accessBytes) {
        return AliasRelation::MustAlias;
    }
    return AliasRelation::MayAlias;
}

} // namespace percpu
