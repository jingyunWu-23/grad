// 模块：识别入口注册及回调描述表发布，入口类型必须来自真实注册证据。
#pragma once

#include <llvm/BinaryFormat/Dwarf.h>
#include <llvm/IR/DebugInfoMetadata.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Constants.h>
#include <llvm/IR/Operator.h>
#include <llvm/IR/CFG.h>
#include <optional>
#include <set>
#include <vector>

namespace percpu {

struct RegisteredEntry {
    llvm::Function *function;
    const char *context;
    const char *evidence;
    llvm::GlobalVariable *descriptor = nullptr;
    uint64_t memberOffsetBits = 0;
    std::optional<uint64_t> timerMode;
    const char *descriptorMember = "thread_fn";
    const char *cpuAffinity = nullptr;
    bool callbackSlotChecked = false;
};

struct EntryResolution {
    std::vector<RegisteredEntry> entries;
    std::vector<const char *> unknown;
};

inline const char *knownContextBoundary(llvm::StringRef name) {
    if (name == "irq_exit" || name == "irq_exit_rcu" || name == "__irq_exit_rcu")
        return "IRQ_EXIT_TRANSITION";
    return name == "handle_softirqs" || name == "__do_softirq" || name == "do_softirq"
               ? "SOFTIRQ_OR_MIXED"
               : nullptr;
}

inline const char *instructionContextBoundary(const llvm::Instruction &instruction) {
    for (auto *location = instruction.getDebugLoc().get(); location;
         location = location->getInlinedAt()) {
        if (auto *function = location->getScope()->getSubprogram()) {
            if (auto *boundary = knownContextBoundary(function->getName())) {
                return boundary;
            }
        }
    }
    return nullptr;
}

// 退出调用或内联退出代码之后的可达后缀可能已改变上下文，不能恢复继承原 TASK/HARDIRQ。
inline std::set<llvm::Instruction *> irqExitSuffix(llvm::Function &function) {
    std::vector<llvm::Instruction *> pending;
    auto next = [&](llvm::Instruction &instruction) {
        if (auto *following = instruction.getNextNode())
            pending.push_back(following);
        else
            for (auto *block : llvm::successors(instruction.getParent()))
                pending.push_back(&block->front());
    };
    for (auto &block : function)
        for (auto &instruction : block) {
            auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction);
            auto *callee = call ? call->getCalledFunction() : nullptr;
            auto *boundary = instructionContextBoundary(instruction);
            if ((callee && knownContextBoundary(callee->getName()) &&
                 llvm::StringRef(knownContextBoundary(callee->getName())) ==
                     "IRQ_EXIT_TRANSITION") ||
                (boundary && llvm::StringRef(boundary) == "IRQ_EXIT_TRANSITION"))
                next(instruction);
        }
    std::set<llvm::Instruction *> seen;
    while (!pending.empty()) {
        auto *instruction = pending.back();
        pending.pop_back();
        if (seen.insert(instruction).second)
            next(*instruction);
    }
    return seen;
}

// 用调试成员偏移定位 LLVM 常量初始化器，避免把编译器插入的 padding 当成员。
inline llvm::Function *initializerFunction(llvm::Constant *value, uint64_t offset,
                                           const llvm::DataLayout &layout) {
    auto *type = value->getType();
    if (auto *structure = llvm::dyn_cast<llvm::StructType>(type)) {
        auto *positions = layout.getStructLayout(structure);
        if (offset >= positions->getSizeInBytes()) {
            return nullptr;
        }
        unsigned index = positions->getElementContainingOffset(offset);
        auto *element = value->getAggregateElement(index);
        return element ? initializerFunction(element, offset - positions->getElementOffset(index),
                                             layout)
                       : nullptr;
    }
    if (auto *array = llvm::dyn_cast<llvm::ArrayType>(type)) {
        auto stride = layout.getTypeAllocSize(array->getElementType());
        if (stride.isScalable() || !stride.getFixedValue() ||
            offset / stride.getFixedValue() >= array->getNumElements()) {
            return nullptr;
        }
        auto *element = value->getAggregateElement(unsigned(offset / stride.getFixedValue()));
        return element ? initializerFunction(element, offset % stride.getFixedValue(), layout)
                       : nullptr;
    }
    return offset == 0 ? llvm::dyn_cast<llvm::Function>(value->stripPointerCasts()) : nullptr;
}

inline std::optional<uint64_t> debugMemberOffset(llvm::GlobalVariable &global,
                                                 llvm::StringRef typeName,
                                                 llvm::StringRef memberName) {
    llvm::SmallVector<llvm::DIGlobalVariableExpression *, 1> debug;
    global.getDebugInfo(debug);
    for (auto *expression : debug) {
        if (!expression->getExpression()->getElements().empty()) {
            continue;
        }
        auto *type = expression->getVariable()->getType();
        while (auto *derived = llvm::dyn_cast_or_null<llvm::DIDerivedType>(type)) {
            auto tag = derived->getTag();
            if (tag != llvm::dwarf::DW_TAG_const_type && tag != llvm::dwarf::DW_TAG_volatile_type &&
                tag != llvm::dwarf::DW_TAG_typedef && tag != llvm::dwarf::DW_TAG_restrict_type) {
                break;
            }
            type = derived->getBaseType();
        }
        auto *structure = llvm::dyn_cast_or_null<llvm::DICompositeType>(type);
        if (!structure || structure->getName() != typeName) {
            continue;
        }
        auto size = global.getParent()->getDataLayout().getTypeAllocSize(global.getValueType());
        if (size.isScalable() || structure->getSizeInBits() != size.getFixedValue() * 8) {
            continue;
        }
        for (auto *element : structure->getElements()) {
            auto *member = llvm::dyn_cast<llvm::DIDerivedType>(element);
            if (member && member->getTag() == llvm::dwarf::DW_TAG_member &&
                member->getName() == memberName && member->getOffsetInBits() % 8 == 0) {
                return member->getOffsetInBits();
            }
        }
    }
    return std::nullopt;
}

// 只接受地址不逃逸且回调槽未被模块内写入的描述符；部分覆盖和未知偏移也拒绝。
inline bool callbackSlotUnmodified(llvm::GlobalVariable &global, uint64_t callbackOffset,
                                   llvm::StringRef registration) {
    const auto &layout = global.getParent()->getDataLayout();
    auto bytes = layout.getTypeAllocSize(global.getValueType());
    if (bytes.isScalable())
        return false;
    const uint64_t total = bytes.getFixedValue();
    const uint64_t pointerBytes = layout.getPointerSize();
    if (callbackOffset > total || pointerBytes > total - callbackOffset)
        return false;
    std::vector<std::pair<llvm::Value *, uint64_t>> pending{{&global, 0}};
    std::set<std::pair<llvm::Value *, uint64_t>> visited;
    while (!pending.empty()) {
        auto item = pending.back();
        pending.pop_back();
        if (!visited.insert(item).second)
            continue;
        auto *address = item.first;
        const uint64_t offset = item.second;
        for (auto *user : address->users()) {
            if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(user)) {
                llvm::APInt delta(layout.getIndexSizeInBits(gep->getPointerAddressSpace()), 0);
                if (gep->getPointerOperand() != address ||
                    !gep->accumulateConstantOffset(layout, delta) || delta.isNegative() ||
                    delta.getActiveBits() > 64 || delta.getZExtValue() > total - offset)
                    return false;
                pending.push_back({user, offset + delta.getZExtValue()});
            } else if (llvm::isa<llvm::BitCastOperator>(user)) {
                pending.push_back({user, offset});
            } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(user)) {
                auto width = layout.getTypeStoreSize(store->getValueOperand()->getType());
                if (store->getPointerOperand() != address || store->getValueOperand() == address ||
                    width.isScalable() || width.getFixedValue() > total - offset ||
                    (offset < callbackOffset + pointerBytes &&
                     callbackOffset < offset + width.getFixedValue()))
                    return false;
            } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(user)) {
                if (load->getPointerOperand() != address)
                    return false;
            } else if (auto *call = llvm::dyn_cast<llvm::CallBase>(user)) {
                auto *callee = call->getCalledFunction();
                if (!callee || callee->getName() != registration || call->arg_size() != 1 ||
                    call->getArgOperand(0) != address || offset != 0)
                    return false;
            } else {
                return false;
            }
        }
    }
    return true;
}

inline EntryResolution registeredEntries(llvm::CallBase &call) {
    EntryResolution result;
    auto *callee = call.getCalledFunction();
    if (!callee) {
        return result;
    }
    auto name = callee->getName();
    auto direct = [&](unsigned index, const char *context, const char *evidence,
                      const char *reason) {
        auto *target =
            index < call.arg_size() ? call.getArgOperand(index)->stripPointerCasts() : nullptr;
        if (auto *function = llvm::dyn_cast_or_null<llvm::Function>(target)) {
            result.entries.push_back({function, context, evidence});
        } else if (!llvm::isa_and_nonnull<llvm::ConstantPointerNull>(target)) {
            result.unknown.push_back(reason);
        }
    };
    if (name == "request_irq" || name == "request_threaded_irq" || name == "request_percpu_irq") {
        direct(1, "HARDIRQ", "IRQ_REGISTRATION_ARGUMENT", "IRQ_HANDLER_TARGET_UNRESOLVED");
        if (name == "request_threaded_irq") {
            direct(2, "IRQ_THREAD", "IRQ_THREAD_REGISTRATION_ARGUMENT",
                   "IRQ_THREAD_TARGET_UNRESOLVED");
        }
    } else if (name == "hrtimer_setup" || name == "hrtimer_setup_on_stack") {
        // 默认模式不推断上下文；显式 HARD/SOFT 也须匹配目标 API 和回调签名。
        if (!callee->isDeclaration() || callee->isWeakForLinker() || callee->isVarArg() ||
            callee->arg_size() != 4 || call.arg_size() != 4 || !call.getType()->isVoidTy() ||
            !call.getArgOperand(0)->getType()->isPointerTy() ||
            !call.getArgOperand(2)->getType()->isIntegerTy(32) ||
            !call.getArgOperand(3)->getType()->isIntegerTy(32)) {
            result.unknown.push_back("HRTIMER_SETUP_SIGNATURE_NOT_PROVEN");
            return result;
        }
        auto *mode = llvm::dyn_cast<llvm::ConstantInt>(call.getArgOperand(3));
        auto *target = llvm::dyn_cast<llvm::Function>(call.getArgOperand(1)->stripPointerCasts());
        if (!mode) {
            result.unknown.push_back("HRTIMER_MODE_NOT_CONSTANT");
        } else if ((mode->getZExtValue() & ~uint64_t(15)) || (mode->getZExtValue() & 12) == 12) {
            result.unknown.push_back("HRTIMER_MODE_CONFLICT_OR_UNSUPPORTED");
        } else if (!target || target->isVarArg() || target->arg_size() != 1 ||
                   !target->getReturnType()->isIntegerTy(32) ||
                   !target->getArg(0)->getType()->isPointerTy()) {
            result.unknown.push_back("HRTIMER_CALLBACK_TARGET_OR_SIGNATURE_UNRESOLVED");
        } else if (mode->getZExtValue() & 12) {
            RegisteredEntry entry{target, mode->getZExtValue() & 8 ? "HARDIRQ" : "SOFTIRQ",
                                  "HRTIMER_EXPLICIT_MODE_ARGUMENT"};
            entry.timerMode = mode->getZExtValue();
            result.entries.push_back(entry);
        } else {
            result.unknown.push_back("HRTIMER_CONTEXT_NOT_EXPLICIT");
        }
    } else if (name == "tick_switch_to_oneshot") {
        // clockevent 注册的是中断分发回调，不把调用注册函数的 TASK 上下文传给回调。
        auto *target =
            call.arg_size() == 1
                ? llvm::dyn_cast<llvm::Function>(call.getArgOperand(0)->stripPointerCasts())
                : nullptr;
        if (callee->isDeclaration() && !callee->isWeakForLinker() && !callee->isVarArg() &&
            callee->arg_size() == 1 && call.getType()->isIntegerTy(32) && target &&
            !target->isVarArg() && target->arg_size() == 1 && target->getReturnType()->isVoidTy() &&
            target->getArg(0)->getType()->isPointerTy()) {
            result.entries.push_back({target, "HARDIRQ", "CLOCKEVENT_ONESHOT_HANDLER_ARGUMENT"});
        } else {
            result.unknown.push_back("CLOCKEVENT_ONESHOT_HANDLER_SIGNATURE_OR_TARGET_UNRESOLVED");
        }
    } else if (name == "kthread_create_on_node" || name == "kthread_create_on_cpu") {
        direct(0, "TASK", "KTHREAD_REGISTRATION_ARGUMENT", "KTHREAD_TARGET_UNRESOLVED");
    } else if (name == "cpuidle_register_governor") {
        // select 经 governor 接口在 idle 调用路径执行；不是把初始化函数当回调入口。
        auto *descriptor =
            call.arg_size() == 1
                ? llvm::dyn_cast<llvm::GlobalVariable>(call.getArgOperand(0)->stripPointerCasts())
                : nullptr;
        auto offset = descriptor && descriptor->hasLocalLinkage() && descriptor->hasInitializer()
                          ? debugMemberOffset(*descriptor, "cpuidle_governor", "select")
                          : std::nullopt;
        auto *target = offset ? initializerFunction(descriptor->getInitializer(), *offset / 8,
                                                    call.getModule()->getDataLayout())
                              : nullptr;
        if (!callee->isDeclaration() || callee->isWeakForLinker() || callee->isVarArg() ||
            callee->arg_size() != 1 || !call.getType()->isIntegerTy(32) || !target ||
            target->isVarArg() || target->arg_size() != 3 ||
            !target->getReturnType()->isIntegerTy(32) ||
            !target->getArg(0)->getType()->isPointerTy() ||
            !target->getArg(1)->getType()->isPointerTy() ||
            !target->getArg(2)->getType()->isPointerTy()) {
            result.unknown.push_back("CPUIDLE_GOVERNOR_SELECT_DESCRIPTOR_OR_SIGNATURE_UNRESOLVED");
        } else if (!callbackSlotUnmodified(*descriptor, *offset / 8, name)) {
            result.unknown.push_back("CPUIDLE_GOVERNOR_CALLBACK_SLOT_MUTATION_OR_ESCAPE");
        } else {
            RegisteredEntry entry{target, "TASK", "CPUIDLE_GOVERNOR_SELECT_DEBUG_MEMBER",
                                  descriptor, *offset};
            entry.descriptorMember = "select";
            entry.cpuAffinity = "KERNEL_IDLE_CPU";
            entry.callbackSlotChecked = true;
            result.entries.push_back(entry);
        }
    } else if (name == "smpboot_register_percpu_thread") {
        auto *descriptor =
            call.arg_size() == 1
                ? llvm::dyn_cast<llvm::GlobalVariable>(call.getArgOperand(0)->stripPointerCasts())
                : nullptr;
        auto offset = descriptor && descriptor->hasInitializer()
                          ? debugMemberOffset(*descriptor, "smp_hotplug_thread", "thread_fn")
                          : std::nullopt;
        auto *function = offset ? initializerFunction(descriptor->getInitializer(), *offset / 8,
                                                      call.getModule()->getDataLayout())
                                : nullptr;
        if (function && function->arg_size() == 1 && function->getReturnType()->isVoidTy() &&
            function->getArg(0)->getType()->isIntegerTy(32)) {
            result.entries.push_back(
                {function, "TASK", "SMPBOOT_DEBUG_MEMBER", descriptor, *offset});
        } else {
            result.unknown.push_back("SMPBOOT_DESCRIPTOR_CALLBACK_UNRESOLVED");
        }
    }
    return result;
}

} // namespace percpu
