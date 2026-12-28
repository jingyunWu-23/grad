// 模块：按对象和字节区间传播指针槽来源，覆盖及未知别名必须使旧事实失效。
#pragma once

#include <llvm/IR/CFG.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <llvm/IR/Module.h>
#include <llvm/IR/Operator.h>
#include <map>
#include <optional>
#include <set>
#include <vector>
#include "MemoryEffects.h"

namespace percpu {

struct SlotTargets {
    std::set<llvm::Value *> values;
    bool supported = false;
    bool mayBeUninitialized = false;
};

class MemorySlots {
  public:
    // 不逃逸 alloca 的固定字节区间可强更新；相邻字段互不覆盖。
    static SlotTargets storedPointers(llvm::LoadInst &load) {
        return load.getType()->isPointerTy() ? storedValues(load) : SlotTargets{};
    }

    static SlotTargets storedValues(llvm::LoadInst &load) {
        const auto &layout = load.getModule()->getDataLayout();
        auto location = address(load.getPointerOperand(), layout);
        if (!location || (!load.getType()->isPointerTy() && !load.getType()->isIntegerTy()) ||
            load.isVolatile() || load.isAtomic() || !isPrivateSlot(*location->root, layout)) {
            return {};
        }
        auto width = layout.getTypeStoreSize(load.getType()).getFixedValue();
        using Definitions = std::set<llvm::Value *>;
        std::map<llvm::BasicBlock *, Definitions> exits;
        std::set<llvm::BasicBlock *> reachable;
        auto *entry = &load.getFunction()->getEntryBlock();
        reachable.insert(entry);
        bool changed = true;
        while (changed) {
            changed = false;
            for (auto &block : *load.getFunction()) {
                Definitions state;
                bool reached = &block == entry;
                if (reached) {
                    state.insert(nullptr);
                }
                for (auto *predecessor : llvm::predecessors(&block)) {
                    if (reachable.count(predecessor)) {
                        reached = true;
                        auto &incoming = exits[predecessor];
                        state.insert(incoming.begin(), incoming.end());
                    }
                }
                if (!reached) {
                    continue;
                }
                for (auto &instruction : block) {
                    transfer(instruction, *location, width, load.getType(), layout, state);
                }
                changed |= reachable.insert(&block).second;
                if (exits[&block] != state) {
                    exits[&block] = std::move(state);
                    changed = true;
                }
            }
        }
        Definitions state;
        auto *block = load.getParent();
        if (!reachable.count(block)) {
            return {};
        }
        if (block == entry) {
            state.insert(nullptr);
        }
        for (auto *predecessor : llvm::predecessors(block)) {
            if (reachable.count(predecessor)) {
                auto &incoming = exits[predecessor];
                state.insert(incoming.begin(), incoming.end());
            }
        }
        for (auto &instruction : *block) {
            if (&instruction == &load) {
                break;
            }
            transfer(instruction, *location, width, load.getType(), layout, state);
        }
        SlotTargets result;
        result.supported = true;
        result.mayBeUninitialized = state.erase(nullptr) != 0;
        result.values = std::move(state);
        return result;
    }

  private:
    struct Address {
        llvm::AllocaInst *root;
        int64_t offset;
    };

    static std::optional<Address> address(llvm::Value *value, const llvm::DataLayout &layout) {
        int64_t offset = 0;
        while (true) {
            if (auto *slot = llvm::dyn_cast<llvm::AllocaInst>(value)) {
                return Address{slot, offset};
            }
            if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(value)) {
                llvm::APInt delta(layout.getIndexSizeInBits(gep->getPointerAddressSpace()), 0);
                if (!gep->accumulateConstantOffset(layout, delta)) {
                    return std::nullopt;
                }
                llvm::APInt total(delta.getBitWidth(), offset, true);
                offset = (total + delta).getSExtValue();
                value = gep->getPointerOperand();
            } else if (auto *cast = llvm::dyn_cast<llvm::BitCastOperator>(value)) {
                value = cast->getOperand(0);
            } else {
                return std::nullopt;
            }
        }
    }

    static void write(llvm::Value *destination, llvm::Value *value, llvm::Type *type,
                      const Address &slot, uint64_t width, llvm::Type *expectedType,
                      const llvm::DataLayout &layout, std::set<llvm::Value *> &state) {
        auto target = address(destination, layout);
        if (!target || target->root != slot.root) {
            return;
        }
        auto size = layout.getTypeStoreSize(type);
        if (size.isScalable()) {
            state = {nullptr};
            return;
        }
        llvm::APInt start(128, target->offset, true),
            end = start + llvm::APInt(128, size.getFixedValue());
        llvm::APInt slotStart(128, slot.offset, true),
            slotEnd = slotStart + llvm::APInt(128, width);
        if (end.sle(slotStart) || slotEnd.sle(start)) {
            return;
        }
        // 部分覆盖或不兼容类型写不能保留旧的精确值定义。
        state =
            target->offset == slot.offset && size.getFixedValue() == width && type == expectedType
                ? std::set<llvm::Value *>{value}
                : std::set<llvm::Value *>{nullptr};
    }

    static bool lifetimeMarker(const llvm::CallBase &call) {
        return call.getIntrinsicID() == llvm::Intrinsic::lifetime_start ||
               call.getIntrinsicID() == llvm::Intrinsic::lifetime_end;
    }

    static void transfer(llvm::Instruction &instruction, const Address &slot, uint64_t width,
                         llvm::Type *expectedType, const llvm::DataLayout &layout,
                         std::set<llvm::Value *> &state) {
        if (&instruction == slot.root) {
            state = {nullptr};
        } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&instruction)) {
            write(store->getPointerOperand(), store->getValueOperand(),
                  store->getValueOperand()->getType(), slot, width, expectedType, layout, state);
        } else if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
            if (lifetimeMarker(*call)) {
                for (auto &argument : call->args()) {
                    auto target = address(argument.get(), layout);
                    if (target && target->root == slot.root) {
                        state = {nullptr};
                    }
                }
            } else if (auto effects = MemoryEffects::instantiate(*call)) {
                for (const auto &effect : *effects) {
                    write(effect.destination, effect.value, effect.value->getType(), slot, width,
                          expectedType, layout, state);
                }
            }
        }
    }

    static bool isPrivateSlot(llvm::AllocaInst &slot, const llvm::DataLayout &layout) {
        std::vector<llvm::Value *> pending{&slot};
        std::set<llvm::Value *> visited;
        while (!pending.empty()) {
            auto *pointer = pending.back();
            pending.pop_back();
            if (!visited.insert(pointer).second) {
                continue;
            }
            for (auto *user : pointer->users()) {
                if (auto *gep = llvm::dyn_cast<llvm::GetElementPtrInst>(user)) {
                    if (gep->getPointerOperand() == pointer && address(gep, layout)) {
                        pending.push_back(gep);
                        continue;
                    }
                }
                if (auto *cast = llvm::dyn_cast<llvm::BitCastInst>(user)) {
                    pending.push_back(cast);
                    continue;
                }
                if (auto *read = llvm::dyn_cast<llvm::LoadInst>(user)) {
                    if (read->getPointerOperand() == pointer && !read->isVolatile() &&
                        !read->isAtomic()) {
                        continue;
                    }
                }
                if (auto *store = llvm::dyn_cast<llvm::StoreInst>(user)) {
                    auto escaped = address(store->getValueOperand(), layout);
                    if (store->getPointerOperand() == pointer &&
                        (!escaped || escaped->root != &slot) && !store->isVolatile() &&
                        !store->isAtomic()) {
                        continue;
                    }
                }
                if (auto *call = llvm::dyn_cast<llvm::CallBase>(user)) {
                    if (lifetimeMarker(*call)) {
                        continue;
                    }
                    if (auto effects = MemoryEffects::instantiate(*call)) {
                        bool escapes = false;
                        for (const auto &effect : *effects) {
                            auto value = address(effect.value, layout);
                            escapes |= value && value->root == &slot;
                        }
                        if (!escapes) {
                            continue;
                        }
                    }
                }
                return false;
            }
        }
        return true;
    }
};

} // namespace percpu
