// 模块：提取实际 IR 中受限的 seqcount 写区间与成功读取守卫，不推断全函数可达性。
#pragma once
#include <llvm/Analysis/ValueTracking.h>
#include <llvm/IR/Dominators.h>
#include "ResourceFlow.h"

namespace percpu {

// 只接受同一个 SSA 基址的常量字段偏移，不把两个可能相等的指针当作同实例。
inline bool seqField(llvm::Value *pointer, llvm::Value *base, int64_t expected,
                     const llvm::DataLayout &layout) {
    int64_t offset = 0;
    return llvm::GetPointerBaseWithConstantOffset(pointer, offset, layout) == base && offset == expected;
}

// 精确识别无 poison 算术标记的 sequence = load(sequence) + 1。
inline llvm::LoadInst *seqIncrement(llvm::StoreInst &store) {
    auto *add = llvm::dyn_cast<llvm::BinaryOperator>(store.getValueOperand());
    if (!add || add->getOpcode() != llvm::Instruction::Add || add->hasNoUnsignedWrap() || add->hasNoSignedWrap())
        return nullptr;
    auto *load = llvm::dyn_cast<llvm::LoadInst>(add->getOperand(0));
    auto *one = llvm::dyn_cast<llvm::ConstantInt>(add->getOperand(1));
    if (!load || !one || !one->equalsInt(1) || load->isAtomic() || store.isAtomic() ||
        !load->getType()->isIntegerTy(32) || load->getPointerOperand() != store.getPointerOperand() ||
        load->getParent() != store.getParent())
        return nullptr;
    auto next = std::next(load->getIterator());
    for (; next != store.getParent()->end() && &*next != &store; ++next)
        if (next->mayHaveSideEffects())
            return nullptr;
    if (next == store.getParent()->end())
        return nullptr;
    return load;
}

// 这里只认可空汇编编译器内存屏障，未知汇编、调用和原子语义不进入区间证明。
inline bool seqBarrier(llvm::Instruction &instruction) {
    auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction);
    auto *assembly = call ? llvm::dyn_cast<llvm::InlineAsm>(call->getCalledOperand()) : nullptr;
    return assembly && llvm::StringRef(assembly->getAsmString()).trim().empty() &&
           assembly->getConstraintString() == "~{memory},~{dirflag},~{fpsr},~{flags}";
}

// 检查起始序列读取的偶数分支直接进入 payload 块。
inline bool seqEvenGate(llvm::LoadInst *load, llvm::BasicBlock *payload) {
    auto *branch = llvm::dyn_cast<llvm::CondBrInst>(load->getParent()->getTerminator());
    auto *compare = branch ? llvm::dyn_cast<llvm::ICmpInst>(branch->getCondition()) : nullptr;
    if (!compare || compare->getPredicate() != llvm::CmpInst::ICMP_EQ || branch->getSuccessor(0) != payload)
        return false;
    auto *mask = llvm::dyn_cast<llvm::BinaryOperator>(compare->getOperand(0));
    auto *zero = llvm::dyn_cast<llvm::ConstantInt>(compare->getOperand(1));
    auto *one = mask ? llvm::dyn_cast<llvm::ConstantInt>(mask->getOperand(1)) : nullptr;
    if (!(mask && mask->getOpcode() == llvm::Instruction::And && mask->getOperand(0) == load &&
          zero && zero->isZero() && one && one->equalsInt(1)))
        return false;
    bool barrier = false;
    for (auto next = std::next(load->getIterator()); &*next != branch; ++next) {
        if (seqBarrier(*next))
            barrier = true;
        else if (next->mayHaveSideEffects())
            return false;
    }
    return barrier;
}

// payload 只能在成功分支后被外部使用；失败尝试不得发布数据或控制可见副作用。
inline bool seqAcceptedUses(llvm::Value *value, llvm::BasicBlock *region, llvm::BasicBlock *accepted,
                            llvm::DominatorTree &dominators, std::set<llvm::Value *> &seen) {
    if (!seen.insert(value).second)
        return true;
    if (seen.size() > 128)
        return false;
    for (auto *user : value->users()) {
        auto *instruction = llvm::dyn_cast<llvm::Instruction>(user);
        if (!instruction)
            return false;
        if (dominators.dominates(accepted, instruction->getParent()))
            continue;
        if (instruction->getParent() != region || instruction->isTerminator() || instruction->mayHaveSideEffects() ||
            !seqAcceptedUses(instruction, region, accepted, dominators, seen))
            return false;
    }
    return true;
}

// 导出固定三字段样本协议的真实站点；这里只证明局部结构，不处理任意 seqcount 实现。
inline llvm::json::Array seqcountRegions(llvm::Function &function, const FlowPositions &positions) {
    llvm::json::Array result;
    const auto &layout = function.getParent()->getDataLayout();
    llvm::DominatorTree dominators(function);
    for (auto &block : function) {
        for (auto &instruction : block) {
            auto *beginStore = llvm::dyn_cast<llvm::StoreInst>(&instruction);
            if (!beginStore || !seqIncrement(*beginStore))
                continue;
            int64_t offset = 0;
            auto *base = llvm::GetPointerBaseWithConstantOffset(beginStore->getPointerOperand(), offset, layout);
            if (offset != 0)
                continue;
            llvm::json::Array steps;
            steps.push_back(llvm::json::Object{{"role", "BEGIN_READ"}, {"site", flowSite(*seqIncrement(*beginStore), positions)}});
            steps.push_back(llvm::json::Object{{"role", "BEGIN_WRITE"}, {"site", flowSite(*beginStore, positions)}});
            unsigned payload = 0, barriers = 0;
            bool valid = true, barrierAfterPayload = false;
            for (auto next = std::next(beginStore->getIterator()); next != block.end(); ++next) {
                auto &current = *next;
                if (seqBarrier(current)) {
                    ++barriers;
                    barrierAfterPayload |= payload == 3;
                    steps.push_back(llvm::json::Object{{"role", "BARRIER"}, {"site", flowSite(current, positions)}});
                } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&current)) {
                    if (auto *load = seqIncrement(*store); load && store->getPointerOperand() == beginStore->getPointerOperand()) {
                        if (valid && payload == 3 && barriers >= 2 && barrierAfterPayload) {
                            steps.push_back(llvm::json::Object{{"role", "END_READ"}, {"site", flowSite(*load, positions)}});
                            steps.push_back(llvm::json::Object{{"role", "END_WRITE"}, {"site", flowSite(*store, positions)}});
                            result.push_back(llvm::json::Object{{"model", "SEQCOUNT_REGION_V1"}, {"kind", "WRITER"},
                                {"sequence_base", flowValue(base, {}, positions)}, {"steps", std::move(steps)}});
                        }
                        break;
                    }
                    if (payload >= 3 || !store->getValueOperand()->getType()->isIntegerTy(64) || store->isAtomic() ||
                        !seqField(store->getPointerOperand(), base, 8 * (payload + 1), layout) || !barriers) {
                        valid = false;
                        break;
                    }
                    steps.push_back(llvm::json::Object{{"role", "PAYLOAD_WRITE"}, {"offset", int64_t(8 * ++payload)},
                                                      {"site", flowSite(current, positions)}});
                } else if (current.mayHaveSideEffects() && !llvm::isa<llvm::LoadInst>(current)) {
                    break;
                }
            }
        }
        auto *branch = llvm::dyn_cast<llvm::CondBrInst>(block.getTerminator());
        auto *compare = branch ? llvm::dyn_cast<llvm::ICmpInst>(branch->getCondition()) : nullptr;
        if (!compare || compare->getPredicate() != llvm::CmpInst::ICMP_EQ)
            continue;
        auto *retry = llvm::dyn_cast<llvm::LoadInst>(compare->getOperand(0));
        auto *begin = llvm::dyn_cast<llvm::PHINode>(compare->getOperand(1));
        if (!retry || !begin || retry->getParent() != &block || begin->getParent() != &block ||
            !retry->getType()->isIntegerTy(32) || retry->isAtomic() || !begin->getNumIncomingValues())
            continue;
        int64_t offset = 0;
        auto *base = llvm::GetPointerBaseWithConstantOffset(retry->getPointerOperand(), offset, layout);
        if (offset != 0)
            continue;
        llvm::json::Array steps;
        bool valid = true, retryTarget = false;
        for (unsigned index = 0; index < begin->getNumIncomingValues(); ++index) {
            auto *load = llvm::dyn_cast<llvm::LoadInst>(begin->getIncomingValue(index));
            if (!load || load->isAtomic() || !seqField(load->getPointerOperand(), base, 0, layout) ||
                load->getParent() != begin->getIncomingBlock(index) || !seqEvenGate(load, &block)) {
                valid = false;
                break;
            }
            retryTarget |= branch->getSuccessor(1) == load->getParent();
            steps.push_back(llvm::json::Object{{"role", "BEGIN_READ"}, {"site", flowSite(*load, positions)}});
        }
        unsigned payload = 0, barriers = 0;
        bool barrierAfterPayload = false;
        for (auto &current : block) {
            if (&current == retry)
                break;
            if (seqBarrier(current)) {
                ++barriers;
                barrierAfterPayload |= payload == 3;
                steps.push_back(llvm::json::Object{{"role", "BARRIER"}, {"site", flowSite(current, positions)}});
            } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(&current)) {
                std::set<llvm::Value *> seen;
                if (payload >= 3 || load->isAtomic() || !load->getType()->isIntegerTy(64) ||
                    !seqField(load->getPointerOperand(), base, 8 * (payload + 1), layout) ||
                    !seqAcceptedUses(load, &block, branch->getSuccessor(0), dominators, seen)) {
                    valid = false;
                    break;
                }
                steps.push_back(llvm::json::Object{{"role", "PAYLOAD_READ"}, {"offset", int64_t(8 * ++payload)},
                                                  {"site", flowSite(current, positions)}});
            } else if (current.mayHaveSideEffects()) {
                valid = false;
                break;
            }
        }
        for (auto next = std::next(retry->getIterator()); &*next != branch; ++next)
            if (next->mayHaveSideEffects())
                valid = false;
        if (valid && retryTarget && payload == 3 && barriers && barrierAfterPayload) {
            steps.push_back(llvm::json::Object{{"role", "RETRY_READ"}, {"site", flowSite(*retry, positions)}});
            steps.push_back(llvm::json::Object{{"role", "SUCCESS_GUARD"}, {"site", flowSite(*branch, positions)}});
            result.push_back(llvm::json::Object{{"model", "SEQCOUNT_REGION_V1"}, {"kind", "READER"},
                {"sequence_base", flowValue(base, {}, positions)}, {"steps", std::move(steps)},
                {"accepted_uses_dominated_by_success", true}});
        }
    }
    return result;
}
} // namespace percpu
