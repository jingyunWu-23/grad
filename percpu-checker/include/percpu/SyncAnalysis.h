// 模块：连接 CFG 与调用上下文的同步状态，未知入口和不透明效果不得补造保护。
#pragma once

#include <llvm/IR/CFG.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/IntrinsicInst.h>
#include <algorithm>
#include <map>
#include <optional>
#include <memory>
#include <set>
#include "AddressFacts.h"
#include "ArchitectureSync.h"
#include "MemoryAccess.h"
#include "SyncSummary.h"

namespace percpu {

// 深度表示所有已分析路径都具备的最小保护层数；零不表示任务可迁移。
class SyncAnalysis {
  public:
    explicit SyncAnalysis(ProvenanceCache *shared = nullptr, bool retainContexts = false)
        : provenance(shared ? *shared : localProvenance), retainContexts(retainContexts) {
    }

    void analyze(llvm::Function &function) {
        if (function.isDeclaration()) {
            return;
        }
        SyncFact input;
        PointerSafety safety;
        for (auto &argument : function.args()) {
            if (argument.getType()->isIntegerTy()) {
                input.saved[&argument] = IRQState::Unknown;
            }
            safety[&argument] = false;
        }
        uint64_t contextIndex = 0;
        SyncContext context{0,
                            0,
                            0,
                            IRQState::Unknown,
                            std::vector<IRQState>(function.arg_size(), IRQState::Unknown),
                            std::vector<bool>(function.arg_size(), false)};
        if (retainContexts) {
            auto *cached = summaries.find(function, context);
            contextIndex = cached ? cached->contextIndex : nextContext++;
            roots[&function] = contextIndex;
        }
        activeCalls.insert(&function);
        auto result = evaluateBody(function, input, safety, true, contextIndex);
        activeCalls.erase(&function);
        if (retainContexts) {
            summaries.remember(function, context, std::move(result));
        }
    }

    const SyncFact &at(const llvm::Instruction &instruction) const {
        auto found = states.find(&instruction);
        return found == states.end() ? unknown : found->second;
    }

    SyncFact after(llvm::Instruction &instruction) {
        auto state = at(instruction);
        apply(instruction, state, recordedSafety[instruction.getFunction()]);
        return state;
    }

    // 在独立分析器中记录被调逐点事实，不覆盖调用者或原始函数的 Unknown 入口记录。
    bool analyzeAtCall(llvm::CallBase &call, const SyncFact &caller) {
        auto *function = call.getCalledFunction();
        if (!llvm::isa<llvm::CallInst>(call) || !function || function->isDeclaration() ||
            function->isVarArg() || function->hasWeakLinkage() || function == call.getFunction()) {
            return false;
        }
        activeCalls.insert(call.getFunction());
        auto result = evaluateCall(call, caller, {}, true);
        activeCalls.erase(call.getFunction());
        return result.hasExit;
    }

    std::unique_ptr<SyncAnalysis> contextForCall(llvm::CallBase &call) {
        auto context = std::make_unique<SyncAnalysis>(&provenance);
        if (!context->analyzeAtCall(call, at(call))) {
            return nullptr;
        }
        return context;
    }

    bool pinningContinuous(llvm::Instruction &instruction) const {
        auto found = continuity.find(&instruction);
        return found != continuity.end() && found->second;
    }

    uint64_t rootContext(llvm::Function &function) const {
        auto found = roots.find(&function);
        return found == roots.end() ? 0 : found->second;
    }

    template <typename Visitor> void visitContexts(Visitor visitor) const {
        summaries.visit(visitor);
    }

    uint64_t summaryQueries() const {
        return summaries.queries;
    }
    uint64_t summaryComputations() const {
        return summaries.computations;
    }

    uint64_t flagTraceBudgetHits() const {
        return flagBudgetHits;
    }

  private:
    using PointerSafety = std::map<const llvm::Value *, bool>;
    std::map<const llvm::Function *, PointerSafety> recordedSafety;
    std::map<const llvm::Instruction *, SyncFact> states;
    std::map<const llvm::Instruction *, bool> continuity;
    SyncFact unknown;
    SyncSummaries summaries;
    std::set<llvm::Function *> activeCalls;
    ProvenanceCache localProvenance;
    ProvenanceCache &provenance;
    bool retainContexts;
    uint64_t nextContext = 1;
    uint64_t flagBudgetHits = 0;
    std::map<llvm::Function *, uint64_t> roots;

    static bool pinned(const SyncFact &state) {
        return state.preempt || state.migrate;
    }

    static void invalidate(SyncFact &state) {
        // 已保存的 SSA flags 是不可变值，未知调用不能改写这些快照。
        state.preempt = state.migrate = state.bh = 0;
        state.irq = IRQState::Unknown;
    }

    static SyncFact merge(SyncFact left, const SyncFact &right) {
        left.preempt = std::min(left.preempt, right.preempt);
        left.migrate = std::min(left.migrate, right.migrate);
        left.bh = std::min(left.bh, right.bh);
        if (left.irq != right.irq) {
            left.irq = IRQState::Unknown;
        }
        for (auto it = left.saved.begin(); it != left.saved.end();) {
            auto found = right.saved.find(it->first);
            if (found == right.saved.end() || found->second != it->second) {
                it = left.saved.erase(it);
            } else {
                ++it;
            }
        }
        return left;
    }

    IRQState flagsBit(llvm::Value *value, const SyncFact &state, std::set<llvm::Value *> &active,
                      unsigned &remaining) {
        if (!remaining) {
            return IRQState::Unknown;
        }
        --remaining;
        auto saved = state.saved.find(value);
        if (saved != state.saved.end()) {
            return saved->second;
        }
        if (!active.insert(value).second) {
            return IRQState::Unknown;
        }
        IRQState result = IRQState::Unknown;
        if (auto *constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
            result = constant->getBitWidth() > 9 && constant->getValue()[9] ? IRQState::Enabled
                                                                            : IRQState::Disabled;
        } else if (auto *load = llvm::dyn_cast<llvm::LoadInst>(value)) {
            const auto &targets = provenance.storedValues(*load);
            bool first = true;
            if (targets.supported && !targets.mayBeUninitialized) {
                for (auto *stored : targets.values) {
                    auto flag = flagsBit(stored, state, active, remaining);
                    if (first) {
                        result = flag;
                        first = false;
                    } else if (result != flag) {
                        result = IRQState::Unknown;
                        break;
                    }
                }
            }
        } else if (auto *select = llvm::dyn_cast<llvm::SelectInst>(value)) {
            auto left = flagsBit(select->getTrueValue(), state, active, remaining);
            auto right = flagsBit(select->getFalseValue(), state, active, remaining);
            result = left == right ? left : IRQState::Unknown;
        } else if (auto *phi = llvm::dyn_cast<llvm::PHINode>(value)) {
            bool first = true;
            for (auto &incoming : phi->incoming_values()) {
                auto flag = flagsBit(incoming.get(), state, active, remaining);
                if (first) {
                    result = flag;
                    first = false;
                } else if (result != flag) {
                    result = IRQState::Unknown;
                    break;
                }
            }
        } else if (auto *cast = llvm::dyn_cast<llvm::CastInst>(value)) {
            if (cast->getType()->isIntegerTy() && cast->getType()->getIntegerBitWidth() >= 10 &&
                cast->getOperand(0)->getType()->isIntegerTy()) {
                auto width = cast->getOperand(0)->getType()->getIntegerBitWidth();
                if (width >= 10) {
                    result = flagsBit(cast->getOperand(0), state, active, remaining);
                } else if (cast->getOpcode() == llvm::Instruction::ZExt) {
                    result = IRQState::Disabled;
                }
            }
        } else if (auto *binary = llvm::dyn_cast<llvm::BinaryOperator>(value)) {
            for (unsigned side : {0u, 1u}) {
                auto *constant = llvm::dyn_cast<llvm::ConstantInt>(binary->getOperand(side));
                if (!constant || constant->getBitWidth() <= 9) {
                    continue;
                }
                bool bit = constant->getValue()[9];
                auto other = flagsBit(binary->getOperand(1 - side), state, active, remaining);
                if (binary->getOpcode() == llvm::Instruction::And) {
                    result = bit ? other : IRQState::Disabled;
                } else if (binary->getOpcode() == llvm::Instruction::Or) {
                    result = bit ? IRQState::Enabled : other;
                } else if (binary->getOpcode() == llvm::Instruction::Xor) {
                    result = !bit || other == IRQState::Unknown ? other
                             : other == IRQState::Enabled       ? IRQState::Disabled
                                                                : IRQState::Enabled;
                }
                break;
            }
        }
        active.erase(value);
        return result;
    }

    IRQState flagsBit(llvm::Value *value, const SyncFact &state) {
        // 路径汇合可反复访问同一 SSA 子图；截断后不能据部分结果断言 IRQ 状态。
        std::set<llvm::Value *> active;
        unsigned remaining = 512;
        auto result = flagsBit(value, state, active, remaining);
        if (!remaining) {
            ++flagBudgetHits;
            return IRQState::Unknown;
        }
        return result;
    }

    std::optional<bool> branchValue(llvm::Value *value, const SyncFact &state) {
        if (auto *constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
            return !constant->isZero();
        }
        auto *comparison = llvm::dyn_cast<llvm::ICmpInst>(value);
        if (!comparison || (comparison->getPredicate() != llvm::ICmpInst::ICMP_EQ &&
                            comparison->getPredicate() != llvm::ICmpInst::ICMP_NE)) {
            return std::nullopt;
        }
        for (unsigned side : {0u, 1u}) {
            auto *zero = llvm::dyn_cast<llvm::ConstantInt>(comparison->getOperand(side));
            auto *mask = llvm::dyn_cast<llvm::BinaryOperator>(comparison->getOperand(1 - side));
            if (!zero || !zero->isZero() || !mask || mask->getOpcode() != llvm::Instruction::And) {
                continue;
            }
            for (unsigned operand : {0u, 1u}) {
                auto *bit = llvm::dyn_cast<llvm::ConstantInt>(mask->getOperand(operand));
                if (!bit || !bit->equalsInt(512)) {
                    continue;
                }
                auto flag = flagsBit(mask->getOperand(1 - operand), state);
                if (flag != IRQState::Unknown) {
                    bool enabled = flag == IRQState::Enabled;
                    return comparison->getPredicate() == llvm::ICmpInst::ICMP_NE ? enabled
                                                                                 : !enabled;
                }
            }
        }
        return std::nullopt;
    }

    std::optional<SyncFact> incoming(llvm::BasicBlock &block, llvm::Function &function,
                                     const SyncFact &entry,
                                     const std::map<llvm::BasicBlock *, SyncFact> &exits) {
        std::optional<SyncFact> result;
        if (&block == &function.getEntryBlock()) {
            result = entry;
        }
        for (auto *predecessor : llvm::predecessors(&block)) {
            auto found = exits.find(predecessor);
            if (found == exits.end()) {
                continue;
            }
            if (auto *branch = llvm::dyn_cast<llvm::CondBrInst>(predecessor->getTerminator())) {
                auto condition = branchValue(branch->getCondition(), found->second);
                if (condition && branch->getSuccessor(*condition ? 0 : 1) != &block) {
                    continue;
                }
            }
            result = result ? merge(*result, found->second) : found->second;
        }
        return result;
    }

    bool safePointer(llvm::Value *pointer, const PointerSafety &safety) {
        auto bound = safety.find(pointer);
        if (bound != safety.end()) {
            return bound->second;
        }
        if (llvm::isa<llvm::AllocaInst>(pointer)) {
            return true;
        }
        if (auto *global = llvm::dyn_cast<llvm::GlobalVariable>(pointer)) {
            return !isCPUControlGlobal(*global);
        }
        if (auto *gep = llvm::dyn_cast<llvm::GEPOperator>(pointer)) {
            return safePointer(gep->getPointerOperand(), safety);
        }
        if (auto *cast = llvm::dyn_cast<llvm::BitCastOperator>(pointer)) {
            return safePointer(cast->getOperand(0), safety);
        }
        if (auto *instruction = llvm::dyn_cast<llvm::Instruction>(pointer)) {
            AddressAnalysis analysis(instruction->getModule()->getDataLayout(), &provenance);
            auto facts = analysis.trace(pointer);
            if (!analysis.isIncomplete() && !analysis.hasAlternatives() && !facts.empty()) {
                return std::all_of(facts.begin(), facts.end(), [](const AddressFact &fact) {
                    return fact.offsetKnown && !isCPUControlGlobal(*fact.resource);
                });
            }
        }
        return false;
    }

    SyncEvaluation evaluateBody(llvm::Function &function, const SyncFact &entry,
                                const PointerSafety &safety, bool record,
                                uint64_t contextIndex = 0) {
        if (record) {
            recordedSafety[&function] = safety;
        }
        std::map<llvm::BasicBlock *, SyncFact> exits;
        bool changed = true;
        while (changed) {
            changed = false;
            for (auto &block : function) {
                auto input = incoming(block, function, entry, exits);
                if (!input) {
                    changed |= exits.erase(&block) != 0;
                    continue;
                }
                auto state = *input;
                for (auto &instruction : block) {
                    apply(instruction, state, safety);
                }
                auto old = exits.find(&block);
                if (old == exits.end() || !(old->second == state)) {
                    exits[&block] = std::move(state);
                    changed = true;
                }
            }
        }
        SyncEvaluation result;
        result.contextIndex = contextIndex;
        result.pinningThroughout = pinned(entry);
        for (auto &block : function) {
            auto input = incoming(block, function, entry, exits);
            if (!input) {
                continue;
            }
            auto state = *input;
            for (auto &instruction : block) {
                if (record) {
                    states[&instruction] = state;
                }
                if (retainContexts &&
                    (memoryAccess(instruction).address || llvm::isa<llvm::CallBase>(instruction))) {
                    result.sites.push_back(
                        {&instruction, {state.preempt, state.migrate, state.bh, state.irq}});
                }
                uint64_t childContext = 0;
                bool continuous = apply(instruction, state, safety, &childContext);
                if (retainContexts) {
                    if (auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction)) {
                        result.children[call] = childContext;
                    }
                }
                result.pinningThroughout &= continuous;
                if (record) {
                    continuity[&instruction] = continuous;
                }
                if (auto *returned = llvm::dyn_cast<llvm::ReturnInst>(&instruction)) {
                    auto flag = returned->getReturnValue()
                                    ? flagsBit(returned->getReturnValue(), state)
                                    : IRQState::Unknown;
                    if (!result.hasExit) {
                        result.exit = state;
                        result.returnedFlags = flag;
                    } else {
                        result.exit = merge(result.exit, state);
                        if (result.returnedFlags != flag) {
                            result.returnedFlags = IRQState::Unknown;
                        }
                    }
                    result.hasExit = true;
                }
            }
        }
        result.exit.saved.clear();
        if (!result.hasExit) {
            result.pinningThroughout = false;
        }
        return result;
    }

    SyncEvaluation evaluateCall(llvm::CallBase &call, const SyncFact &caller,
                                const PointerSafety &callerSafety, bool record = false) {
        SyncEvaluation unknownResult;
        auto *function = call.getCalledFunction();
        if (!function || function->isDeclaration() || function->isVarArg() ||
            function->hasWeakLinkage() || activeCalls.count(function)) {
            return unknownResult;
        }
        std::vector<IRQState> arguments;
        std::vector<bool> pointers;
        SyncFact input;
        input.preempt = caller.preempt;
        input.migrate = caller.migrate;
        input.bh = caller.bh;
        input.irq = caller.irq;
        PointerSafety safety;
        for (auto &argument : function->args()) {
            auto *actual = call.getArgOperand(argument.getArgNo());
            auto flag =
                argument.getType()->isIntegerTy() ? flagsBit(actual, caller) : IRQState::Unknown;
            auto safe = argument.getType()->isPointerTy() && safePointer(actual, callerSafety);
            arguments.push_back(flag);
            pointers.push_back(safe);
            if (argument.getType()->isIntegerTy()) {
                input.saved[&argument] = flag;
            }
            safety[&argument] = safe;
        }
        SyncContext context{input.preempt, input.migrate, input.bh, input.irq, arguments, pointers};
        if (!record) {
            if (auto *cached = summaries.find(*function, context)) {
                return cached->projected();
            }
        }
        activeCalls.insert(function);
        auto result =
            evaluateBody(*function, input, safety, record, retainContexts ? nextContext++ : 0);
        activeCalls.erase(function);
        return summaries.remember(*function, context, std::move(result)).projected();
    }

    bool apply(llvm::Instruction &instruction, SyncFact &state, const PointerSafety &safety,
               uint64_t *childContext = nullptr) {
        bool continuous = pinned(state);
        applyEffect(instruction, state, safety, continuous, childContext);
        return continuous && pinned(state);
    }

    static void decrement(unsigned &depth) {
        if (depth) {
            --depth;
        }
    }

    void applyEffect(llvm::Instruction &instruction, SyncFact &state, const PointerSafety &safety,
                     bool &continuous, uint64_t *childContext) {
        auto *call = llvm::dyn_cast<llvm::CallBase>(&instruction);
        if (!call) {
            auto memory = memoryAccess(instruction);
            if (memory.address && memory.operation != "read" &&
                !safePointer(memory.address, safety)) {
                state.preempt = state.migrate = state.bh = 0;
            }
            return;
        }
        auto architecture = architectureSync(*call);
        if (architecture != ArchitectureSync::Unknown) {
            if (architecture == ArchitectureSync::IRQDisable) {
                state.irq = IRQState::Disabled;
            } else if (architecture == ArchitectureSync::IRQEnable) {
                state.irq = IRQState::Enabled;
            } else if (architecture == ArchitectureSync::SaveFlags) {
                state.saved[call] = state.irq;
            } else if (architecture == ArchitectureSync::PreemptDisable) {
                ++state.preempt;
            } else if (architecture == ArchitectureSync::PreemptEnable) {
                decrement(state.preempt);
            }
            return;
        }
        auto *function = call->getCalledFunction();
        if (!function) {
            invalidate(state);
            return;
        }
        auto name = function->getName();
        if (name == "preempt_disable" || name == "get_cpu" || name == "get_cpu_ptr") {
            ++state.preempt;
        } else if (name == "preempt_enable" || name == "put_cpu" || name == "put_cpu_ptr") {
            decrement(state.preempt);
        } else if (name == "this_cpu_ptr" || name == "raw_cpu_ptr" || name == "per_cpu_ptr") {
        } else if (name == "migrate_disable") {
            ++state.migrate;
        } else if (name == "migrate_enable") {
            decrement(state.migrate);
        } else if (name == "local_bh_disable") {
            ++state.bh;
        } else if (name == "local_bh_enable") {
            decrement(state.bh);
        } else if (name == "local_irq_disable") {
            state.irq = IRQState::Disabled;
        } else if (name == "local_irq_enable") {
            state.irq = IRQState::Enabled;
        } else if (name == "local_irq_save" && !call->getType()->isVoidTy()) {
            state.saved[call] = state.irq;
            state.irq = IRQState::Disabled;
        } else if (name == "local_irq_restore" && call->arg_size() == 1) {
            state.irq = flagsBit(call->getArgOperand(0), state);
        } else if (call->getIntrinsicID() == llvm::Intrinsic::assume ||
                   call->getIntrinsicID() == llvm::Intrinsic::lifetime_start ||
                   call->getIntrinsicID() == llvm::Intrinsic::lifetime_end) {
        } else {
            auto result = evaluateCall(*call, state, safety);
            if (childContext) {
                *childContext = result.contextIndex;
            }
            continuous &= result.pinningThroughout;
            auto saved = std::move(state.saved);
            state = result.exit;
            state.saved = std::move(saved);
            if (call->getType()->isIntegerTy()) {
                state.saved[call] = result.returnedFlags;
            }
        }
    }
};

} // namespace percpu
