// 模块：提取固定状态 CPUHP 移除角色，实际回调实例与完成顺序由后端证据连接。
#pragma once
#include "BoundedCFG.h"
#include "CPUSelector.h"
#include "ArchitectureSync.h"
#include <llvm/IR/Module.h>
#include <llvm/IR/Constants.h>
#include <llvm/Support/JSON.h>
#include <functional>
#include <map>
#include <optional>
#include <set>

namespace percpu {
using LifetimePositions = std::map<const llvm::Instruction *, std::pair<unsigned, unsigned>>;

// 在注册 token 已知为正时，判断与零比较的必然结果；不推导一般数值区间。
inline std::optional<bool> positiveCondition(llvm::Value *condition, llvm::Value *positive,
                                             llvm::GlobalVariable *slot = nullptr) {
    auto *compare = llvm::dyn_cast<llvm::ICmpInst>(condition);
    if (!compare)
        return std::nullopt;
    auto matches = [&](llvm::Value *value) {
        if (positive && value == positive)
            return true;
        auto *load = llvm::dyn_cast<llvm::LoadInst>(value);
        return slot && load && !load->isAtomic() && load->getType() == slot->getValueType() &&
               load->getPointerOperand()->stripPointerCasts() == slot;
    };
    auto predicate = compare->getPredicate();
    auto *left = compare->getOperand(0);
    auto *right = compare->getOperand(1);
    if (!matches(left)) {
        std::swap(left, right);
        predicate = llvm::CmpInst::getSwappedPredicate(predicate);
    }
    auto *zero = llvm::dyn_cast<llvm::ConstantInt>(right);
    if (!matches(left) || !zero || !zero->isZero())
        return std::nullopt;
    switch (predicate) {
    case llvm::CmpInst::ICMP_EQ:
    case llvm::CmpInst::ICMP_SLT:
    case llvm::CmpInst::ICMP_SLE:
    case llvm::CmpInst::ICMP_ULT:
    case llvm::CmpInst::ICMP_ULE:
        return false;
    case llvm::CmpInst::ICMP_NE:
    case llvm::CmpInst::ICMP_SGT:
    case llvm::CmpInst::ICMP_SGE:
    case llvm::CmpInst::ICMP_UGT:
    case llvm::CmpInst::ICMP_UGE:
        return true;
    default:
        return std::nullopt;
    }
}

// 只输出充分证据；其语义由匹配目标 kernel/cpu.c 的动态注册/移除契约限定。
inline llvm::json::Array cpuhpRemovalCertificates(llvm::Module &module,
                                                  const LifetimePositions &positions) {
    llvm::json::Array certificates;
    auto position = [&](llvm::json::Object &object, const char *prefix, llvm::Instruction &site) {
        std::string key(prefix);
        object[key + "block_index"] = int64_t(positions.at(&site).first);
        object[key + "instruction_index"] = int64_t(positions.at(&site).second);
    };
    auto normalAPI = [](llvm::CallBase &call, llvm::StringRef name) {
        auto *callee = call.getCalledFunction();
        return llvm::isa<llvm::CallInst>(call) && callee && callee->getName() == name &&
               !callee->hasLocalLinkage() && !callee->isWeakForLinker();
    };
    for (auto &initializer : module)
        for (auto &block : initializer)
            for (auto &instruction : block) {
                auto *publication = llvm::dyn_cast<llvm::StoreInst>(&instruction);
                if (!publication || publication->isAtomic() || !initializer.hasLocalLinkage())
                    continue;
                auto *registration = llvm::dyn_cast<llvm::CallBase>(publication->getValueOperand());
                auto *slot = llvm::dyn_cast<llvm::GlobalVariable>(
                    publication->getPointerOperand()->stripPointerCasts());
                if (!registration || !normalAPI(*registration, "__cpuhp_setup_state") ||
                    registration->arg_size() != 6 || registration->getFunction() != &initializer ||
                    !registration->getType()->isIntegerTy(32) || !slot ||
                    !slot->hasLocalLinkage() || !slot->getValueType()->isIntegerTy(32) ||
                    !slot->hasInitializer())
                    continue;
                auto *zero = llvm::dyn_cast<llvm::ConstantInt>(slot->getInitializer());
                auto *multi = llvm::dyn_cast<llvm::ConstantInt>(registration->getArgOperand(5));
                auto *state = llvm::dyn_cast<llvm::ConstantInt>(registration->getArgOperand(0));
                if (!zero || !zero->isZero() || !multi || !multi->isZero() || !state ||
                    state->getBitWidth() > 32)
                    continue;
                bool closed = true;
                std::set<llvm::Value *> seen;
                std::function<void(llvm::Value *)> checkSlot = [&](llvm::Value *value) {
                    if (!seen.insert(value).second)
                        return;
                    for (auto *user : value->users()) {
                        if (auto *load = llvm::dyn_cast<llvm::LoadInst>(user)) {
                            if (load->isAtomic() ||
                                load->getPointerOperand()->stripPointerCasts() != slot)
                                closed = false;
                        } else if (auto *store = llvm::dyn_cast<llvm::StoreInst>(user)) {
                            if (store->isAtomic() ||
                                store->getPointerOperand()->stripPointerCasts() != slot ||
                                store->getValueOperand() != registration)
                                closed = false;
                        } else if (auto *expression = llvm::dyn_cast<llvm::ConstantExpr>(user)) {
                            if (expression->isCast())
                                checkSlot(expression);
                            else
                                closed = false;
                        } else
                            closed = false;
                    }
                };
                checkSlot(slot);
                if (!closed)
                    continue;
                std::vector<llvm::Function *> callbacks;
                for (unsigned index : {3u, 4u})
                    if (auto *callback = llvm::dyn_cast<llvm::Function>(
                            registration->getArgOperand(index)->stripPointerCasts())) {
                        if (std::find(callbacks.begin(), callbacks.end(), callback) ==
                            callbacks.end())
                            callbacks.push_back(callback);
                    }
                if (callbacks.empty())
                    continue;
                for (auto *callback : callbacks) {
                    if (!callback->hasLocalLinkage() || callback->isVarArg() ||
                        !callback->getReturnType()->isIntegerTy(32) || callback->arg_size() != 1 ||
                        !callback->getArg(0)->getType()->isIntegerTy(32)) {
                        closed = false;
                        break;
                    }
                    std::set<llvm::Value *> visited;
                    std::function<void(llvm::Value *)> checkCallback = [&](llvm::Value *value) {
                        if (!visited.insert(value).second)
                            return;
                        for (auto *user : value->users()) {
                            if (user == registration) {
                                for (unsigned arg = 0; arg < registration->arg_size(); ++arg)
                                    if (registration->getArgOperand(arg)->stripPointerCasts() ==
                                            callback &&
                                        arg != 3 && arg != 4)
                                        closed = false;
                            } else if (auto *expression =
                                           llvm::dyn_cast<llvm::ConstantExpr>(user)) {
                                if (expression->isCast())
                                    checkCallback(expression);
                                else
                                    closed = false;
                            } else
                                closed = false;
                        }
                    };
                    checkCallback(callback);
                }
                if (!closed)
                    continue;
                auto initPaths = boundedPaths(initializer);
                if (initPaths.reason)
                    continue;
                unsigned publishedPaths = 0;
                bool publicationProven = true;
                for (const auto &path : initPaths.paths) {
                    bool feasible = true, registered = false, published = false;
                    for (size_t index = 0; index < path.blocks.size(); ++index)
                        for (auto &item : *path.blocks[index]) {
                            registered |= &item == registration;
                            if (auto *store = llvm::dyn_cast<llvm::StoreInst>(&item))
                                published |=
                                    store->getPointerOperand()->stripPointerCasts() == slot &&
                                    store->getValueOperand() == registration;
                            if (auto *branch = llvm::dyn_cast<llvm::CondBrInst>(&item))
                                if (auto truth =
                                        positiveCondition(branch->getCondition(), registration))
                                    if (branch->getSuccessor(*truth ? 0 : 1) !=
                                        path.blocks.at(index + 1))
                                        feasible = false;
                        }
                    if (feasible && registered) {
                        ++publishedPaths;
                        publicationProven &= published;
                    }
                }
                if (!publicationProven || !publishedPaths)
                    continue;
                std::set<llvm::Instruction *> emitted;
                for (auto &cleanup : module) {
                    if (&cleanup == &initializer || cleanup.isDeclaration())
                        continue;
                    bool reinitializes = false;
                    std::set<llvm::Function *> visited;
                    std::function<void(llvm::Function &)> checkCalls =
                        [&](llvm::Function &function) {
                            if (!visited.insert(&function).second)
                                return;
                            for (auto &body : function)
                                for (auto &item : body)
                                    if (auto *call = llvm::dyn_cast<llvm::CallBase>(&item)) {
                                        if (call->hasFnAttr(llvm::Attribute::ReturnsTwice))
                                            reinitializes = true;
                                        for (auto &arg : call->args())
                                            if (arg->stripPointerCasts() == &initializer)
                                                reinitializes = true;
                                        if (auto *callee = call->getCalledFunction()) {
                                            if (callee == &initializer)
                                                reinitializes = true;
                                            else if (!callee->isDeclaration())
                                                checkCalls(*callee);
                                        } else if (!call->isInlineAsm() ||
                                                   (cpuOffset(call).selection ==
                                                        CPUSelection::Unknown &&
                                                    architectureSync(*call) !=
                                                        ArchitectureSync::Preserve))
                                            reinitializes = true;
                                    }
                        };
                    checkCalls(cleanup);
                    for (auto *callback : callbacks)
                        checkCalls(*callback);
                    if (reinitializes)
                        continue;
                    auto cleanupPaths = boundedPaths(cleanup);
                    if (cleanupPaths.reason)
                        continue;
                    for (auto &body : cleanup)
                        for (auto &item : body) {
                            auto *free = llvm::dyn_cast<llvm::CallBase>(&item);
                            if (!free || !normalAPI(*free, "free_percpu") ||
                                free->arg_size() != 1 || emitted.count(free))
                                continue;
                            bool protectedAll = true;
                            unsigned checkedPaths = 0, filteredPaths = 0;
                            std::set<llvm::CallBase *> removes;
                            for (const auto &path : cleanupPaths.paths) {
                                bool feasible = true, removed = false, containsFree = false,
                                     protectedFree = false;
                                std::set<llvm::CallBase *> pathRemoves;
                                for (size_t index = 0; index < path.blocks.size(); ++index)
                                    for (auto &element : *path.blocks[index]) {
                                        if (auto *branch =
                                                llvm::dyn_cast<llvm::CondBrInst>(&element))
                                            if (auto truth = positiveCondition(
                                                    branch->getCondition(), nullptr, slot))
                                                if (branch->getSuccessor(*truth ? 0 : 1) !=
                                                    path.blocks.at(index + 1))
                                                    feasible = false;
                                        if (auto *call = llvm::dyn_cast<llvm::CallBase>(&element))
                                            if (normalAPI(*call, "__cpuhp_remove_state") &&
                                                call->arg_size() == 2) {
                                                auto *load = llvm::dyn_cast<llvm::LoadInst>(
                                                    call->getArgOperand(0));
                                                auto *invoke = llvm::dyn_cast<llvm::ConstantInt>(
                                                    call->getArgOperand(1));
                                                if (load && !load->isAtomic() &&
                                                    load->getPointerOperand()
                                                            ->stripPointerCasts() == slot &&
                                                    invoke) {
                                                    removed = true;
                                                    if (!containsFree)
                                                        pathRemoves.insert(call);
                                                }
                                            }
                                        if (&element == free) {
                                            containsFree = true;
                                            protectedFree = removed;
                                        }
                                    }
                                if (!containsFree)
                                    continue;
                                if (!feasible) {
                                    ++filteredPaths;
                                    continue;
                                }
                                ++checkedPaths;
                                protectedAll &= protectedFree;
                                removes.insert(pathRemoves.begin(), pathRemoves.end());
                            }
                            if (!protectedAll || !checkedPaths)
                                continue;
                            llvm::json::Array callbackFacts, removeFacts;
                            for (auto *callback : callbacks)
                                callbackFacts.push_back(llvm::json::Object{
                                    {"function", callback->getName()}, {"linkage", "local"}});
                            for (auto *call : removes) {
                                llvm::json::Object point;
                                position(point, "", *call);
                                removeFacts.push_back(std::move(point));
                            }
                            llvm::json::Object fact{
                                {"kind", "cpuhp_removal_certificate"},
                                {"model_version", "CPUHP_DYNAMIC_TOKEN_REMOVE_V1"},
                                {"source", module.getSourceFileName()},
                                {"function", cleanup.getName()},
                                {"function_linkage",
                                 cleanup.hasLocalLinkage() ? "local" : "external"},
                                {"registration_function", initializer.getName()},
                                {"registration_function_linkage",
                                 initializer.hasLocalLinkage() ? "local" : "external"},
                                {"state_symbol", slot->getName()},
                                {"state_linkage", "local"},
                                {"requested_state", state->getSExtValue()},
                                {"state_initial_zero", true},
                                {"state_storage_closed", true},
                                {"callbacks_confined", true},
                                {"published_active_paths", int64_t(publishedPaths)},
                                {"checked_active_free_paths", int64_t(checkedPaths)},
                                {"filtered_inactive_free_paths", int64_t(filteredPaths)},
                                {"callbacks", std::move(callbackFacts)},
                                {"remove_sites", std::move(removeFacts)}};
                            position(fact, "", *free);
                            position(fact, "registration_", *registration);
                            position(fact, "publication_", *publication);
                            certificates.push_back(std::move(fact));
                            emitted.insert(free);
                        }
                }
            }
    return certificates;
}
} // namespace percpu
