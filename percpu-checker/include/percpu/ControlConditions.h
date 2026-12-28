// 模块：提取支配访问的必要分支条件，条件未完整求解时不认定路径可达。
#pragma once

#include <llvm/IR/CFG.h>
#include <llvm/IR/DebugInfoMetadata.h>
#include <llvm/Support/raw_ostream.h>
#include <map>
#include <set>
#include <vector>
#include "ScalarExpression.h"

namespace percpu {

// 只接受不可变的标量实参/常量表达式，循环快照、读取和 poison 运算不猜测。
inline bool parameterOnlyInteger(llvm::Value *value, unsigned depth = 0,
                                 unsigned *remaining = nullptr) {
    unsigned budget = 256;
    if (!remaining)
        remaining = &budget;
    if (!value || depth > 32 || !*remaining || !value->getType()->isIntegerTy() ||
        value->getType()->getIntegerBitWidth() > 64)
        return false;
    --*remaining;
    if (llvm::isa<llvm::ConstantInt>(value) || llvm::isa<llvm::Argument>(value))
        return true;
    if (!llvm::isa<llvm::BinaryOperator>(value) && !llvm::isa<llvm::CastInst>(value) &&
        !llvm::isa<llvm::ICmpInst>(value) && !llvm::isa<llvm::SelectInst>(value))
        return false;
    for (auto &operand : llvm::cast<llvm::Instruction>(value)->operands())
        if (!parameterOnlyInteger(operand.get(), depth + 1, remaining))
            return false;
    return true;
}

// 条件边删除后不可达，说明访问必须经过该边；不从 GFP 条件推导 TASK 上下文。
class ControlConditions {
    llvm::Function &function;
    const std::map<const llvm::Instruction *, std::pair<unsigned, unsigned>> &positions;
    std::set<llvm::BasicBlock *> reachable;
    std::map<llvm::BasicBlock *, std::vector<std::pair<llvm::CondBrInst *, bool>>> required;
    bool supported = true;

    std::set<llvm::BasicBlock *> walk(llvm::BasicBlock *source = nullptr,
                                      llvm::BasicBlock *destination = nullptr) {
        std::set<llvm::BasicBlock *> seen;
        std::vector<llvm::BasicBlock *> pending{&function.getEntryBlock()};
        while (!pending.empty()) {
            auto *block = pending.back();
            pending.pop_back();
            if (!seen.insert(block).second)
                continue;
            for (auto *next : llvm::successors(block))
                if (block != source || next != destination)
                    pending.push_back(next);
        }
        return seen;
    }

  public:
    // 每个函数只计算一次，块/分支预算限制大函数成本，超出时保留覆盖缺口。
    ControlConditions(
        llvm::Function &function,
        const std::map<const llvm::Instruction *, std::pair<unsigned, unsigned>> &positions)
        : function(function), positions(positions) {
        if (function.size() > 256) {
            supported = false;
            return;
        }
        unsigned branches = 0;
        for (auto &block : function)
            branches += llvm::isa<llvm::CondBrInst>(block.getTerminator());
        if (branches > 64) {
            supported = false;
            return;
        }
        reachable = walk();
        for (auto &block : function) {
            auto *branch = llvm::dyn_cast<llvm::CondBrInst>(block.getTerminator());
            if (!branch || branch->getSuccessor(0) == branch->getSuccessor(1))
                continue;
            for (unsigned successor = 0; successor < 2; ++successor) {
                auto without = walk(&block, branch->getSuccessor(successor));
                for (auto *target : reachable)
                    if (!without.count(target))
                        required[target].push_back({branch, successor == 0});
            }
        }
    }

    // 结果是必要控制条件，不是路径穷尽证明；不支持的条件仍有原始 IR 证据。
    llvm::json::Object describe(llvm::Instruction &use) {
        llvm::json::Object result{
            {"scope", "NECESSARY_ENTRY_CONTROL_EDGES_ONLY"},
            {"function", function.getName()},
            {"function_linkage", function.hasLocalLinkage() ? "local" : "external"}};
        if (!supported || required[use.getParent()].size() > 16) {
            result["status"] = "Unknown";
            result["reason"] = "CONTROL_CONDITION_BUDGET";
            return result;
        }
        llvm::json::Array conditions;
        for (auto item : required[use.getParent()]) {
            auto position = positions.at(item.first);
            llvm::json::Object condition{{"block_index", int64_t(position.first)},
                                         {"instruction_index", int64_t(position.second)},
                                         {"required", item.second}};
            auto expression = parameterOnlyInteger(item.first->getCondition())
                                  ? scalarExpression(item.first->getCondition())
                                  : std::nullopt;
            // 读取依赖单独导出，不放宽下游只接受不可变参数的路径证明接口。
            if (!parameterOnlyInteger(item.first->getCondition())) {
                if (auto dependency = scalarExpression(item.first->getCondition())) {
                    condition["read_dependency_expression"] = std::move(*dependency);
                    condition["read_dependency_scope"] = "MAY_CONTROL_DEPENDENCE_NOT_REACHABILITY_PROOF";
                }
            }
            if (expression) {
                condition["expression"] = std::move(*expression);
                condition["status"] = "PARAMETER_EXPRESSION";
            } else {
                condition["status"] = "Unknown";
                condition["reason"] = "CONTROL_CONDITION_NOT_PARAMETER_ONLY";
                std::string text;
                llvm::raw_string_ostream stream(text);
                item.first->getCondition()->print(stream);
                condition["condition_ir"] = stream.str();
            }
            conditions.push_back(std::move(condition));
        }
        result["status"] =
            reachable.count(use.getParent()) ? "OBSERVED" : "UNKNOWN_UNREACHABLE_BLOCK";
        result["conditions"] = std::move(conditions);
        return result;
    }
};

// 调用实参保留调用者参数作用域；不把未知读取或不同调用实例的参数合并。
inline llvm::json::Array scalarCallArguments(llvm::CallBase &call) {
    llvm::json::Array result;
    for (unsigned index = 0; index < call.arg_size(); ++index) {
        auto *value = call.getArgOperand(index);
        if (!value->getType()->isIntegerTy() || value->getType()->getIntegerBitWidth() > 64)
            continue;
        llvm::json::Object argument{{"parameter_index", int64_t(index)},
                                    {"width", int64_t(value->getType()->getIntegerBitWidth())}};
        auto expression = parameterOnlyInteger(value) ? scalarExpression(value) : std::nullopt;
        if (expression)
            argument["expression"] = std::move(*expression);
        else
            argument["reason"] = "CALL_ARGUMENT_NOT_PARAMETER_ONLY";
        result.push_back(std::move(argument));
    }
    return result;
}

// gfp_t 是调试类型来源观察，不是“可睡眠”或 TASK 证明。
inline llvm::json::Array scalarParameterTypes(llvm::Function &function) {
    llvm::json::Array result;
    auto *debug = function.getSubprogram();
    for (auto &argument : function.args()) {
        if (!argument.getType()->isIntegerTy() || argument.getType()->getIntegerBitWidth() > 64)
            continue;
        llvm::json::Object parameter{{"parameter_index", int64_t(argument.getArgNo())},
                                     {"width", int64_t(argument.getType()->getIntegerBitWidth())}};
        if (debug && debug->getType() &&
            debug->getType()->getTypeArray().size() == function.arg_size() + 1) {
            auto *type = debug->getType()->getTypeArray()[argument.getArgNo() + 1];
            for (unsigned depth = 0; type && depth < 16; ++depth) {
                auto *derived = llvm::dyn_cast<llvm::DIDerivedType>(type);
                if (!derived)
                    break;
                if (derived->getName() == "gfp_t")
                    parameter["debug_typedef"] = "gfp_t";
                type = derived->getBaseType();
            }
        }
        result.push_back(std::move(parameter));
    }
    return result;
}

} // namespace percpu
