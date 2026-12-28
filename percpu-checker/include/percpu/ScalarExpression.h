// 模块：以受限 AST 导出定宽标量表达式，不将未知计算替换为任意常量。
#pragma once

#include <llvm/IR/Instructions.h>
#include <llvm/Support/JSON.h>
#include <optional>
#include <map>
#include <llvm/IR/Metadata.h>

namespace percpu {

inline std::optional<std::pair<uint64_t, uint64_t>> scalarLoadRange(llvm::LoadInst &load) {
    auto *range = load.getMetadata(llvm::LLVMContext::MD_range);
    if (!range || range->getNumOperands() != 2 || !load.getType()->isIntegerTy() ||
        load.getType()->getIntegerBitWidth() > 64)
        return std::nullopt;
    auto *left = llvm::dyn_cast<llvm::ConstantAsMetadata>(range->getOperand(0));
    auto *right = llvm::dyn_cast<llvm::ConstantAsMetadata>(range->getOperand(1));
    auto *low = left ? llvm::dyn_cast<llvm::ConstantInt>(left->getValue()) : nullptr;
    auto *high = right ? llvm::dyn_cast<llvm::ConstantInt>(right->getValue()) : nullptr;
    if (!low || !high || low->getValue().uge(high->getValue()))
        return std::nullopt;
    return std::make_pair(low->getZExtValue(), high->getZExtValue());
}

// 导出有界标量表达式；读取绑定实际快照，PHI 仅按已选无环路径解释。
inline std::optional<llvm::json::Object>
scalarExpression(llvm::Value *value, unsigned depth = 0, unsigned *remaining = nullptr,
                 const std::map<llvm::PHINode *, llvm::Value *> *phis = nullptr,
                 const std::map<llvm::Value *, std::pair<unsigned, unsigned>> *references = nullptr,
                 bool allowRangeTrunc = false) {
    unsigned budget = 256;
    if (!remaining) {
        remaining = &budget;
    }
    if (!value || depth > 32 || !*remaining || !value->getType()->isIntegerTy() ||
        value->getType()->getIntegerBitWidth() > 64) {
        return std::nullopt;
    }
    --*remaining;
    if (references && references->count(value)) {
        auto position = references->at(value);
        return llvm::json::Object{{"read_block_index", int64_t(position.first)},
                                  {"read_instruction_index", int64_t(position.second)},
                                  {"width", int64_t(value->getType()->getIntegerBitWidth())}};
    }
    if (auto *phi = llvm::dyn_cast<llvm::PHINode>(value)) {
        if (!phis || !phis->count(phi)) {
            return std::nullopt;
        }
        return scalarExpression(phis->at(phi), depth + 1, remaining, phis, references,
                                allowRangeTrunc);
    }
    auto width = int64_t(value->getType()->getIntegerBitWidth());
    if (auto *cast = llvm::dyn_cast<llvm::CastInst>(value)) {
        const char *operation = llvm::isa<llvm::ZExtInst>(cast)    ? "ZEXT"
                                : llvm::isa<llvm::SExtInst>(cast)  ? "SEXT"
                                : llvm::isa<llvm::TruncInst>(cast) ? "TRUNC"
                                                                   : nullptr;
        if (!operation)
            return std::nullopt;
        if (auto *trunc = llvm::dyn_cast<llvm::TruncInst>(cast)) {
            if (trunc->hasNoSignedWrap())
                return std::nullopt;
            if (trunc->hasNoUnsignedWrap()) {
                bool proven = false;
                if (allowRangeTrunc && width < 64) {
                    if (auto *load = llvm::dyn_cast<llvm::LoadInst>(trunc->getOperand(0))) {
                        auto range = scalarLoadRange(*load);
                        proven = range && range->second <= (uint64_t(1) << width);
                    }
                    if (auto *constant = llvm::dyn_cast<llvm::ConstantInt>(trunc->getOperand(0)))
                        proven = constant->getValue().getActiveBits() <= unsigned(width);
                }
                if (!proven)
                    return std::nullopt;
            }
        } else if (llvm::isa<llvm::ZExtInst>(cast) && cast->hasNonNeg())
            return std::nullopt;
        auto operand = scalarExpression(cast->getOperand(0), depth + 1, remaining, phis, references,
                                        allowRangeTrunc);
        if (!operand)
            return std::nullopt;
        llvm::json::Array args;
        args.push_back(std::move(*operand));
        return llvm::json::Object{{"op", operation}, {"args", std::move(args)}, {"width", width}};
    }
    if (auto *constant = llvm::dyn_cast<llvm::ConstantInt>(value)) {
        return llvm::json::Object{{"constant_unsigned", std::to_string(constant->getZExtValue())},
                                  {"width", width}};
    }
    if (auto *argument = llvm::dyn_cast<llvm::Argument>(value)) {
        return llvm::json::Object{{"parameter_index", int64_t(argument->getArgNo())},
                                  {"width", width}};
    }
    if (auto *load = llvm::dyn_cast<llvm::LoadInst>(value)) {
        if (load->isAtomic()) {
            return std::nullopt;
        }
        unsigned blockIndex = 0;
        for (auto &block : *load->getFunction()) {
            unsigned instructionIndex = 0;
            for (auto &instruction : block) {
                if (&instruction == load) {
                    return llvm::json::Object{{"read_block_index", int64_t(blockIndex)},
                                              {"read_instruction_index", int64_t(instructionIndex)},
                                              {"width", width}};
                }
                ++instructionIndex;
            }
            ++blockIndex;
        }
    }
    if (auto *select = llvm::dyn_cast<llvm::SelectInst>(value)) {
        llvm::json::Array args;
        for (auto *operand :
             {select->getCondition(), select->getTrueValue(), select->getFalseValue()}) {
            auto expression =
                scalarExpression(operand, depth + 1, remaining, phis, references, allowRangeTrunc);
            if (!expression) {
                return std::nullopt;
            }
            args.push_back(std::move(*expression));
        }
        return llvm::json::Object{{"op", "SELECT"}, {"args", std::move(args)}, {"width", width}};
    }
    if (auto *compare = llvm::dyn_cast<llvm::ICmpInst>(value)) {
        const char *op = nullptr;
        switch (compare->getPredicate()) {
        case llvm::CmpInst::ICMP_EQ:
            op = "EQ";
            break;
        case llvm::CmpInst::ICMP_NE:
            op = "NE";
            break;
        case llvm::CmpInst::ICMP_ULT:
            op = "ULT";
            break;
        case llvm::CmpInst::ICMP_ULE:
            op = "ULE";
            break;
        case llvm::CmpInst::ICMP_SLT:
            op = "SLT";
            break;
        case llvm::CmpInst::ICMP_SLE:
            op = "SLE";
            break;
        case llvm::CmpInst::ICMP_UGT:
            op = "UGT";
            break;
        case llvm::CmpInst::ICMP_UGE:
            op = "UGE";
            break;
        case llvm::CmpInst::ICMP_SGT:
            op = "SGT";
            break;
        case llvm::CmpInst::ICMP_SGE:
            op = "SGE";
            break;
        default:
            return std::nullopt;
        }
        auto left = scalarExpression(compare->getOperand(0), depth + 1, remaining, phis, references,
                                     allowRangeTrunc);
        auto right = scalarExpression(compare->getOperand(1), depth + 1, remaining, phis,
                                      references, allowRangeTrunc);
        if (!left || !right) {
            return std::nullopt;
        }
        llvm::json::Array args;
        args.push_back(std::move(*left));
        args.push_back(std::move(*right));
        return llvm::json::Object{{"op", op}, {"args", std::move(args)}, {"width", width}};
    }
    auto *binary = llvm::dyn_cast<llvm::BinaryOperator>(value);
    if (!binary)
        return std::nullopt;
    bool arithmetic = binary->getOpcode() == llvm::Instruction::Add ||
                      binary->getOpcode() == llvm::Instruction::Sub;
    const char *operation = binary->getOpcode() == llvm::Instruction::Add   ? "ADD"
                            : binary->getOpcode() == llvm::Instruction::Sub ? "SUB"
                            : binary->getOpcode() == llvm::Instruction::And ? "BAND"
                            : binary->getOpcode() == llvm::Instruction::Or  ? "BOR"
                            : binary->getOpcode() == llvm::Instruction::Xor ? "BXOR"
                                                                            : nullptr;
    if (!operation || (arithmetic && (binary->hasNoSignedWrap() || binary->hasNoUnsignedWrap()))) {
        return std::nullopt;
    }
    auto left = scalarExpression(binary->getOperand(0), depth + 1, remaining, phis, references,
                                 allowRangeTrunc);
    auto right = scalarExpression(binary->getOperand(1), depth + 1, remaining, phis, references,
                                  allowRangeTrunc);
    if (!left || !right) {
        return std::nullopt;
    }
    llvm::json::Array args;
    args.push_back(std::move(*left));
    args.push_back(std::move(*right));
    return llvm::json::Object{{"op", operation}, {"args", std::move(args)}, {"width", width}};
}

} // namespace percpu
