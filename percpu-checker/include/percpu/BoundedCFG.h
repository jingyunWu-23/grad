// 模块：共享完整的有限路径枚举；循环、预算及不完整终结必须报告缺口。
#pragma once
#include <llvm/IR/Instructions.h>
#include <algorithm>
#include <vector>
#include <map>
#include <set>

// 共享的有界 CFG 枚举：只输出完整路径集合，并按前驱绑定 PHI。
namespace percpu {
// 每条路径独立选择 PHI 入边，避免把互斥分支的指针/标量混为同一执行。
inline std::map<llvm::PHINode *, llvm::Value *>
pathPHIs(const std::vector<llvm::BasicBlock *> &path) {
    std::map<llvm::PHINode *, llvm::Value *> bindings;
    for (size_t index = 1; index < path.size(); ++index) {
        for (auto &phi : path[index]->phis()) {
            if (auto *incoming = phi.getIncomingValueForBlock(path[index - 1])) {
                bindings[&phi] = incoming;
            }
        }
    }
    return bindings;
}

struct BoundedPath {
    std::vector<llvm::BasicBlock *> blocks;
};
struct BoundedPaths {
    std::vector<BoundedPath> paths;
    const char *reason = nullptr;
};
// 只完整枚举有界无环路径；遇循环/未知终结指令时不以截断路径证明安全。
inline BoundedPaths boundedPaths(llvm::Function &function) {
    BoundedPaths result;
    std::vector<BoundedPath> pending{{{&function.front()}}};
    while (!pending.empty() && !result.reason) {
        auto path = std::move(pending.back());
        pending.pop_back();
        auto *terminator = path.blocks.back()->getTerminator();
        if (llvm::isa<llvm::ReturnInst>(terminator)) {
            result.paths.push_back(std::move(path));
        } else if (llvm::isa<llvm::CondBrInst>(terminator) ||
                   llvm::isa<llvm::UncondBrInst>(terminator)) {
            std::set<llvm::BasicBlock *> enqueued;
            for (unsigned index = 0; index < terminator->getNumSuccessors(); ++index) {
                auto *next = terminator->getSuccessor(index);
                if (!enqueued.insert(next).second)
                    continue;
                if (std::find(path.blocks.begin(), path.blocks.end(), next) != path.blocks.end()) {
                    result.reason = "LOOP_NOT_SUPPORTED";
                    break;
                }
                auto child = path;
                child.blocks.push_back(next);
                if (child.blocks.size() > 64) {
                    result.reason = "PATH_BLOCK_LIMIT_EXCEEDED";
                    break;
                }
                pending.push_back(std::move(child));
            }
        } else {
            result.reason = "TERMINATOR_NOT_SUPPORTED";
        }
        if (pending.size() + result.paths.size() > 16) {
            result.reason = "PATH_COUNT_LIMIT_EXCEEDED";
        }
    }
    return result;
}
} // namespace percpu
