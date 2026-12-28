// 模块：恢复有限直接调用的返回指针来源，多个来源和未知返回不能合并为唯一实例。
#pragma once

#include <llvm/IR/Instructions.h>
#include <map>
#include <vector>

namespace percpu {

// 缓存返回表达式入口；调用点绑定实参后再求解来源。
// 此摘要只描述返回值，不声称描述内存或同步副作用。
class ReturnSummaries {
  public:
    const std::vector<llvm::Value *> &get(llvm::Function &function) {
        auto found = cache.find(&function);
        if (found != cache.end()) {
            return found->second;
        }
        auto &values = cache[&function];
        for (auto &block : function) {
            if (auto *result = llvm::dyn_cast<llvm::ReturnInst>(block.getTerminator())) {
                if (auto *value = result->getReturnValue()) {
                    values.push_back(value);
                }
            }
        }
        return values;
    }

  private:
    std::map<llvm::Function *, std::vector<llvm::Value *>> cache;
};

} // namespace percpu
