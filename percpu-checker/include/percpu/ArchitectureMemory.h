// 模块：精确匹配 x86 GS 单条访问模板及操作数，不按汇编子串猜测内存效果。
#pragma once

#include <llvm/IR/InlineAsm.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/Module.h>

namespace percpu {

// x86 单条 GS 读取。只恢复读槽位，不把读出的指针当作槽位地址。
inline llvm::Value *x86PerCPURead(const llvm::CallBase &call) {
    auto *assembly = llvm::dyn_cast<llvm::InlineAsm>(call.getCalledOperand());
    if (!assembly || call.getModule()->getTargetTriple().getArch() != llvm::Triple::x86_64 ||
        call.arg_size() != 1 || !call.getType()->isIntegerTy()) {
        return nullptr;
    }
    unsigned width = call.getType()->getIntegerBitWidth();
    const char *code = width == 8    ? "movb"
                       : width == 16 ? "movw"
                       : width == 32 ? "movl"
                       : width == 64 ? "movq"
                                     : nullptr;
    if (!code) {
        return nullptr;
    }
    auto text = assembly->getAsmString();
    auto constraints = assembly->getConstraintString();
    bool memory = text == std::string(code) + " %gs:$1, $0" &&
                  (constraints == "=r,*m,~{dirflag},~{fpsr},~{flags}" ||
                   (width == 8 && constraints == "=q,*m,~{dirflag},~{fpsr},~{flags}"));
    bool immediate = text == std::string(code) + " %gs:${1:a}, $0" &&
                     constraints == "=r,i,~{dirflag},~{fpsr},~{flags}";
    return memory || immediate ? call.getArgOperand(0) : nullptr;
}

struct GSWrite {
    llvm::Value *address = nullptr;
    unsigned width = 0;
    llvm::StringRef operation;
    llvm::Value *storedValue = nullptr;
};

inline GSWrite x86PerCPUWrite(const llvm::CallBase &call) {
    auto *assembly = llvm::dyn_cast<llvm::InlineAsm>(call.getCalledOperand());
    if (!assembly || call.getModule()->getTargetTriple().getArch() != llvm::Triple::x86_64 ||
        !call.getType()->isVoidTy()) {
        return {};
    }
    auto code = assembly->getAsmString();
    auto constraints = assembly->getConstraintString();
    for (auto width : {8u, 16u, 32u, 64u}) {
        std::string suffix = width == 8 ? "b" : width == 16 ? "w" : width == 32 ? "l" : "q";
        std::string operand = width == 8 ? "qi" : width == 64 ? "re" : "ri";
        std::string flags = ",~{dirflag},~{fpsr},~{flags}";
        if (call.arg_size() == 2 && call.getArgOperand(1)->getType()->isIntegerTy(width) &&
            code == "mov" + suffix + " $1, %gs:$0" && constraints == "=*m," + operand + flags) {
            return {call.getArgOperand(0), width, "write", call.getArgOperand(1)};
        }
        for (auto operation : {"add", "sub", "and", "or", "xor"}) {
            if (call.arg_size() == 3 && call.getArgOperand(0) == call.getArgOperand(2) &&
                call.getArgOperand(1)->getType()->isIntegerTy(width) &&
                code == std::string(operation) + suffix + " $1, %gs:$0" &&
                constraints == "=*m," + operand + ",*m" + flags) {
                return {call.getArgOperand(0), width, "rmw", nullptr};
            }
        }
        for (auto operation : {"inc", "dec"}) {
            if (call.arg_size() == 2 && call.getArgOperand(0) == call.getArgOperand(1) &&
                code == std::string(operation) + suffix + " %gs:$0" &&
                constraints == "=*m,*m" + flags) {
                return {call.getArgOperand(0), width, "rmw", nullptr};
            }
        }
    }
    return {};
}

} // namespace percpu
