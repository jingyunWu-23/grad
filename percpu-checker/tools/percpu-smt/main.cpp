// 求解器入口：仅运行后端构造的有限约束，超时与求解失败不转换为 UNSAT。
#include <z3++.h>
#include <iostream>
#include <iterator>
#include <string>

// 只接收可信约束构建器生成的 SMT-LIB；结果与模型原样交给 Python 记录。
int main() {
    z3::context context;
    z3::solver solver(context);
    solver.set("timeout", 5000u);
    std::string input(std::istreambuf_iterator<char>(std::cin), {});
    try {
        solver.from_string(input.c_str());
        auto result = solver.check();
        std::cout << result << '\n';
        if (result == z3::sat) {
            std::cout << solver.get_model() << '\n';
        } else if (result == z3::unknown) {
            std::cout << solver.reason_unknown() << '\n';
        }
    } catch (const z3::exception &error) {
        std::cerr << error.msg() << '\n';
        return 1;
    }
}
