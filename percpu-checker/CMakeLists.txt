cmake_minimum_required(VERSION 3.20)
project(PerCPUChecker LANGUAGES C CXX)
# 前端按 LLVM 的真实 IR 类型和目标布局编译，不引入第二套指令解析器。
find_package(LLVM REQUIRED CONFIG)
set(CMAKE_CXX_STANDARD 17)
include_directories(SYSTEM ${LLVM_INCLUDE_DIRS})
add_definitions(${LLVM_DEFINITIONS})
llvm_map_components_to_libnames(LLVM_LIBS Core IRReader Support)
add_executable(percpu-check tools/percpu-check/main.cpp)
target_link_libraries(percpu-check PRIVATE ${LLVM_LIBS})

target_include_directories(percpu-check PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/include)

find_path(Z3_INCLUDE_DIR z3++.h REQUIRED)
# 求解器进程只消费受限约束；Python 层负责身份、证据和 Unknown 传播。
find_library(Z3_LIBRARY z3 REQUIRED)
add_executable(percpu-smt tools/percpu-smt/main.cpp)
target_include_directories(percpu-smt PRIVATE ${Z3_INCLUDE_DIR})
target_link_libraries(percpu-smt PRIVATE ${Z3_LIBRARY})
