// 扫描入口：按原始 IR 指令坐标导出资源、访问和有限轨迹；JSON 事实不直接构成漏洞结论。
#include <llvm/IR/Module.h>
#include <llvm/IR/Instructions.h>
#include <llvm/IR/DebugInfoMetadata.h>
#include <llvm/IR/InlineAsm.h>
#include <llvm/IRReader/IRReader.h>
#include <llvm/Support/SourceMgr.h>
#include <llvm/Support/JSON.h>
#include <llvm/Support/raw_ostream.h>
#include <set>
#include <map>
#include <memory>
#include "percpu/AddressFacts.h"
#include "percpu/ResourceFlow.h"
#include "percpu/FunctionFlow.h"
#include "percpu/MigrationWitness.h"
#include "percpu/ParameterSummary.h"
#include "percpu/SyncAnalysis.h"
#include "percpu/MigrationAnalysis.h"
#include "percpu/LifetimeTargets.h"
#include "percpu/LifetimeOrder.h"
#include "percpu/LifetimeTrace.h"
#include "percpu/LifetimeScalarEffects.h"
#include "percpu/CpuHPRemoval.h"
#include "percpu/MemoryAccess.h"
#include "percpu/LinearTrace.h"
#include "percpu/SyncSerialization.h"
#include "percpu/EntryRegistry.h"
#include "percpu/ObjectCallbacks.h"
#include "percpu/CallbackFlow.h"
#include "percpu/SKBProtocol.h"
#include "percpu/ControlConditions.h"
#include "percpu/CallerIndex.h"
#include "percpu/ResourceUseAudit.h"
using namespace llvm;

int main(int argc, char **argv) {
    bool exportLinear = false;
    bool exportContexts = false;
    bool exportLifetime = false;
    bool exportFlow = false;
    bool callersOnly = false;
    for (int argument = 2; argument < argc; ++argument) {
        if (StringRef(argv[argument]) == "--callers-only") {
            callersOnly = true;
        } else if (StringRef(argv[argument]) == "--linear-traces") {
            exportLinear = true;
        } else if (StringRef(argv[argument]) == "--context-sync") {
            exportContexts = true;
        } else if (StringRef(argv[argument]) == "--resource-flow") {
            exportFlow = true;
        } else if (StringRef(argv[argument]) == "--lifetime-traces") {
            exportLifetime = true;
        } else {
            errs() << "unknown option: " << argv[argument] << "\n";
            return 2;
        }
    }
    if (argc < 2) {
        errs() << "usage: percpu-check module.bc [--linear-traces] [--context-sync] "
                  "[--lifetime-traces] [--resource-flow]\n";
        return 2;
    }
    LLVMContext c;
    SMDiagnostic e;
    auto m = parseIRFile(argv[1], e, c);
    if (!m) {
        e.print(argv[0], errs());
        return 1;
    }
    std::map<const Instruction *, std::pair<unsigned, unsigned>> positions;
    for (auto &function : *m) {
        unsigned blockIndex = 0;
        for (auto &block : function) {
            unsigned instructionIndex = 0;
            for (auto &instruction : block) {
                positions[&instruction] = {blockIndex, instructionIndex++};
            }
            ++blockIndex;
        }
    }
    auto emit = [](json::Object o) {
        outs() << json::Value(std::move(o)) << "\n";
    };
    emit(json::Object{{"kind", "module"},
                      {"module", std::string(argv[1])},
                      {"source", m->getSourceFileName()},
                      {"triple", m->getTargetTriple().str()}});
    if (callersOnly) {
        percpu::emitCallerIndex(*m, positions, emit);
        return 0;
    }
    if (exportFlow)
        emit(json::Object{{"kind", "resource_flow_model"},
                          {"model", "BOUNDED_DIRECT_RETURN_PRIVATE_SLOT_V1"},
                          {"module", std::string(argv[1])},
                          {"scope", "STATIC_MAY_FLOW_NOT_EXECUTION_PROOF"}});
    if (exportFlow)
        for (auto &global : m->globals())
            if (!global.getName().starts_with("llvm."))
                emit(percpu::resourceUseAudit(global, *m, positions));
    for (auto &g : m->globals())
        if (g.getSection().contains("percpu"))
            emit(json::Object{{"kind", "resource"},
                              {"module", std::string(argv[1])},
                              {"symbol", g.getName()},
                              {"section", g.getSection()},
                              {"declaration", g.isDeclaration()},
                              {"linkage", g.hasLocalLinkage() ? "local" : "external"},
                              {"source", m->getSourceFileName()}});
    percpu::ProvenanceCache provenanceCache;
    percpu::SyncAnalysis synchronization(&provenanceCache, exportContexts);
    percpu::LifetimeScalarEffects lifetimeScalarEffects;
    std::map<Function *, std::unique_ptr<percpu::ControlConditions>> controlConditions;
    std::map<Function *, std::set<Instruction *>> exitSuffixes;
    auto conditionsFor = [&](Instruction &instruction) {
        auto &analysis = controlConditions[instruction.getFunction()];
        if (!analysis)
            analysis =
                std::make_unique<percpu::ControlConditions>(*instruction.getFunction(), positions);
        return analysis->describe(instruction);
    };
    for (auto &function : *m) {
        synchronization.analyze(function);
    }
    for (auto &function : *m) {
        if (!function.isDeclaration()) {
            json::Object event{
                {"kind", "function"},
                {"function", function.getName()},
                {"function_linkage", function.hasLocalLinkage() ? "local" : "external"},
                {"source", m->getSourceFileName()},
                {"block_count", int64_t(function.size())}};
            // 入口契约绑定函数定义的源码校验和，不能只依赖同名符号。
            if (auto *debug = function.getSubprogram()) {
                event["file"] = debug->getFilename();
                event["directory"] = debug->getDirectory();
                event["line"] = int64_t(debug->getLine());
                if (auto checksum = debug->getFile()->getChecksum()) {
                    event["source_checksum_kind"] = int64_t(checksum->Kind);
                    event["source_checksum"] = checksum->Value;
                }
            }
            if (exportContexts) {
                event["sync_root_context"] = int64_t(synchronization.rootContext(function));
                event["scalar_parameters"] = percpu::scalarParameterTypes(function);
                event["object_callbacks"] = percpu::objectCallbacks(function);
                event["callback_flow"] = percpu::callbackFlow(function);
                event["skb_protocol_observations"] = percpu::skbProtocolObservations(function);
            }
            if (exportLinear) {
                event["linear_trace"] =
                    percpu::linearTrace(function, provenanceCache, synchronization);
            }
            if (exportFlow) {
                event["pointer_flow"] = percpu::functionPointerFlow(function, provenanceCache, positions);
                std::string text;
                raw_string_ostream stream(text);
                function.print(stream);
                event["function_ir"] = stream.str();
            }
            if (exportLifetime) {
                event["lifetime_trace"] = percpu::lifetimeTrace(function, provenanceCache);
                if (auto summary = lifetimeScalarEffects.describe(function))
                    event["lifetime_scalar_summary"] = std::move(*summary);
            }
            if (auto cfg = percpu::lifetimeCFG(function)) {
                event["lifetime_cfg"] = std::move(*cfg);
            }
            emit(std::move(event));
        }
    }
    if (exportLifetime)
        for (auto &certificate : percpu::cpuhpRemovalCertificates(*m, positions))
            emit(std::move(*certificate.getAsObject()));
    percpu::ParameterSummaries parameterSummaries(m->getDataLayout(), &provenanceCache, exportFlow);
    std::set<GlobalVariable *> lifetimeHandles;
    for (auto &function : *m)
        for (auto &block : function)
            for (auto &instruction : block) {
                if (auto *store = dyn_cast<StoreInst>(&instruction)) {
                    auto *storage =
                        dyn_cast<GlobalVariable>(store->getPointerOperand()->stripPointerCasts());
                    if (storage && storage->getValueType()->isPointerTy() &&
                        !storage->getSection().contains("percpu")) {
                        percpu::AddressAnalysis analysis(m->getDataLayout(), &provenanceCache);
                        if (!analysis.traceAllocations(store->getValueOperand()).empty()) {
                            lifetimeHandles.insert(storage);
                        }
                    }
                }
            }
    for (auto &f : *m)
        for (auto &b : f)
            for (auto &i : b) {
                auto memory = percpu::memoryAccess(i);
                auto *ptr = memory.address;
                auto op = memory.operation;
                auto base = [&](StringRef kind) {
                    json::Object o{{"kind", kind},
                                   {"module", std::string(argv[1])},
                                   {"function", f.getName()}};
                    // 指令序号用于区分共享同一源码位置的不同访问。
                    o["source"] = m->getSourceFileName();
                    o["function_linkage"] = f.hasLocalLinkage() ? "local" : "external";
                    o["block_index"] = int64_t(positions[&i].first);
                    o["instruction_index"] = int64_t(positions[&i].second);
                    if (exportContexts &&
                        (kind == "access" || kind == "summary_access" || kind == "call_edge" ||
                         kind == "resource_slot_read" || kind == "resource_slot_write" ||
                         kind == "resource_slot_use"))
                        o["control_conditions"] = conditionsFor(i);
                    std::string instructionText;
                    raw_string_ostream instructionStream(instructionText);
                    i.print(instructionStream);
                    o["instruction_ir"] = instructionStream.str();
                    if (exportFlow)
                        o["debug_locations"] = std::move(*percpu::flowSite(i, positions).getArray("debug_locations"));
                    if (auto dl = i.getDebugLoc()) {
                        o["line"] = int64_t(dl.getLine());
                        o["column"] = int64_t(dl.getCol());
                        o["file"] = dl->getFilename();
                        o["directory"] = dl->getDirectory();
                        if (auto checksum = dl->getFile()->getChecksum()) {
                            o["source_checksum_kind"] = int64_t(checksum->Kind);
                            o["source_checksum"] = checksum->Value;
                        }
                    }
                    if (auto *boundary = percpu::instructionContextBoundary(i)) {
                        o["execution_context_boundary"] = boundary;
                        o["context_boundary_evidence"] = "DEBUG_SCOPE";
                    } else {
                        auto found = exitSuffixes.find(&f);
                        if (found == exitSuffixes.end())
                            found = exitSuffixes.emplace(&f, percpu::irqExitSuffix(f)).first;
                        if (found->second.count(&i)) {
                            o["execution_context_boundary"] = "IRQ_EXIT_TRANSITION_SUFFIX";
                            o["context_boundary_evidence"] = "MAY_FOLLOW_EXIT_IN_CFG";
                        }
                    }
                    const auto &sync = synchronization.at(i);
                    percpu::appendSyncFields(o, sync);
                    o["sync_scope"] = "FUNCTION_CFG_APIS_WRAPPERS_AND_X86_PATTERNS";
                    return o;
                };
                auto emitLifetime = [&](StringRef kind, Value *target,
                                        GlobalVariable *handle = nullptr) {
                    percpu::LifetimeTargets targets(m->getDataLayout(), &provenanceCache);
                    auto allocations = targets.trace(target, kind == "lifetime_free");
                    for (auto *allocation : allocations) {
                        auto event = base(kind);
                        event["allocation_function"] = allocation->getFunction()->getName();
                        event["allocation_function_linkage"] =
                            allocation->getFunction()->hasLocalLinkage() ? "local" : "external";
                        event["allocation_block_index"] = int64_t(positions[allocation].first);
                        event["allocation_instruction_index"] =
                            int64_t(positions[allocation].second);
                        event["allocation_scope"] = "ALLOCATION_SITE_NOT_CROSS_INVOCATION_OBJECT";
                        event["target_status"] = !targets.isIncomplete() && allocations.size() == 1
                                                     ? "SINGLE_SSA_ALLOCATION_ORIGIN"
                                                     : "PARTIAL";
                        if (handle) {
                            event["handle_symbol"] = handle->getName();
                            event["handle_linkage"] =
                                handle->hasLocalLinkage() ? "local" : "external";
                            event["handle_relation"] = "STORAGE_CELL_NOT_DYNAMIC_OBJECT";
                        }
                        emit(std::move(event));
                    }
                    if (allocations.empty() && kind == "lifetime_free") {
                        auto event = base("lifetime_unknown");
                        event["reason"] = "free_percpu target allocation unavailable";
                        emit(std::move(event));
                    }
                };
                auto emitHandle = [&](StringRef kind, Value *target) {
                    percpu::AddressAnalysis analysis(m->getDataLayout(), &provenanceCache);
                    std::set<GlobalVariable *> emittedHandles;
                    for (const auto &fact : analysis.traceHandles(target)) {
                        if (!lifetimeHandles.count(fact.handleStorage) ||
                            !emittedHandles.insert(fact.handleStorage).second) {
                            continue;
                        }
                        auto event = base(kind);
                        event["handle_symbol"] = fact.handleStorage->getName();
                        event["handle_linkage"] =
                            fact.handleStorage->hasLocalLinkage() ? "local" : "external";
                        event["handle_relation"] = "STORAGE_CELL_NOT_DYNAMIC_OBJECT";
                        event["target_status"] = "HANDLE_CONTENTS_NOT_PROVEN";
                        emit(std::move(event));
                    }
                };
                if (ptr) {
                    emitLifetime("lifetime_use", ptr);
                    emitHandle("lifetime_handle_use", ptr);
                }
                if (auto *store = dyn_cast<StoreInst>(&i)) {
                    auto *handle =
                        dyn_cast<GlobalVariable>(store->getPointerOperand()->stripPointerCasts());
                    if (lifetimeHandles.count(handle)) {
                        auto event = base("lifetime_handle_write");
                        event["handle_symbol"] = handle->getName();
                        event["handle_linkage"] = handle->hasLocalLinkage() ? "local" : "external";
                        event["handle_relation"] = "STORAGE_CELL_NOT_DYNAMIC_OBJECT";
                        event["handle_write_kind"] =
                            isa<ConstantPointerNull>(store->getValueOperand())
                                ? "NULL_CLEAR_NOT_FREE"
                                : "POINTER_ASSIGNMENT";
                        emit(std::move(event));
                        emitLifetime("lifetime_handle_bind", store->getValueOperand(), handle);
                    }
                }
                if (auto *call = dyn_cast<CallBase>(&i)) {
                    if (percpu::LifetimeTargets::isAllocation(*call)) {
                        emitLifetime("lifetime_allocate", call);
                        if (exportFlow)
                            emit(percpu::resourceUseAudit(*call, *m, positions));
                    }
                    if (auto *callee = call->getCalledFunction()) {
                        if (callee->getName() == "free_percpu" && call->arg_size() == 1) {
                            emitLifetime("lifetime_free", call->getArgOperand(0));
                            emitHandle("lifetime_handle_free", call->getArgOperand(0));
                        }
                    }
                }
                // 调度位置与联合路线分别导出，保持实际迁移和漏洞结论为 Unknown。
                auto attachMigrationWitness = [&](json::Object &event, const percpu::AddressFact &fact,
                                                  Instruction &use, const percpu::MigrationInterval &interval) {
                    auto coordinate = [&](Instruction *site) {
                        return json::Object{{"function", site->getFunction()->getName()},
                                            {"block_index", int64_t(positions.at(site).first)},
                                            {"instruction_index", int64_t(positions.at(site).second)}};
                    };
                    auto *start = fact.cpuSelectionRead ? fact.cpuSelectionRead : fact.acquire;
                    event["cpu_selection_read"] = coordinate(start);
                    json::Array scheduling;
                    for (auto *site : interval.schedulingSites) {
                        scheduling.push_back(coordinate(site));
                    }
                    event["migration_scheduling_sites"] = std::move(scheduling);
                    auto witness = percpu::migrationWitness(*start, use, interval);
                    json::Array segments;
                    if (start->getFunction() != use.getFunction() && interval.uniqueReturnSegments && interval.reachable) {
                        bool complete = !interval.segments.empty();
                        bool scheduled = false;
                        for (auto endpoints : interval.segments) {
                            auto segment = percpu::migrationWitness(*endpoints.first, *endpoints.second, interval);
                            bool hasScheduling = !segment.path.empty();
                            if (!hasScheduling) {
                                segment = percpu::migrationWitness(*endpoints.first, *endpoints.second, interval, false);
                            }
                            complete &= !segment.path.empty();
                            scheduled |= hasScheduling;
                            json::Array route;
                            for (auto *site : segment.path) {
                                route.push_back(coordinate(site));
                            }
                            segments.push_back(json::Object{{"path", std::move(route)},
                                                            {"contains_scheduling_site", hasScheduling}});
                        }
                        if (complete && scheduled) {
                            witness.status = "BOUNDED_CROSS_FRAME_CFG_WITNESS_REQUIRES_CALL_AND_BRANCH_SEMANTICS";
                        }
                    }
                    event["migration_joint_segments"] = std::move(segments);
                    event["migration_joint_path_status"] = witness.status;
                    event["actual_cpu_change"] = "UNKNOWN";
                    json::Array path;
                    for (auto *site : witness.path) {
                        path.push_back(coordinate(site));
                    }
                    event["migration_joint_path"] = std::move(path);
                };
                auto attachAcquisition = [&](json::Object &event, const percpu::AddressFact &fact) {
                    event["cpu_selector"] = percpu::cpuSelectionName(fact.cpuSelection);
                    if (fact.cpuOffsetConflict) {
                        event["instance_status"] = "UNKNOWN_DOUBLE_CPU_OFFSET";
                    }
                    event["target_object_kind"] = "STATIC_PERCPU";
                    if (fact.acquire) {
                        event["acquire_function"] = fact.acquire->getFunction()->getName();
                        event["acquire_function_linkage"] =
                            fact.acquire->getFunction()->hasLocalLinkage() ? "local" : "external";
                        event["acquire_block_index"] = int64_t(positions[fact.acquire].first);
                        event["acquire_instruction_index"] =
                            int64_t(positions[fact.acquire].second);
                    }
                    if (fact.cpuSelection == percpu::CPUSelection::Explicit && !fact.cpu) {
                        event["cpu_operand_status"] = "UNKNOWN_EXPRESSION";
                    }
                    if (fact.cpu) {
                        event["cpu_operand_status"] =
                            isa<ConstantInt>(fact.cpu) ? "CONSTANT" : "SYMBOLIC";
                        if (auto *argument = dyn_cast<Argument>(fact.cpu)) {
                            event["cpu_operand_function"] = argument->getParent()->getName();
                        } else if (auto *expression = dyn_cast<Instruction>(fact.cpu)) {
                            event["cpu_operand_function"] = expression->getFunction()->getName();
                        }
                        std::string text;
                        raw_string_ostream stream(text);
                        fact.cpu->printAsOperand(stream, false);
                        event["cpu_operand"] = stream.str();
                        if (auto *constant = dyn_cast<ConstantInt>(fact.cpu)) {
                            if (constant->getBitWidth() <= 64) {
                                event["cpu_constant_unsigned"] =
                                    std::to_string(constant->getZExtValue());
                            }
                        }
                    }
                };
                if (exportFlow) {
                    auto *load = dyn_cast<LoadInst>(&i);
                    auto *store = dyn_cast<StoreInst>(&i);
                    Value *slotPointer = load ? load->getPointerOperand()
                                             : store ? store->getPointerOperand() : nullptr;
                    Type *slotType = load ? load->getType()
                                          : store ? store->getValueOperand()->getType() : nullptr;
                    if (slotPointer && slotType->isPointerTy()) {
                        if (auto slot = percpu::sharedFlowSlot(slotPointer, m->getDataLayout())) {
                            auto event = base(load ? "resource_slot_read" : "resource_slot_write");
                            event["slot_symbol"] = slot->storage->getName();
                            event["slot_linkage"] = slot->storage->hasLocalLinkage() ? "local" : "external";
                            event["slot_byte_offset"] = slot->offset;
                            event["slot_width_bytes"] = int64_t(m->getDataLayout().getTypeStoreSize(slotType).getFixedValue());
                            event["volatile"] = load ? load->isVolatile() : store->isVolatile();
                            event["atomic"] = load ? load->isAtomic() : store->isAtomic();
                            event["slot_flow_status"] = "ORDER_AND_REACHING_WRITE_UNKNOWN";
                            auto *value = load ? static_cast<Value *>(load) : store->getValueOperand();
                            event["pointer_value"] = percpu::flowValue(value, {}, positions);
                            emit(std::move(event));
                            // 槽位地址普查不跟随内容；对每个读取快照另行普查显式后续用途。
                            if (load)
                                emit(percpu::resourceUseAudit(*load, *m, positions));
                            if (store) {
                                percpu::AddressAnalysis analysis(m->getDataLayout(), &provenanceCache, true);
                                for (const auto &fact : analysis.trace(value)) {
                                    auto publication = base("resource_slot_publication");
                                    publication["symbol"] = fact.resource->getName();
                                    publication["resource_linkage"] = fact.resource->hasLocalLinkage() ? "local" : "external";
                                    publication["provenance_status"] = analysis.isIncomplete() || fact.cpuOffsetConflict ? "PARTIAL" : "RESOLVED_WITHIN_MODEL";
                                    publication["provenance_alternatives"] = analysis.hasAlternatives();
                                    publication["offset_status"] = fact.offsetKnown ? "KNOWN" : "UNKNOWN";
                                    if (fact.offsetKnown)
                                        publication["byte_offset"] = fact.byteOffset;
                                    attachAcquisition(publication, fact);
                                    publication["resource_flow"] = percpu::resourceFlow(fact, positions);
                                    publication["pointer_value"] = percpu::flowValue(value, {}, positions);
                                    emit(std::move(publication));
                                }
                            }
                        }
                    }
                }
                if (exportFlow && ptr) {
                    percpu::AddressAnalysis slotAnalysis(m->getDataLayout(), &provenanceCache, true);
                    for (const auto &fact : slotAnalysis.traceSharedSlots(ptr)) {
                        auto event = base("resource_slot_use");
                        event["slot_symbol"] = fact.flowSlotStorage->getName();
                        event["slot_linkage"] = fact.flowSlotStorage->hasLocalLinkage() ? "local" : "external";
                        event["slot_byte_offset"] = fact.flowSlotOffset;
                        event["slot_width_bytes"] = int64_t(m->getDataLayout().getPointerTypeSize(fact.flowSlotLoad->getType()));
                        event["slot_read_value"] = percpu::flowValue(fact.flowSlotLoad, fact.flowSlotCalls, positions);
                        event["pointer_value"] = percpu::flowValue(ptr, {}, positions);
                        event["resource_flow"] = percpu::resourceFlow(fact, positions);
                        event["operation"] = op;
                        event["offset_status"] = fact.offsetKnown ? "KNOWN" : "UNKNOWN";
                        if (fact.offsetKnown)
                            event["byte_offset"] = fact.byteOffset;
                        auto size = m->getDataLayout().getTypeStoreSize(memory.type);
                        if (!size.isScalable())
                            event["access_bytes"] = int64_t(size.getFixedValue());
                        event["slot_flow_status"] = "ORDER_AND_REACHING_WRITE_UNKNOWN";
                        emit(std::move(event));
                    }
                }
                if (i.getType()->isPointerTy() || i.getOpcode() == Instruction::Add) {
                    percpu::AddressAnalysis analysis(m->getDataLayout(), &provenanceCache);
                    for (const auto &fact : analysis.trace(&i)) {
                        if (fact.acquire != &i) {
                            continue;
                        }
                        auto event = base("acquire");
                        event["symbol"] = fact.resource->getName();
                        event["resource_linkage"] =
                            fact.resource->hasLocalLinkage() ? "local" : "external";
                        event["provenance_status"] =
                            analysis.isIncomplete() ? "PARTIAL" : "RESOLVED_WITHIN_MODEL";
                        attachAcquisition(event, fact);
                        emit(std::move(event));
                    }
                }
                // 未解析的指针读取单列为覆盖诊断，不将缺失来源解释为安全。
                if (auto *load = dyn_cast<LoadInst>(&i)) {
                    if (load->getType()->isPointerTy()) {
                        percpu::AddressAnalysis analysis(m->getDataLayout(), &provenanceCache);
                        auto targets = analysis.trace(load);
                        if (targets.empty() || analysis.isIncomplete()) {
                            auto diagnostic = base("pointer_target_unresolved");
                            diagnostic["reason"] = "no Per-CPU target resolved; may be external or "
                                                   "unsupported memory flow";
                            emit(std::move(diagnostic));
                        }
                    }
                }
                if (ptr) {
                    percpu::AddressAnalysis addressAnalysis(m->getDataLayout(), &provenanceCache, exportFlow);
                    for (auto fact : addressAnalysis.trace(ptr)) {
                        fact = percpu::memoryLocation(fact, memory.gsRelative);
                        auto *g = fact.resource;
                        auto o = base("access");
                        o["symbol"] = g->getName();
                        o["provenance_alternatives"] = addressAnalysis.hasAlternatives();
                        o["provenance_status"] =
                            addressAnalysis.isIncomplete() || fact.cpuOffsetConflict
                                ? "PARTIAL"
                                : "RESOLVED_WITHIN_MODEL";
                        o["resource_linkage"] = g->hasLocalLinkage() ? "local" : "external";
                        o["operation"] = op;
                        attachAcquisition(o, fact);
                        if (exportFlow) {
                            o["resource_flow"] = percpu::resourceFlow(fact, positions);
                            o["pointer_value"] = percpu::flowValue(ptr, {}, positions);
                        }
                        o["confidence"] = "address-expression";
                        o["offset_status"] = fact.offsetKnown ? "KNOWN" : "UNKNOWN";
                        if (fact.offsetKnown) {
                            o["byte_offset"] = fact.byteOffset;
                        }
                        auto *accessType = memory.type;
                        if (auto *constant = dyn_cast_or_null<ConstantInt>(memory.storedValue)) {
                            if (constant->getBitWidth() <= 64) {
                                o["stored_constant_unsigned"] =
                                    std::to_string(constant->getZExtValue());
                            }
                        } else if (auto expression = percpu::scalarExpression(memory.storedValue)) {
                            o["stored_value_expression"] = std::move(*expression);
                        }
                        if (memory.gsRelative) {
                            o["access_model"] = "X86_GS_SINGLE_MEMORY_V2";
                        }
                        if (accessType->isIntegerTy()) {
                            o["scalar_width"] = int64_t(accessType->getIntegerBitWidth());
                        }
                        auto size = m->getDataLayout().getTypeStoreSize(accessType);
                        if (!size.isScalable()) {
                            o["access_bytes"] = int64_t(size.getFixedValue());
                        }
                        std::string s;
                        raw_string_ostream os(s);
                        ptr->print(os);
                        o["address_ir"] = os.str();
                        if (fact.acquire && fact.cpuSelection == percpu::CPUSelection::Current) {
                            auto interval = percpu::migrationInterval(fact, i, synchronization);
                            attachMigrationWitness(o, fact, i, interval);
                            o["migration_interval_scope"] = interval.scope;
                            o["migration_interval"] =
                                interval.protectedThroughout ? "PROVEN_PROTECTED" : "UNKNOWN";
                            json::Array returnChain;
                            for (auto *call : fact.acquisitionReturns) {
                                returnChain.push_back(json::Object{
                                    {"function", call->getFunction()->getName()},
                                    {"block_index", int64_t(positions[call].first)},
                                    {"instruction_index", int64_t(positions[call].second)},
                                    {"callee", call->getCalledFunction()->getName()}});
                            }
                            o["migration_return_chain"] = std::move(returnChain);
                            auto candidate = o;
                            candidate["kind"] = "rq1_candidate";
                            candidate["static_status"] = interval.protectedThroughout
                                                             ? "PROTECTED"
                                                             : "NEEDS_CONTEXT_AND_SEMANTICS";
                            candidate["migration_feasibility"] =
                                interval.hasUnprotectedSchedulingPoint
                                    ? "SCHEDULING_POINT_REQUIRES_TASK_CONTEXT"
                                    : "UNKNOWN";
                            candidate["semantic_requirement"] = "UNKNOWN";
                            candidate["verdict"] = "Unknown";
                            // 报告已保护结果便于检验过滤原因，不把它计为待复核候选。
                            emit(std::move(candidate));
                        }
                        emit(std::move(o));
                    }
                }
                if (auto *call = dyn_cast<CallBase>(&i)) {
                    if (call->isInlineAsm()) {
                        auto effect = percpu::architectureSync(*call);
                        auto o = base(effect == percpu::ArchitectureSync::Unknown
                                          ? (memory.gsRelative ? "architecture_memory"
                                                               : "unresolved_inline_asm")
                                          : "architecture_sync");
                        if (effect == percpu::ArchitectureSync::Unknown && !memory.gsRelative) {
                            o["reason"] =
                                "inline assembly memory effects require architecture model";
                        } else {
                            o["effect"] = percpu::architectureSyncName(effect);
                            o["architecture_model"] = "X86_EXACT_SYNC_AND_GS_READ_V2";
                        }
                        emit(std::move(o));
                    } else if (auto *callee = call->getCalledFunction()) {
                        auto edge = base("call_edge");
                        edge["callee"] = callee->getName();
                        edge["callee_linkage"] = callee->hasLocalLinkage() ? "local" : "external";
                        edge["callee_defined"] = !callee->isDeclaration();
                        if (exportContexts) {
                            edge["scalar_arguments"] = percpu::scalarCallArguments(*call);
                            // 实参根保留调用者作用域，供跨入口来源分析逐层传播。
                            json::Array arguments;
                            for (unsigned index = 0; index < call->arg_size(); ++index)
                                if (call->getArgOperand(index)->getType()->isPointerTy())
                                    arguments.push_back(json::Object{
                                        {"index", int64_t(index)},
                                        {"value",
                                         percpu::callbackValue(call->getArgOperand(index))},
                                        {"address",
                                         percpu::skbRelativeAddress(call->getArgOperand(index),
                                                                    m->getDataLayout())}});
                            edge["pointer_arguments"] = std::move(arguments);
                            if (call->getType()->isPointerTy())
                                edge["pointer_result"] = percpu::callbackObject(call);
                        }
                        if (auto *boundary = percpu::knownContextBoundary(callee->getName())) {
                            edge["execution_context_boundary"] = boundary;
                        }
                        emit(std::move(edge));
                        auto calleeName = callee->getName();
                        if ((calleeName == "__cpuhp_setup_state" ||
                             calleeName == "__cpuhp_setup_state_cpuslocked") &&
                            call->arg_size() == 6) {
                            for (unsigned argument : {3u, 4u}) {
                                if (auto *handler = dyn_cast<Function>(
                                        call->getArgOperand(argument)->stripPointerCasts())) {
                                    auto registration = base("cpuhp_registration");
                                    registration["entry_function"] = handler->getName();
                                    registration["entry_function_linkage"] =
                                        handler->hasLocalLinkage() ? "local" : "external";
                                    registration["callback_role"] =
                                        argument == 3 ? "STARTUP" : "TEARDOWN";
                                    registration["callback_signature"] =
                                        !handler->isVarArg() &&
                                                handler->getReturnType()->isIntegerTy(32) &&
                                                handler->arg_size() == 1 &&
                                                handler->getArg(0)->getType()->isIntegerTy(32)
                                            ? "INT32_CPU_SINGLE"
                                            : "UNKNOWN";
                                    registration["registration_identity"] =
                                        !callee->hasLocalLinkage() && !callee->isWeakForLinker()
                                            ? "KERNEL_CPUHP_API"
                                            : "UNKNOWN";
                                    registration["registration_execution"] = "MAY_EXECUTE";
                                    registration["state_semantics"] =
                                        "REQUEST_ARGUMENT_NOT_EFFECTIVE_DYNAMIC_STATE";
                                    if (auto *state =
                                            dyn_cast<ConstantInt>(call->getArgOperand(0))) {
                                        if (state->getBitWidth() <= 32) {
                                            registration["requested_state"] = state->getSExtValue();
                                        }
                                    }
                                    if (auto *invoke =
                                            dyn_cast<ConstantInt>(call->getArgOperand(2))) {
                                        registration["invoke_at_registration"] = !invoke->isZero();
                                    }
                                    if (auto *multi =
                                            dyn_cast<ConstantInt>(call->getArgOperand(5))) {
                                        registration["multi_instance"] = !multi->isZero();
                                    }
                                    registration["execution_context"] = "UNKNOWN";
                                    registration["lifecycle_effect"] =
                                        "NOT_INFERRED_FROM_CALLBACK_ROLE";
                                    emit(std::move(registration));
                                }
                            }
                        }
                        // 异步回调有独立入口身份，但不会作为同步直接调用展开。
                        if (auto asynchronous = percpu::asyncRCU(*call)) {
                            auto registration = base(asynchronous->getString("kind") == "UNKNOWN"
                                                         ? "rcu_callback_registration_unknown"
                                                         : "rcu_callback_registration");
                            for (auto &field : *asynchronous)
                                if (field.first != "kind")
                                    registration[field.first] = std::move(field.second);
                            emit(std::move(registration));
                        }
                        auto registrations = percpu::registeredEntries(*call);
                        for (const auto &entry : registrations.entries) {
                            auto registration = base("entry_registration");
                            registration["entry_function"] = entry.function->getName();
                            registration["entry_function_linkage"] =
                                entry.function->hasLocalLinkage() ? "local" : "external";
                            registration["entry_context"] = entry.context;
                            registration["evidence_kind"] = entry.evidence;
                            registration["registration_execution"] = "MAY_EXECUTE";
                            if (entry.timerMode)
                                registration["hrtimer_mode"] = int64_t(*entry.timerMode);
                            if (entry.cpuAffinity)
                                registration["entry_cpu_affinity"] = entry.cpuAffinity;
                            if (entry.callbackSlotChecked) {
                                registration["descriptor_callback_slot_status"] =
                                    "NO_MODULE_CALLBACK_WRITE_OR_ESCAPE";
                                registration["descriptor_selection_status"] =
                                    "MAY_BE_SELECTED_NOT_PROVEN_ACTIVE";
                            }
                            if (entry.descriptor) {
                                registration["descriptor"] = entry.descriptor->getName();
                                registration["descriptor_target_status"] = "INITIALIZER_CANDIDATE";
                                registration["descriptor_member"] = entry.descriptorMember;
                                registration["descriptor_member_offset_bits"] =
                                    int64_t(entry.memberOffsetBits);
                            }
                            emit(std::move(registration));
                        }
                        for (auto *reason : registrations.unknown) {
                            auto registration = base("entry_registration_unknown");
                            registration["callee"] = calleeName;
                            registration["reason"] = reason;
                            emit(std::move(registration));
                        }
                        // 调用点只实例化直接参数访问；被调函数位置另存，避免冒充调用者指令。
                        if (!callee->isDeclaration()) {
                            for (const auto &effect : parameterSummaries.get(*callee)) {
                                percpu::AddressAnalysis analysis(m->getDataLayout(),
                                                                 &provenanceCache, exportFlow);
                                auto *actual =
                                    call->getArgOperand(effect.address.parameter->getArgNo());
                                for (auto fact : analysis.trace(actual)) {
                                    // 被调模板的相对上下文追加当前调用点，保留实际实参到访问的完整链。
                                    percpu::AddressFact evidenceFact = fact;
                                    if (exportFlow) {
                                        evidenceFact.flowSteps.push_back({"ACTUAL_TO_FORMAL", actual,
                                            effect.address.parameter, call, {}, {call}});
                                        for (auto step : effect.address.flowSteps) {
                                            step.sourceCalls.insert(step.sourceCalls.begin(), call);
                                            step.targetCalls.insert(step.targetCalls.begin(), call);
                                            evidenceFact.flowSteps.push_back(std::move(step));
                                        }
                                    }
                                    auto actualFlow = exportFlow ? percpu::resourceFlow(evidenceFact, positions)
                                                                 : json::Array{};
                                    fact = parameterSummaries.instantiate(effect, *call, fact);
                                    auto event = base("summary_access");
                                    // 原始摘要不继承调用点状态；入口绑定后才沿同步上下文图连接被调访问。
                                    event["callsite_cpu_pinning"] = event["cpu_pinning"];
                                    event["callsite_irq_state"] = event["irq_state"];
                                    event["callsite_bh_state"] = event["bh_state"];
                                    event["callsite_bh_min_depth"] = event["bh_min_depth"];
                                    event["cpu_pinning"] = "UNKNOWN";
                                    event["preempt_min_depth"] = int64_t(0);
                                    event["migration_min_depth"] = int64_t(0);
                                    event["irq_state"] = "UNKNOWN";
                                    event["bh_state"] = "UNKNOWN";
                                    event["bh_min_depth"] = int64_t(0);
                                    event["sync_scope"] = "CALLSITE_ONLY_CALLEE_NOT_ANALYZED";
                                    std::string calleeInstruction;
                                    raw_string_ostream calleeStream(calleeInstruction);
                                    effect.site->print(calleeStream);
                                    event["callee_instruction_ir"] = calleeStream.str();
                                    if (exportContexts)
                                        event["callee_control_conditions"] =
                                            conditionsFor(*effect.site);
                                    if (auto *boundary =
                                            percpu::instructionContextBoundary(*effect.site)) {
                                        event["callee_site_context_boundary"] = boundary;
                                    }
                                    event["callee"] = callee->getName();
                                    event["callee_linkage"] =
                                        callee->hasLocalLinkage() ? "local" : "external";
                                    if (auto *boundary =
                                            percpu::knownContextBoundary(callee->getName())) {
                                        event["callee_context_boundary"] = boundary;
                                    }
                                    auto size =
                                        m->getDataLayout().getTypeStoreSize(effect.accessType);
                                    if (!size.isScalable()) {
                                        event["access_bytes"] = int64_t(size.getFixedValue());
                                    }
                                    if (effect.accessType->isIntegerTy()) {
                                        event["scalar_width"] =
                                            int64_t(effect.accessType->getIntegerBitWidth());
                                    }
                                    if (auto *value =
                                            dyn_cast_or_null<ConstantInt>(effect.storedValue)) {
                                        if (value->getBitWidth() <= 64) {
                                            event["stored_constant_unsigned"] =
                                                std::to_string(value->getZExtValue());
                                        }
                                    }
                                    event["symbol"] = fact.resource->getName();
                                    event["resource_linkage"] =
                                        fact.resource->hasLocalLinkage() ? "local" : "external";
                                    if (exportFlow) {
                                        event["resource_flow"] = std::move(actualFlow);
                                        event["pointer_value"] = percpu::flowValue(percpu::memoryAccess(*effect.site).address, {call}, positions);
                                        event["resource_flow_scope"] = "INSTANTIATED_PARAMETER_BODY";
                                    }
                                    event["argument_index"] =
                                        int64_t(effect.address.parameter->getArgNo());
                                    event["operation"] = effect.operation;
                                    attachAcquisition(event, fact);
                                    event["execution"] = "MAY_EXECUTE";
                                    event["summary_scope"] = "PARAMETER_PROVENANCE_LOCAL_CFG";
                                    event["provenance_alternatives"] =
                                        analysis.hasAlternatives() || effect.alternatives;
                                    event["provenance_status"] = analysis.isIncomplete() ||
                                                                         effect.partial ||
                                                                         fact.cpuOffsetConflict
                                                                     ? "PARTIAL"
                                                                     : "RESOLVED_WITHIN_MODEL";
                                    event["offset_status"] = fact.offsetKnown ? "KNOWN" : "UNKNOWN";
                                    if (fact.offsetKnown) {
                                        event["byte_offset"] = fact.byteOffset;
                                    }
                                    if (effect.gsRelative) {
                                        event["access_model"] = "X86_GS_SINGLE_MEMORY_V2";
                                    }
                                    event["callee_block_index"] =
                                        int64_t(positions[effect.site].first);
                                    event["callee_instruction_index"] =
                                        int64_t(positions[effect.site].second);
                                    if (auto location = effect.site->getDebugLoc()) {
                                        event["callee_file"] = location->getFilename();
                                        event["callee_directory"] = location->getDirectory();
                                        event["callee_line"] = int64_t(location.getLine());
                                        event["callee_column"] = int64_t(location.getCol());
                                        if (auto checksum = location->getFile()->getChecksum()) {
                                            event["callee_source_checksum_kind"] =
                                                int64_t(checksum->Kind);
                                            event["callee_source_checksum"] = checksum->Value;
                                        }
                                    }
                                    if (fact.acquire &&
                                        fact.cpuSelection == percpu::CPUSelection::Current) {
                                        auto interval = percpu::parameterMigrationInterval(
                                            fact, *call, *effect.site, synchronization,
                                            provenanceCache);
                                        attachMigrationWitness(event, fact, *effect.site, interval);
                                        event["migration_interval_scope"] = interval.scope;
                                        event["migration_interval"] = interval.protectedThroughout
                                                                          ? "PROVEN_PROTECTED"
                                                                          : "UNKNOWN";
                                        auto candidate = event;
                                        candidate["kind"] = "rq1_candidate";
                                        candidate["access_origin"] = "PARAMETER_SUMMARY";
                                        candidate["static_status"] =
                                            interval.protectedThroughout
                                                ? "PROTECTED"
                                                : "NEEDS_CONTEXT_AND_SEMANTICS";
                                        candidate["migration_feasibility"] =
                                            interval.hasUnprotectedSchedulingPoint
                                                ? "SCHEDULING_POINT_REQUIRES_TASK_CONTEXT"
                                                : "UNKNOWN";
                                        candidate["semantic_requirement"] = "UNKNOWN";
                                        candidate["verdict"] = "Unknown";
                                        emit(std::move(candidate));
                                    }
                                    emit(std::move(event));
                                }
                            }
                        }
                        auto n = callee->getName();
                        if (n.contains("percpu") || n.contains("this_cpu") ||
                            n.contains("raw_cpu")) {
                            auto o = base("api_call");
                            o["callee"] = n;
                            emit(std::move(o));
                        }
                    }
                }
            }
    if (exportContexts) {
        synchronization.visitContexts([&](Function &function, const percpu::SyncContext &context,
                                          const percpu::SyncEvaluation &result) {
            json::Array sites, calls, flags, pointers;
            for (const auto &site : result.sites) {
                auto position = positions.at(site.site);
                json::Object value{{"block_index", int64_t(position.first)},
                                   {"instruction_index", int64_t(position.second)}};
                percpu::appendSyncFields(value, site.state);
                sites.push_back(std::move(value));
            }
            for (const auto &child : result.children) {
                auto position = positions.at(child.first);
                calls.push_back(json::Object{{"block_index", int64_t(position.first)},
                                             {"instruction_index", int64_t(position.second)},
                                             {"child_context", int64_t(child.second)}});
            }
            for (auto flag : std::get<4>(context)) {
                flags.push_back(percpu::syncIRQName(flag));
            }
            for (bool safe : std::get<5>(context)) {
                pointers.push_back(safe);
            }
            emit(json::Object{
                {"kind", "sync_context"},
                {"function", function.getName()},
                {"function_linkage", function.hasLocalLinkage() ? "local" : "external"},
                {"source", m->getSourceFileName()},
                {"context_local_index", int64_t(result.contextIndex)},
                {"context_model_version", "IF_ALIAS_CONTEXT_V1"},
                {"entry_preempt_depth", int64_t(std::get<0>(context))},
                {"entry_migration_depth", int64_t(std::get<1>(context))},
                {"entry_bh_depth", int64_t(std::get<2>(context))},
                {"entry_irq_state", percpu::syncIRQName(std::get<3>(context))},
                {"argument_if_states", std::move(flags)},
                {"argument_memory_safe", std::move(pointers)},
                {"sites", std::move(sites)},
                {"calls", std::move(calls)},
                {"pinning_throughout", result.pinningThroughout}});
        });
    }
    emit(json::Object{{"kind", "analysis_stats"},
                      {"sync_flag_trace_budget_hits", int64_t(synchronization.flagTraceBudgetHits())},
                      {"sync_summary_queries", int64_t(synchronization.summaryQueries())},
                      {"sync_summary_computations", int64_t(synchronization.summaryComputations())},
                      {"slot_queries", int64_t(provenanceCache.slotQueries)},
                      {"slot_computations", int64_t(provenanceCache.slotComputations)},
                      {"return_queries", int64_t(provenanceCache.returnQueries)},
                      {"return_computations", int64_t(provenanceCache.returnComputations)}});
}
