#!/usr/bin/env python3
"""首版统一入口：索引、上下文、三类分析及离线模型复核，保留逐项 Unknown。"""
import argparse
import json
from pathlib import Path
import sqlite3
import resource
import time

from index_ids import build_index
from percpu.ack_source_audit import audit_ack_sources
from percpu.network_lifecycle import audit_network_lifecycles
from percpu.bh_prefix import audit_bh_prefix
from percpu.napi_suffix import audit_napi_suffix
from percpu.napi_objects import audit_napi_objects
from percpu.clean_rx import audit_clean_rx
from percpu.reset_chain import audit_reset_chain
from percpu.rq3_triage import triage_rq3
from percpu.counter_protocol import audit_counters
from percpu.aperfmperf_static import hybrid_capacity_phase
from percpu.seqcount_audit import audit_seqcount, request_protocol_evidence
from percpu.json_io import iter_json_lines, atomic_json
from percpu.contexts import bind_contexts, field_conflicts
from percpu.resource_graph import build_resource_graph
from percpu.finite_execution import FiniteExecutions, validate_joint_candidate, attach_sync_transfers
from percpu.function_summaries import FunctionSummaries
from percpu.dependencies import dependency_plan
from percpu.slices import write_slices
from percpu.atomic_regions import candidate_atomic_regions
from percpu.rule_adapters import adapt_rules
from percpu.candidate_resolution import irq_continuity, resolve_protocol_rows
from percpu.resource_flow_review import audit_resource_flow, apply_resource_flow_review
from percpu.summary_review import summary_accesses
from percpu.evidence import request_evidence, proof_obligations
from percpu.coverage import coverage_report
from percpu.identity import make_id
from percpu.lifetime import collect_candidates, verify_lifetime
from percpu.lifetime_discovery import discover_lifetimes
from percpu.lifetime_epochs import scenarios_for_candidates, verify_epoch_scenario
from percpu.model_interface import run_offline, schema_validate, strict_json
from percpu.online_model import create_provider, run_online, ProviderError
from percpu.path_review import review_paths
from percpu.replay import analyzer_snapshot, anchor_commands, digest_file
from percpu.reporting import portable_value, write_reports
from percpu.review_requests import prepare_request
from percpu.rq1_context import candidate_identity, candidate_accesses, context_evidence
from percpu.source_contexts import catalog_entries
from percpu.caller_conditions import CallerConditions
from percpu.object_callbacks import callback_bindings
from percpu.callback_reaching import CallbackReaching
from percpu.queue_bindings import bind_queue_instances, verify_queue_bound_protocol
from percpu.root_provenance import RootProvenance
from percpu.event_order import verify_event_order
from percpu.joint_phi import analyze_joint_paths
from percpu.rollback_paths import analyze_rollback_paths
from percpu.idr_bridge import verify_idr_bridges
from percpu.idr_status import status_evidence, verify_status_trace
from percpu.work_mapping import analyze_work_mapping
from percpu.handoff_paths import analyze_handoff_paths
from percpu.handoff_model import static_evidence as handoff_evidence
from percpu.handoff_lifecycle import verify_handoff_trace
from percpu.owner_focus import analyze_owner_focus
from percpu.owner_reaching import analyze_owner_reaching
from percpu.ownership_model import field_evidence
from percpu.ownership_lifecycle import verify_ownership_trace
from percpu.skb_protocol import protocol_observations, verify_protocol, validate_model as validate_skb_model


def read_lines(path):
    """逐行读取静态证据，空文件保留为空集合。"""
    return list(iter_json_lines(path))


def save(path, value):
    """所有机器结果与人工报告共用同一份已保存证据。"""
    atomic_json(path, value)


def unknown(reason, **details):
    """覆盖不足和等待离线输入都保留候选，不补造安全结论。"""
    return dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=reason, **details)


def offline_review(request, identifier, kind, args, bundle, indexed, bound):
    """离线响应优先；显式启用在线接口时补缺失响应，Q3 仍核对实例和初值。"""
    destination = args.output / 'requests' / identifier
    save(destination / 'input.json', request)
    supplied = bundle.get(identifier)
    provider = getattr(args, '_online_provider', None)
    if supplied is None and provider is None:
        return unknown('OFFLINE_RESPONSE_REQUIRED', request_id=identifier)
    if supplied is not None and not isinstance(supplied, dict):
        return unknown('OFFLINE_BUNDLE_ITEM_INVALID', request_id=identifier)
    supplied = supplied or {}
    if supplied.get('response'):
        response = Path(supplied['response'])
        if not response.is_absolute():
            response = args.offline.parent / response
        try:
            validation = run_offline(destination / 'input.json', response, destination / 'review')
        except (OSError, ValueError) as error:
            return unknown('OFFLINE_RESPONSE_UNAVAILABLE', detail=str(error))
        origin = 'OFFLINE'
    elif provider is not None and (not supplied or set(supplied) <= {'initial', 'instance'}):
        validation = run_online(request, provider, destination / 'review')
        origin = 'ONLINE'
    else:
        return unknown('OFFLINE_BUNDLE_ITEM_INVALID', request_id=identifier)
    if not validation.get('accepted'):
        return unknown(origin + '_RESPONSE_REJECTED', validation=validation)
    if kind == 'RQ1':
        return dict(
            result='SEMANTIC_RESPONSE_VALIDATED',
            verdict='Unknown',
            retain_candidate=True,
            classification=validation['response']['result']['classification'],
            validation=validation,
        )
    records, summary = review_paths(
        request, validation, indexed, bound, supplied.get('initial', {}),
        supplied.get('instance', 'UNKNOWN'), args.solver.resolve(), getattr(args, '_joint_executions', None),
    )
    if request.get('analysis_evidence'):
        for record in records:
            record['analysis_evidence'] = request['analysis_evidence']
        summary['analysis_evidence'] = request['analysis_evidence']
    save(destination / 'path-results.json', records)
    save(destination / 'path-summary.json', summary)
    return summary


def analyze(args):
    """以一个不可覆盖的结果目录串联首版流程，所有额外时序均来自显式输入。"""
    analysis_started = time.perf_counter()
    costs = {}
    args._online_provider = create_provider(args.llm_config, getattr(args, 'llm_env_file', None)) if getattr(args, 'llm_config', None) else None
    args.output.mkdir(parents=True, exist_ok=False)
    if args.manifest:
        if not all((args.source_root, args.revision, args.config)):
            raise ValueError('--manifest requires --source-root, --revision and --config')
        args.index = args.output / 'index'
        build_index(args.manifest, args.index, args.source_root, args.revision, args.config)
    if getattr(args, 'idr_bridges', None) and not getattr(args, 'handoff_model', None):
        raise ValueError('--idr-bridges requires --handoff-model')
    bridge_index_sha = digest_file(args.index / 'events.jsonl') if getattr(args, 'idr_bridges', None) else None
    indexed = read_lines(args.index / 'events.jsonl')
    if bridge_index_sha and digest_file(args.index / 'events.jsonl') != bridge_index_sha:
        raise ValueError('BRIDGE_INDEX_CHANGED_DURING_LOAD')
    run = strict_json((args.index / 'run.json').read_text())
    if '--callers-only' in (run.get('execution') or {}).get('scanner_options', []):
        raise ValueError('CALLER_ONLY_INDEX_IS_NOT_RESOURCE_ANALYSIS_INPUT')
    configuration = args.config.read_text().splitlines()
    if digest_file(args.config) != run['config_hash']:
        raise ValueError('CONFIG_SNAPSHOT_DIFFERS_FROM_INDEX')
    if 'CONFIG_X86_64=y' not in configuration or 'CONFIG_SMP=y' not in configuration or 'CONFIG_PREEMPT_RT=y' in configuration:
        raise ValueError('TARGET_CONFIGURATION_OUTSIDE_BASIC_X86_64_SMP_NON_RT_SCOPE')
    seqcount_evidence = audit_seqcount(indexed, args.source_root, args.config, args.solver.resolve())
    save(args.output / 'contexts/seqcount-protocol.json', seqcount_evidence)
    bundle = strict_json(args.offline.read_text()) if args.offline else {}
    if not isinstance(bundle, dict):
        raise ValueError('offline bundle must be an object keyed by request ID')
    entries = strict_json(args.entries.read_text()) if args.entries else []
    source_diagnostics = []
    entry_catalog_evidence = None
    if args.entry_catalog:
        catalog = strict_json(args.entry_catalog.read_text())
        source_entries, source_diagnostics = catalog_entries(indexed, catalog)
        catalog_copy = args.output / 'contexts/source-catalog.json'
        save(catalog_copy, catalog)
        entry_catalog_evidence = dict(file=str(catalog_copy.resolve()), sha256=digest_file(catalog_copy), catalog_id=catalog.get('catalog_id'))
        entries.extend(source_entries)
    save(args.output / 'contexts/entry-contracts.json', entries)
    bound, diagnostics = bind_contexts(indexed, entries)
    diagnostics.extend(source_diagnostics)
    irq_subsystems = getattr(args, 'rq3_irq_subsystem', None) or []
    rq3_bound = bound
    rq3_diagnostics = []
    if irq_subsystems:
        rq3_bound, rq3_diagnostics = bind_contexts(indexed, entries, irq_subsystems=irq_subsystems)
    stage_started = time.perf_counter()
    summaries = FunctionSummaries(indexed, run,
                                  max_updates=getattr(args, 'summary_update_budget', 10000),
                                  max_offsets=getattr(args, 'summary_offset_budget', 8)).solve()
    costs['function_summaries_seconds'] = time.perf_counter() - stage_started
    summaries['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
    sequences = []
    if getattr(args, 'joint_scenarios', None):
        scenarios = strict_json(args.joint_scenarios.read_text())
        if (scenarios['scope'] != 'ORDERED_TASK_ENTRIES_V1' or scenarios['analysis_run_id'] != run['analysis_run_id'] or
                scenarios['input_index_sha256'] != summaries['input_index_sha256']):
            raise ValueError('joint scenario input binding mismatch')
        sequences = scenarios['sequences']
    joint_started = time.perf_counter()
    joint = FiniteExecutions(indexed, run).build(preferred={item['function_id'] for item in entries},
                                                root_budget=getattr(args, 'joint_root_budget', 256), sequences=sequences)
    joint['input_index_sha256'] = summaries['input_index_sha256']
    save(args.output / 'joint-executions.json', joint)
    args._joint_executions = joint
    summaries = attach_sync_transfers(summaries, joint)
    costs['joint_execution_seconds'] = time.perf_counter() - joint_started
    save(args.output / 'function-summaries.json', summaries)
    save(args.output / 'summary-dependencies.json', dict(analysis_run_id=run['analysis_run_id'],
         input_index_sha256=summaries['input_index_sha256'], missing_bodies=summaries['missing_bodies'],
         pending_queue=summaries['pending_queue']))
    if getattr(args, 'summary_database', None):
        if not args.source_root:
            raise ValueError('--summary-database requires --source-root')
        database_commands = anchor_commands(strict_json(args.summary_database.read_text()), args.summary_database)
        supplement = dependency_plan(indexed, database_commands, Path(args.source_root),
                                     limit=getattr(args, 'summary_supplement_limit', 4),
                                     calls=summaries['missing_bodies'])
        supplement.update(analysis_run_id=run['analysis_run_id'],
                          input_index_sha256=summaries['input_index_sha256'],
                          database_sha256=digest_file(args.summary_database),
                          required_scanner_options=['--resource-flow', '--context-sync'])
        save(args.output / 'summary-supplement-plan.json', supplement)
    stage_started = time.perf_counter()
    resource_graph = build_resource_graph(indexed, run, summaries, joint)
    resource_graph['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
    save(args.output / 'resource-graph.json', resource_graph)
    flow_review = audit_resource_flow(indexed, run, resource_graph)
    save(args.output / 'contexts/resource-flow-coverage.json', flow_review)
    hybrid_slots = [slot for slot in flow_review['static_slot_origins'] if slot['symbol'] == 'arch_cpu_scale']
    hybrid_phase = hybrid_capacity_phase(indexed, hybrid_slots, args.source_root, run['config_hash'])
    if hybrid_phase is not None:
        save(args.output / 'contexts/aperfmperf-hybrid-phase.json', hybrid_phase)
    costs['resource_graph_seconds'] = time.perf_counter() - stage_started
    stage_started = time.perf_counter()
    slices = write_slices(indexed, run, resource_graph, summaries, args.output / 'slices', args.source_root,
                          max_slices=getattr(args, 'slice_budget', 256),
                          max_nodes=getattr(args, 'slice_node_budget', 256))
    costs['slices_seconds'] = time.perf_counter() - stage_started
    coverage = coverage_report(run, diagnostics + rq3_diagnostics, resource_graph, slices)
    coverage['input_index_sha256'] = resource_graph['input_index_sha256']
    coverage['rq3_scope'] = dict(task_search='ALL_INDEXED_TRANSLATION_UNITS',
                                 irq_entry_subsystems=irq_subsystems or None,
                                 excluded_irq_entries=[item for item in rq3_diagnostics
                                                       if item['kind'] == 'context_outside_scope'])
    save(args.output / 'coverage.json', coverage)
    stage_started = time.perf_counter()
    regions = candidate_atomic_regions(indexed, rq3_bound, slices, resource_graph, summaries,
                                       max_pairs=getattr(args, 'rq3_region_budget', 128), executions=joint)
    costs['atomic_regions_seconds'] = time.perf_counter() - stage_started
    save(args.output / 'contexts/atomic-regions.json', regions)
    pairs = field_conflicts(rq3_bound) + regions['pairs']
    save(args.output / 'contexts/access-events.json', bound)
    save(args.output / 'contexts/diagnostics.json', diagnostics)
    save(args.output / 'contexts/pairs.json', pairs)
    if getattr(args, 'counter_audit', False):
        counter_report = audit_counters(indexed, args.source_root, args.config)
        counter_report['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
        save(args.output / 'contexts/counter-protocol.json', counter_report)
    with sqlite3.connect(args.index / 'index.sqlite') as database:
        entities = {key: strict_json(value) for key, value in database.execute('SELECT id,payload FROM entities')}
    results = dict(RQ1=[], RQ2=[], RQ3=[])
    if args.source_root:
        network_audit = audit_network_lifecycles(indexed, args.source_root, run['config_hash'])
        network_audit['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
        save(args.output / 'contexts/network-lifecycle-audit.json', network_audit)
        napi_objects = audit_napi_objects(indexed, args.source_root)
        napi_objects['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
        save(args.output / 'contexts/napi-objects.json', napi_objects)
        clean_rx = audit_clean_rx(indexed, args.source_root)
        clean_rx['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
        save(args.output / 'contexts/clean-rx.json', clean_rx)
        reset_chain = audit_reset_chain(indexed, args.source_root, args.config, clean_rx)
        reset_chain['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
        save(args.output / 'contexts/reset-chain.json', reset_chain)
    caller_analysis = CallerConditions(indexed, args.solver.resolve(), strict_json(args.gfp_model.read_text()) if args.gfp_model else None, run['config_hash'], depth=getattr(args, 'caller_depth', 3)) if args.caller_functions else None
    callback_evidence = {name: callback_bindings(indexed, name) for name in (args.caller_functions or [])}
    reaching = CallbackReaching(indexed, args.solver.resolve()) if callback_evidence else None
    for name, evidence in callback_evidence.items():
        if evidence['assignments']:
            evidence['cross_frame'] = reaching.check(evidence, name)
    save(args.output / 'contexts/object-callbacks.json', callback_evidence)
    queue_bindings = bind_queue_instances(indexed)
    queue_bindings['config_hash'] = run['config_hash']
    queue_bindings['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
    save(args.output / 'contexts/skb-queue-bindings.json', queue_bindings)
    root_provenance = RootProvenance(indexed).analyze(queue_bindings)
    save(args.output / 'contexts/skb-root-provenance.json', root_provenance)
    if getattr(args, 'ownership_model', None):
        owner_model = strict_json(args.ownership_model.read_text())
        owner_report = field_evidence(indexed, owner_model, run['config_hash'])
        if getattr(args, 'ownership_scenarios', None):
            owner_scenarios = strict_json(args.ownership_scenarios.read_text())
            if not isinstance(owner_scenarios, list) or len(owner_scenarios) > 32:
                raise ValueError('OWNERSHIP_SCENARIO_LIST_BUDGET')
            owner_report['scenarios'] = [verify_ownership_trace(item, owner_model, run['config_hash']) for item in owner_scenarios]
        save(args.output / 'contexts/ownership-fields.json', owner_report)
        save(args.output / 'contexts/owner-focus.json',
             analyze_owner_focus(indexed, owner_model, run['config_hash'], args.solver.resolve()))
        save(args.output / 'contexts/owner-reaching.json',
             analyze_owner_reaching(indexed, owner_model, run['config_hash'], args.solver.resolve()))
    if getattr(args, 'handoff_model', None):
        handoff_model = strict_json(args.handoff_model.read_text())
        handoff_report = handoff_evidence(indexed, handoff_model, run['config_hash'])
        if getattr(args, 'handoff_scenarios', None):
            scenarios = strict_json(args.handoff_scenarios.read_text())
            if not isinstance(scenarios, list) or len(scenarios) > 32:
                raise ValueError('HANDOFF_SCENARIO_LIST_BUDGET')
            handoff_report['scenarios'] = [verify_handoff_trace(item, handoff_model, run['config_hash']) for item in scenarios]
        save(args.output / 'contexts/skb-handoff.json', handoff_report)
        if handoff_report['model_validation']['result'] == 'VALIDATED_HANDOFF_CONTRACT':
            ack_audit = audit_ack_sources(indexed, handoff_model['owner_model']['source'],
                                          handoff_model['offsets']['checker_ack_idr_offset'])
            ack_audit['model_validation'] = handoff_report['model_validation']
            ack_audit['config_hash'] = run['config_hash']
            ack_audit['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
            save(args.output / 'contexts/ack-source-audit.json', ack_audit)
        status_report = status_evidence(indexed, handoff_model, run['config_hash'])
        if getattr(args, 'status_scenarios', None):
            status_scenarios = strict_json(args.status_scenarios.read_text())
            if not isinstance(status_scenarios, list) or len(status_scenarios) > 32:
                raise ValueError('STATUS_SCENARIO_LIST_BUDGET')
            status_report['scenarios'] = [verify_status_trace(item, handoff_model, run['config_hash']) for item in status_scenarios]
        save(args.output / 'contexts/idr-status.json', status_report)
        save(args.output / 'contexts/joint-phi-paths.json',
             analyze_joint_paths(indexed, handoff_model, run['config_hash'], args.solver.resolve()))
        save(args.output / 'contexts/rollback-paths.json',
             analyze_rollback_paths(indexed, handoff_model, run['config_hash'], args.solver.resolve(), getattr(args, 'rollback_producers', 'auto')))
        save(args.output / 'contexts/work-instance-mapping.json',
             analyze_work_mapping(indexed, handoff_model, run['config_hash']))
        save(args.output / 'contexts/handoff-paths.json',
             analyze_handoff_paths(indexed, handoff_model, run['config_hash'], args.solver.resolve()))
    if getattr(args, 'idr_bridges', None):
        bridge_input_sha = digest_file(args.idr_bridges)
        bridge_requests = strict_json(args.idr_bridges.read_text())
        bridge_report = verify_idr_bridges(indexed, handoff_model, run['config_hash'], bridge_index_sha, bridge_requests, args.solver.resolve())
        if digest_file(args.idr_bridges) != bridge_input_sha or digest_file(args.index / 'events.jsonl') != bridge_index_sha:
            raise ValueError('BRIDGE_INPUT_CHANGED_DURING_VERIFICATION')
        bridge_report['input_requests_sha256'] = bridge_input_sha
        save(args.output / 'contexts/idr-bridges.json', bridge_report)
    skb_report = protocol_observations(indexed)
    skb_model = strict_json(args.skb_model.read_text()) if getattr(args, 'skb_model', None) else None
    if skb_model is not None:
        skb_report['model_validation'] = validate_skb_model(skb_model, run['config_hash'])
    if getattr(args, 'skb_scenarios', None):
        scenarios = strict_json(args.skb_scenarios.read_text())
        if not isinstance(scenarios, list) or len(scenarios) > 32:
            raise ValueError('SKB_PROTOCOL_SCENARIO_LIST_BUDGET')
        skb_report['scenarios'] = []
        for scenario in scenarios:
            if isinstance(scenario, dict) and 'event_order' in scenario:
                checked = verify_event_order(scenario, skb_model, run['config_hash'], queue_bindings)
            elif isinstance(scenario, dict) and 'queue_instance_bindings' in scenario:
                checked = verify_queue_bound_protocol(scenario, skb_model, run['config_hash'], queue_bindings)
            else:
                checked = verify_protocol(scenario, skb_model, run['config_hash'])
            skb_report['scenarios'].append(checked)
    save(args.output / 'contexts/skb-protocol.json', skb_report)
    bh_certificates = {}
    bh_keys = ('function_id', 'module_id', 'access_site_id', 'acquire_id', 'resource_id', 'field_id')
    if getattr(args, 'bh_prefix_model', None):
        bh_model = strict_json(args.bh_prefix_model.read_text())
        bh_report = audit_bh_prefix(indexed, bh_model, run['config_hash'])
        bh_report['input_index_sha256'] = digest_file(args.index / 'events.jsonl')
        save(args.output / 'contexts/bh-prefix.json', bh_report)
        suffix_report = audit_napi_suffix(indexed, bh_model, run['config_hash'])
        suffix_report['input_index_sha256'] = bh_report['input_index_sha256']
        save(args.output / 'contexts/napi-suffix.json', suffix_report)
        bh_certificates = {tuple(item.get(key) for key in bh_keys): item for item in bh_report['observations']
                           if item['result'] == 'MATCHED_TARGET_BH_PREFIX'}
    rq1_seen = set()
    rq1_duplicates = 0
    for candidate in indexed:
        if candidate['kind'] != 'rq1_candidate':
            continue
        identifier = candidate_identity(candidate)
        if identifier in rq1_seen:
            # 同一静态事实可能由多个分析上下文重复导出；只合并完全相同的记录。
            rq1_duplicates += 1
            continue
        rq1_seen.add(identifier)
        selected = candidate_accesses(candidate, bound)
        item = dict(candidate_id=identifier, static=candidate, context_evidence=context_evidence(selected))
        if caller_analysis and candidate['function'] in args.caller_functions:
            item['caller_conditions'] = caller_analysis.check(candidate)
            name = candidate['function']
            if name not in callback_evidence:
                callback_evidence[name] = callback_bindings(indexed, name)
            if callback_evidence[name]['assignments']:
                item['object_callback_evidence'] = callback_evidence[name]
        bh_certificate = bh_certificates.get(tuple(candidate.get(key) for key in bh_keys))
        continuity = irq_continuity(candidate, selected)
        if bh_certificate:
            item['target_bh_prefix'] = bh_certificate
        if candidate.get('migration_interval') == 'PROVEN_PROTECTED':
            item['validation'] = dict(result='EXCLUDED_STATIC_PROTECTION', verdict='Unknown', retain_candidate=False)
        elif bh_certificate:
            item['validation'] = dict(result='EXCLUDED_TARGET_BH_PREFIX', verdict='Unknown', retain_candidate=False,
                                      scope=bh_certificate['scope'], model_id=bh_certificate['model_id'])
        elif continuity:
            item['resolved_subobligations'] = [continuity]
            item['validation'] = unknown('LISTED_HARDIRQ_CONTINUITY_RESOLVED_OTHER_CALLERS_UNVERIFIED',
                                         semantic_response_needed_for_listed_cpu_continuity=False,
                                         remaining_unknowns=['OTHER_CALLER_CONTEXT_AND_COVERAGE'])
        else:
            try:
                if not selected or not candidate.get('acquire_id'):
                    raise ValueError('ACQUIRE_USE_CONTEXT_NOT_BOUND')
                if item['context_evidence']['status'] == 'BOUND_PHASE_WITH_UNKNOWN_CONTEXT':
                    raise ValueError('IRQ_EXIT_PHASE_CONTEXT_NOT_TASK_OR_HARDIRQ')
                request = prepare_request(selected, entities, candidate['resource_id'], 'percpu_migration_context_analysis',
                                          dict(migration_interval='UNKNOWN', nesting='NOT_APPLICABLE'))
                request.update(acquire_id=candidate['acquire_id'], use_event_ids=[event['access_event_id'] for event in selected])
                item['listed_path_cpu_continuity'] = request['static_facts']['listed_path_cpu_continuity']
                request['analysis_evidence'] = request_evidence(request, selected, run, resource_graph, slices, summaries)
                schema_validate(request, 'q1_migration', 'input')
                item['validation'] = offline_review(request, identifier, 'RQ1', args, bundle, indexed, bound)
                if item['validation']['result'] == 'SEMANTIC_RESPONSE_VALIDATED':
                    # 语义响应和可迁移上下文是独立证据，不能由模型替代静态可行性。
                    item['validation']['execution_contexts'] = sorted({event['execution_context'] for event in selected})
                    item['validation']['migration_feasibility'] = candidate.get('migration_feasibility', 'UNKNOWN')
                    eligible_task = any(event['execution_context'] == 'TASK' and event.get('entry_cpu_affinity') != 'KERNEL_IDLE_CPU' for event in selected)
                    if item['validation']['classification'] == 'REQUIRED' and eligible_task and candidate.get('migration_feasibility') == 'SCHEDULING_POINT_REQUIRES_TASK_CONTEXT':
                        item['validation']['result'] = 'MIGRATION_SEMANTIC_CANDIDATE'
                    else:
                        item['validation']['result'] = 'Unknown'
                        item['validation']['reason'] = 'LISTED_IDLE_ENTRY_PATHS_ARE_CPU_AFFINE' if any(event.get('entry_cpu_affinity') == 'KERNEL_IDLE_CPU' for event in selected) and not eligible_task else 'SEMANTIC_OR_MIGRATION_FEASIBILITY_NOT_CONFIRMED'
                        if request['static_facts']['listed_path_cpu_continuity'] == 'NON_SCHEDULABLE_HARDIRQ_PATHS_ONLY':
                            # 该入口路线无需可迁移假设；不排除尚未覆盖的其他调用路线。
                            item['validation']['reason'] = 'LISTED_HARDIRQ_PATHS_ARE_CPU_AFFINE'
            except ValueError as error:
                item['validation'] = unknown(str(error))
        results['RQ1'].append(item)
    legacy = collect_candidates(indexed)
    adapters = adapt_rules(indexed, resource_graph, slices,
                           max_pairs=getattr(args, 'rule_adapter_budget', 256), legacy=legacy)
    save(args.output / 'rule-propagation.json', adapters)
    for item in results['RQ1']:
        candidate = item['static']
        site = candidate.get('callee_access_site_id', candidate['access_site_id'])
        item['propagation_evidence'] = [proof for proof in adapters['existing_candidate_evidence'] if
                                       (proof['resource_id'], proof['acquire_id'], proof['use_site_id']) ==
                                       (candidate.get('resource_id'), candidate.get('acquire_id'), site)]
    for rule, rows in (('RQ1', adapters['q1']), ('RQ2', adapters['q2'])):
        for row in rows:
            row['validation'] = validate_joint_candidate(row, rule, joint, args.solver.resolve())
            if rule == 'RQ1':
                try:
                    selected = summary_accesses(row, joint, indexed, entities)
                    request = prepare_request(selected, entities, row['static']['resource_id'],
                                              'percpu_migration_context_analysis',
                                              dict(migration_interval='UNKNOWN', nesting='NOT_APPLICABLE'))
                    request.update(acquire_id=row['static']['acquire_id'],
                                   use_event_ids=[event['access_event_id'] for event in selected])
                    request['analysis_evidence'] = request_evidence(request, selected, run, resource_graph, slices, summaries)
                    schema_validate(request, 'q1_migration', 'input')
                    row['semantic_review'] = offline_review(request, row['candidate_id'], 'RQ1', args, bundle, indexed, bound)
                except ValueError as error:
                    row['semantic_review'] = unknown(str(error))
    results['RQ1'].extend(adapters['q1'])
    results['RQ2'].extend(adapters['q2'])
    for candidate in legacy:
        results['RQ2'].append(dict(candidate=candidate, validation=verify_lifetime(candidate, args.solver.resolve()),
                                  propagation_evidence=[proof for proof in adapters['existing_lifetime_evidence'] if
                                    (proof['free_site_id'], proof['use_site_id']) == (candidate['free_id'], candidate['use_id'])]))
    discovery = discover_lifetimes(indexed, args.discovery_limit)
    save(args.output / 'lifetime/discovery.json', discovery)
    catalog = strict_json(args.cpuhp_model.read_text()) if args.cpuhp_model else None
    scenarios = scenarios_for_candidates(indexed, legacy, catalog) + discovery['scenarios']
    if args.scenarios:
        supplied = strict_json(args.scenarios.read_text())
        if not isinstance(supplied, list):
            raise ValueError('finite scenarios must be an array')
        scenarios.extend(supplied)
    for ordinal, scenario in enumerate(scenarios):
        validation = verify_epoch_scenario(indexed, scenario, args.solver.resolve(), catalog)
        results['RQ2'].append(dict(scenario=scenario, validation=validation))
        if 'smtlib' in validation:
            (args.output / 'lifetime' / f'scenario-{ordinal:03}.smt2').write_text(validation['smtlib'])
    by_id = {event['access_event_id']: event for event in rq3_bound}
    review_groups = {}
    for pair in pairs:
        item = dict(candidate_id=pair['pair_id'], static=pair)
        if pair['nesting'] == 'BLOCKED_BY_LOCAL_IRQ':
            item['validation'] = dict(result='EXCLUDED_LOCAL_IRQ_PROTECTION', verdict='Unknown', retain_candidate=False)
        else:
            task = by_id[pair['task_event_id']]
            irq = by_id[pair['irq_event_id']]
            # 同一资源/入口路径/嵌套条件共享语义请求；保留每个原始字段冲突记录。
            group = make_id('RQ3_REVIEW_GROUP', pair['resource_id'],
                            task['entry_id'], task['call_path_id'], irq['entry_id'], irq['call_path_id'], pair['nesting'])
            item['request_id'] = group
            if group in review_groups:
                item['validation'] = review_groups[group]
                results['RQ3'].append(item)
                continue
            if len(review_groups) >= args.review_group_limit:
                item['validation'] = unknown('RQ3_REVIEW_REQUEST_GROUP_LIMIT', request_id=group, limit=args.review_group_limit)
                results['RQ3'].append(item)
                continue
            selected = [event for event in rq3_bound if event['resource_id'] == pair['resource_id'] and
                        (event['entry_id'], event['call_path_id']) in
                        ((task['entry_id'], task['call_path_id']), (irq['entry_id'], irq['call_path_id']))]
            complete_entries = {root['function_id'] for root in joint['roots'] if
                                root['paths'] and all(path['complete'] for path in root['paths'])}
            if task['entry_function_id'] in complete_entries and irq['entry_function_id'] in complete_entries:
                selected = [event for event in rq3_bound if event['resource_id'] == pair['resource_id'] and
                            event['entry_id'] in (task['entry_id'], irq['entry_id'])]
            try:
                request = prepare_request(selected, entities, pair['resource_id'], 'percpu_interrupt_invariant_analysis',
                                          dict(migration_interval='NOT_APPLICABLE', nesting=pair['nesting']))
                if seqcount_evidence.get('status') == 'CONDITIONAL_PROTOCOL_PROOF' and entities[pair['resource_id']].get('name') == seqcount_evidence['resource_name'] and \
                        {event['function_id'] for event in selected} == {seqcount_evidence['reader_function_id'], seqcount_evidence['writer_function_id']}:
                    request['protocol_evidence'] = request_protocol_evidence(seqcount_evidence, selected,
                        digest_file(args.output / 'contexts/seqcount-protocol.json'))
                request['analysis_evidence'] = request_evidence(request, selected, run, resource_graph, slices, summaries,
                                                               [pair['atomic_region_id']] if pair.get('atomic_region_id') else [])
                schema_validate(request, 'q3_invariant', 'input')
                item['validation'] = offline_review(request, group, 'RQ3', args, bundle, indexed, bound)
            except ValueError as error:
                item['validation'] = unknown(str(error))
            review_groups[group] = item['validation']
        results['RQ3'].append(item)
    resolutions = resolve_protocol_rows(results['RQ3'], rq3_bound, seqcount_evidence)
    flow_resolutions = apply_resource_flow_review(results, flow_review)
    save(args.output / 'contexts/unknown-resolutions.json', dict(analysis_run_id=run['analysis_run_id'],
         input_index_sha256=resource_graph['input_index_sha256'],
         q1=[dict(candidate_id=row['candidate_id'], resolutions=row['resolved_subobligations'])
             for row in results['RQ1'] if row.get('resolved_subobligations')], q3=resolutions, resource_flow=flow_resolutions,
         global_safety_proven=False))
    save(args.output / 'contexts/rq3-triage.json', triage_rq3(results['RQ3'], rq3_bound))
    obligations = proof_obligations(results, rq3_bound, run, resource_graph, slices, summaries, args.output)
    save(args.output / 'proof-obligations.json', obligations)
    final_path_gaps = obligations['gaps'] + regions['gaps'] + adapters['gaps']
    final_path_gaps.extend(joint['gaps'])
    coverage = coverage_report(run, diagnostics + rq3_diagnostics, resource_graph, slices, final_path_gaps)
    coverage['input_index_sha256'] = resource_graph['input_index_sha256']
    coverage['rq3_scope'] = dict(task_search='ALL_INDEXED_TRANSLATION_UNITS',
                                 irq_entry_subsystems=irq_subsystems or None,
                                 excluded_irq_entries=[item for item in rq3_diagnostics if item['kind'] == 'context_outside_scope'])
    save(args.output / 'coverage.json', coverage)
    project = Path(__file__).resolve().parents[1]
    report = dict(
        schema_version=1,
        scope='BASIC_FIRST_VERSION_X86_64_FINITE_MODELS',
        analysis_run_id=run['analysis_run_id'],
        analyzer=analyzer_snapshot(project, project / 'build/percpu-check'),
        input_index=str(args.index.resolve()),
        input_index_sha256=digest_file(args.index / 'events.jsonl'),
        results=results,
        analysis_evidence=dict(joint_executions_file='joint-executions.json', resource_graph_file=str((args.output / 'resource-graph.json').resolve()),
                               summaries_file=str((args.output / 'function-summaries.json').resolve()),
                               slices_file=str((args.output / 'slices/index.json').resolve()),
                               obligations_file=str((args.output / 'proof-obligations.json').resolve()),
                               coverage_file=str((args.output / 'coverage.json').resolve())),
        entry_catalog=entry_catalog_evidence,
        entry_contracts=dict(file='contexts/entry-contracts.json',
                             sha256=digest_file(args.output / 'contexts/entry-contracts.json')),
        seqcount_protocol_evidence={key: value for key, value in seqcount_evidence.items() if key != 'smtlib'},
        resource_flow_review=dict(file='contexts/resource-flow-coverage.json', sha256=digest_file(args.output / 'contexts/resource-flow-coverage.json'),
                                  resources=flow_review['resources'], static_slot_origins=flow_review['static_slot_origins']),
        online_model=args._online_provider.metadata() if args._online_provider is not None else None,
        counter_protocol_evidence=dict(file=str((args.output / 'contexts/counter-protocol.json').resolve()),
                                       sha256=digest_file(args.output / 'contexts/counter-protocol.json'),
                                       scope='LOCAL_EFFECTS_ONLY_NO_PROTOCOL_INVARIANT') if getattr(args, 'counter_audit', False) else None,
        skb_protocol_evidence=dict(file=str((args.output / 'contexts/skb-protocol.json').resolve()),
                                   api_counts=skb_report['counts_by_api'],
                                   queue_bindings_file=str((args.output / 'contexts/skb-queue-bindings.json').resolve()),
                                   conditional_queue_pairs=len(queue_bindings['conditional_pairs']),
                                   root_provenance_file=str((args.output / 'contexts/skb-root-provenance.json').resolve()),
                                   model_validation=skb_report.get('model_validation'),
                                   offline_scenarios=len(skb_report.get('scenarios', [])), infer_context=False),
        rq1_input_records=len(rq1_seen) + rq1_duplicates,
        rq1_exact_duplicate_records=rq1_duplicates,
        rq3_review_groups=dict(exported_or_attempted=len(review_groups), limit=args.review_group_limit,
                              raw_pairs=len(pairs), interpretation='request grouping does not remove field-pair records; unreviewed groups remain Unknown'),
        context_diagnostics=diagnostics,
        lifetime_diagnostics=discovery['diagnostics'],
        target_config_sha256=digest_file(args.config),
        interpretation='SAT 为有限模型候选；UNSAT 仅排除所列有限场景；无候选不代表全局安全。',
    )
    report = portable_value(report, args.output)
    report['path_base'] = 'REPORT_DIRECTORY'
    if hybrid_phase is not None:
        phase_path = args.output / 'contexts/aperfmperf-hybrid-phase.json'
        report['aperfmperf_hybrid_phase'] = dict(file='contexts/aperfmperf-hybrid-phase.json',
                                                sha256=digest_file(phase_path), status=hybrid_phase['status'])
    save(args.output / 'report.json', report)
    write_reports(report, args.output)
    save(args.output / 'analysis-cost.json', dict(analysis_run_id=run['analysis_run_id'],
         scope='CURRENT_ENGINEERING_RUN_NOT_INDEPENDENT_EVALUATION',
         elapsed_seconds=time.perf_counter() - analysis_started, stages=costs,
         peak_self_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
         memory_scope='LINUX_ANALYZER_PROCESS_EXCLUDES_COMPILER_SCANNER_AND_SOLVER',
         counts=dict(indexed_events=len(indexed), graph_nodes=len(resource_graph['nodes']),
                     graph_edges=len(resource_graph['edges']), summary_updates=summaries['updates'],
                     slices=len(slices['slices']), region_pairs=len(regions['pairs']))))
    return report


def main():
    """已有索引可重复消费同一离线响应；新 manifest 则先建立身份索引。"""
    parser = argparse.ArgumentParser(description=__doc__)
    inputs = parser.add_mutually_exclusive_group(required=True)
    inputs.add_argument('--index', type=Path)
    inputs.add_argument('--manifest', type=Path)
    for name in ('output', 'entries', 'offline', 'scenarios', 'cpuhp-model', 'config', 'entry-catalog'):
        parser.add_argument('--' + name, type=Path, required=name in ('output', 'config'))
    parser.add_argument('--source-root')
    parser.add_argument('--llm-config', type=Path, help='显式启用在线语义接口；离线 bundle 中已有响应优先使用')
    parser.add_argument('--llm-env-file', type=Path, help='仅与 --llm-config 配套读取 .env；已有环境变量优先')
    parser.add_argument('--counter-audit', action='store_true', help='附加 x86 局部计数转移与 helper 审计，结果不升级为协议不变量')
    parser.add_argument('--revision')
    parser.add_argument('--solver', type=Path, default=Path('build/percpu-smt'))
    parser.add_argument('--discovery-limit', type=int, default=128)
    parser.add_argument('--review-group-limit', type=int, default=128)
    parser.add_argument('--rq3-irq-subsystem', action='append',
                        help='按内核源码相对目录限制 RQ3 中断根入口，可重复指定')
    parser.add_argument('--rule-adapter-budget', type=int, default=256,
                        help='新传播来源的 Q1/Q2 义务预算，缺口保留为 Unknown')
    parser.add_argument('--rq3-region-budget', type=int, default=128,
                        help='有字段依赖证据的跨字段候选配对预算')
    parser.add_argument('--slice-budget', type=int, default=256,
                        help='双层切片数量预算，未保存的观察点保留队列')
    parser.add_argument('--slice-node-budget', type=int, default=256,
                        help='每个切片的依赖节点预算')
    parser.add_argument('--joint-scenarios', type=Path, help='显式绑定索引的有限 TASK 入口顺序，不作运行时认证')
    parser.add_argument('--joint-root-budget', type=int, default=256)
    parser.add_argument('--summary-database', type=Path,
                        help='为缺失摘要函数体生成补扫源码及完整编译命令身份计划')
    parser.add_argument('--summary-supplement-limit', type=int, default=4)
    parser.add_argument('--summary-update-budget', type=int, default=10000,
                        help='任务内函数摘要重算预算；截断工作队列写入报告')
    parser.add_argument('--summary-offset-budget', type=int, default=8,
                        help='同来源根保留的具体偏移数量，超过后宽化为未知')
    parser.add_argument('--caller-functions', nargs='+', help='只为列出的函数附加有界直接调用/GFP 条件，不推断上下文')
    parser.add_argument('--caller-depth', type=int, choices=range(1, 9), default=3, help='直接调用者展开层数；1 到 8，超限保留 Unknown')
    parser.add_argument('--bh-prefix-model', type=Path, help='目标编译探针绑定的 NAPI BH 完整前缀模型')
    parser.add_argument('--status-scenarios', type=Path, help='IDR 状态 ID 发布、读取与槽位复用记录')
    parser.add_argument('--idr-bridges', type=Path, help='真实插入观察与显式分配/入口/保护区间/释放捕获的离线桥接输入')
    parser.add_argument('--rollback-producers', choices=('auto', 'off'), default='auto', help='独立生产输入与非零 ID 切片；不推断 IDR 插入成功')
    parser.add_argument('--handoff-model', type=Path, help='源绑定 IDR/工作字段布局与交接模型')
    parser.add_argument('--handoff-scenarios', type=Path, help='显式交接/分配代次/引用记录')
    parser.add_argument('--ownership-model', type=Path, help='目标 owner/socket/file 字段与分配代次契约')
    parser.add_argument('--ownership-scenarios', type=Path, help='显式分配代次、字段和引用/文件保护事件列表')
    parser.add_argument('--skb-model', type=Path, help='经目标源码和真实头文件探针绑定的 skb 逻辑协议契约')
    parser.add_argument('--skb-scenarios', type=Path, help='显式对象/队列/引用所有者及完整操作顺序的离线场景列表')
    parser.add_argument('--gfp-model', type=Path, help='目标头文件编译探针生成的 GFP 位观察')
    args = parser.parse_args()
    if args.discovery_limit < 1:
        parser.error('--discovery-limit must be positive')
    if args.review_group_limit < 1:
        parser.error('--review-group-limit must be positive')
    if args.counter_audit and not args.source_root:
        parser.error('--counter-audit requires --source-root')
    if args.llm_env_file and not args.llm_config:
        parser.error('--llm-env-file requires --llm-config')
    try:
        report = analyze(args)
    except ProviderError as error:
        parser.exit(2, str(error) + '\n')
    print(json.dumps(dict(analysis_run_id=report['analysis_run_id'], records={key: len(value) for key, value in report['results'].items()})))


if __name__ == '__main__':
    main()
