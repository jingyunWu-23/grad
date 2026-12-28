#!/usr/bin/env python3
"""重新编译固定 CPUHP 开发样本，保存源码绑定的时序/生命周期覆盖与 Unknown。"""
import argparse
from collections import Counter
from copy import deepcopy
import json
from pathlib import Path
import resource
import subprocess
import sys
import time

from index_ids import build_index
from percpu.contexts import bind_contexts, field_conflicts
from percpu.cpuhp import source_hashes
from percpu.deferred_rcu import callback_entries
from percpu.lifetime import collect_candidates, verify_lifetime
from percpu.lifetime_epochs import scenarios_for_candidates, verify_epoch_scenario
from percpu.replay import analyzer_snapshot, digest_file, load_commands


def main():
    """重编译固定开发样本，同时保存局部协议结论和独立的完整轨迹残余审计。"""
    project = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser()
    parser.add_argument('--database', type=Path, required=True)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--cpuhp-model', type=Path, required=True)
    parser.add_argument(
        '--samples',
        type=Path,
        default=project/'configs/cpuhp_development_samples.json'
    )
    parser.add_argument('--scanner', type=Path, default=project/'build/percpu-check')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    source = args.source.resolve()
    catalog = json.loads(args.cpuhp_model.read_text())
    if catalog['config_hash'] != digest_file(args.config) or catalog['source_hashes'] != source_hashes(source):
        raise ValueError('CPUHP catalog does not match source/config snapshot')
    selection = json.loads(args.samples.read_text())
    requested = set(selection['sources'])
    commands = []
    found = set()
    for command in load_commands(args.database):
        file = Path(command['file'])
        file = file if file.is_absolute() else Path(command['directory'])/file
        try:
            name = str(file.resolve().relative_to(source))
        except ValueError:
            continue
        if name in requested:
            commands.append(command)
            found.add(name)
    if found != requested:
        raise ValueError('sample compile commands unavailable: '+str(sorted(requested-found)))
    args.output.mkdir(parents=True, exist_ok=False)
    database = args.output.resolve()/'compile_commands.json'
    database.write_text(json.dumps(commands, ensure_ascii=False, indent=2))
    (args.output/'cpuhp-catalog.json').write_text(json.dumps(catalog, ensure_ascii=False, indent=2))
    started = time.monotonic()
    command = [sys.executable, str(project/'scripts/run.py'), '--database', str(database), '--source', str(source),
             '--config', str(args.config.resolve()), '--scanner', str(args.scanner.resolve()), '--jobs', '1',
             '--lifetime-traces', '--context-sync', '--output', str(args.output.resolve()/'scan')]
    print('Recompiling '+str(len(commands))+' selected commands with one worker.', flush=True)
    compiled = subprocess.run(command, capture_output=True, text=True)
    (args.output/'run.log').write_text(compiled.stdout+compiled.stderr)
    build_index(
        args.output/'scan/manifest.jsonl',
        args.output/'identified',
        str(source),
        'local-kernel-unverified-revision',
        args.config
    )
    events = [json.loads(line) for line in (args.output/'identified/events.jsonl').read_text().splitlines()]
    bound, diagnostics = bind_contexts(events, [])
    pairs = field_conflicts(bound)
    output = args.output/'bound'
    output.mkdir()
    for name, items in [('access_events', bound), ('pairs', pairs), ('diagnostics', diagnostics)]:
        (output/(name+'.jsonl')).write_text(''.join(json.dumps(
            item,
            ensure_ascii=False
        )+'\n' for item in items))
    candidates = collect_candidates(events)
    static = [dict(
        candidate=item,
        validation=verify_lifetime(item, project/'build/percpu-smt')
    ) for item in candidates]
    (args.output/'static_candidates.jsonl').write_text(''.join(json.dumps(
        item,
        ensure_ascii=False
    )+'\n' for item in static))
    scenarios = scenarios_for_candidates(events, candidates, catalog)
    results = [dict(
        scenario=item,
        validation=verify_epoch_scenario(events, item, project/'build/percpu-smt', catalog)
    ) for item in scenarios]
    (args.output/'epoch_results.jsonl').write_text(''.join(json.dumps(
        item,
        ensure_ascii=False
    )+'\n' for item in results))
    audits = []
    for item in results:
        if item['validation'].get('scope') == 'TARGET_PAIR_CALLBACK_REMOVAL_ORDER':
            scenario = deepcopy(item['scenario'])
            scenario.pop('removal_certificate_id', None)
            audits.append(dict(
                scenario=scenario,
                validation=verify_epoch_scenario(
                    events,
                    scenario,
                    project/'build/percpu-smt',
                    catalog
                )
            ))
    (args.output/'expanded_trace_audit.jsonl').write_text(''.join(json.dumps(
        item,
        ensure_ascii=False
    )+'\n' for item in audits))
    audit_by_candidate = {item['scenario']['candidate_id']:item['validation'] for item in audits}
    deferred = callback_entries(events)
    (args.output/'deferred_entries.json').write_text(json.dumps(
        deferred,
        ensure_ascii=False,
        indent=2
    ))
    modules = {e['module_id']:e for e in events if e['kind'] == 'module'}
    functions = {(e['function_id'], e['module_id']):e for e in events if e['kind'] == 'function'}
    registrations = []
    for item in events:
        if item['kind'] != 'cpuhp_registration':
            continue
        state = item.get('requested_state')
        dynamic = any(catalog['state_values'][name] <= state <= catalog['state_values'][name+'_END']
                    for name in (
                        'CPUHP_BP_PREPARE_DYN',
                        'CPUHP_AP_ONLINE_DYN'
                    )) if type(state) is int else False
        callback = functions.get((item['entry_function_id'], item['module_id']), {})
        trace = callback.get('lifetime_trace', {})
        registrations.append(dict(registration_site_id=item['access_site_id'], callback=item['entry_function'],
            role=item['callback_role'], requested_state=state, multi_instance=item.get('multi_instance'),
            state_class='DYNAMIC_RANGE' if dynamic else 'FIXED_CATALOG_VALUE' if state in catalog['state_values'].values() else 'UNKNOWN',
            callback_trace_status=trace.get(
                'status',
                'NO_LOCAL_DEFINITION'
            ), callback_trace_reason=trace.get('reason'),
            callback_steps=len(trace.get('steps', [])), return_integer=trace.get('return_integer'),
            callback_paths=len(trace.get('paths', [])),
            source_snapshot_matches=modules[item['module_id']].get('cpuhp_sources') == catalog['source_hashes']))
    summary = dict(deferred_head_trace_statuses=dict(Counter(item['head_trace_status'] for item in deferred)), deferred_body_reasons=dict(Counter(body['reason'] for item in deferred for body in item['body_coverage'] if body.get('reason'))), deferred_entry_candidates=len(deferred), deferred_entry_statuses=dict(Counter(item['entry_status'] for item in deferred)), scope=selection['scope'], selection=selection['sources'], compile_commands=len(commands),
        replay_returncode=compiled.returncode, wall_seconds=time.monotonic()-started,
        peak_child_rss_kib=resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
        peak_memory_scope='replay/compiler/analyzer child maximum; not isolated analyzer memory',
        analyzer=analyzer_snapshot(project, args.scanner), registrations=registrations,
        registration_classes=dict(Counter(item['state_class'] for item in registrations)),
        callback_unknown_reasons=dict(Counter(item['callback_trace_reason'] for item in registrations if item['callback_trace_status'] == 'UNKNOWN')),
        events=dict(Counter(e['kind'] for e in events)), bound_accesses=len(bound), irq_pairs=len(pairs),
        static_candidates=len(candidates), finite_scenarios=len(scenarios),
        finite_results=dict(Counter(item['validation']['result'] for item in results)),
        unknown_reasons=dict(sum((Counter(item['validation'].get('blocking_reasons') or {item['validation'].get('reason'):1})
                                  for item in results if item['validation']['result'] == 'Unknown'), Counter())),
        result_scopes=dict(Counter(item['validation'].get(
            'scope',
            'BOUNDED_TRACE'
        ) for item in results)),
        residual_trace_results=dict(Counter(item['validation']['result'] for item in audits)),
        residual_blocking_reasons=dict(sum(
            (Counter(item['validation'].get('blocking_reasons') or {item['validation'].get('reason'):1}) for item in audits if item['validation']['result'] == 'Unknown'),
            Counter()
        )),
        no_precision_or_safety_conclusion=True)
    prioritized = []
    for item in results:
        blockers = {}
        for path in item['validation'].get('path_results', []):
            for blocker in path['validation'].get('blockers', []):
                key = (
                    blocker.get('reason'),
                    blocker.get('callee'),
                    blocker.get('origin_access_site_id')
                )
                blockers[key] = blocker
        prioritized.append(dict(candidate_id=item['scenario'].get('candidate_id'), result=item['validation']['result'],
            proof_scope=item['validation'].get('scope'), residual_trace_audit=audit_by_candidate.get(item['scenario'].get('candidate_id')),
            path_summary=item['validation'].get('path_summary'), blocking_reasons=item['validation'].get('blocking_reasons'),
            invocations=[dict(invocation_id=entry['invocation_id'], function=functions[
                entry['function_id'],
                entry['module_id']
            ]['function'],
                              blocks=functions[
                                  entry['function_id'],
                                  entry['module_id']
                              ]['block_count'],
                              paths=len(functions[
                                  entry['function_id'],
                                  entry['module_id']
                              ].get('lifetime_trace', {}).get('paths', [])))
                         for entry in item['scenario']['invocations']], blockers=list(blockers.values())))
    (args.output/'prioritized_scenarios.json').write_text(json.dumps(
        prioritized,
        ensure_ascii=False,
        indent=2
    ))
    (args.output/'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    print(json.dumps(
        {key:summary[key] for key in (
            'compile_commands',
            'replay_returncode',
            'registration_classes',
            'static_candidates',
            'finite_scenarios',
            'finite_results',
            'unknown_reasons'
        )},
        ensure_ascii=False
    ))
    return compiled.returncode


if __name__ == '__main__':
    raise SystemExit(main())
