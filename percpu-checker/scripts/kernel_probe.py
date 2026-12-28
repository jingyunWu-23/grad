#!/usr/bin/env python3
"""沿用真实内核编译参数，直接包含目标头文件验证宏模式。"""
import argparse
import json
from pathlib import Path
import subprocess
from index_ids import build_index
from percpu.lifetime_epochs import verify_epoch_scenario, scenarios_for_candidates
from percpu.lifetime import collect_candidates
from percpu.cpuhp import source_hashes
from percpu.deferred_rcu import MODE
from cpuhp_catalog import create_catalog
from percpu.caller_conditions import create_gfp_model
from percpu.skb_protocol import create_model as create_skb_model, verify_protocol, ASSUMPTIONS, source_contract as skb_source_contract
from percpu.ownership_model import create_model as create_owner_model, source_snapshot as owner_source_snapshot

from percpu.replay import analyzer_snapshot, digest_file, replay_arguments


def multiple_callback_scenario(indexed, functions, root, cleanup, domain_ids):
    """为编译探针绑定独立回调或无环链，只给出明确的初始化/首批提交前提。"""
    by_id = {entry['function_id']: entry for entry in functions.values()}
    invocations = [
        dict(
            invocation_id=label,
            function_id=functions[name]['function_id'],
            module_id=functions[name]['module_id'],
            evidence='real header finite multiple-callback invocation',
        )
        for label, name in [
            ('init', 'checker_lifetime_init'),
            ('submit', root),
            ('cleanup', cleanup),
        ]
    ]
    bindings = []
    pending = [('submit', functions[root])]
    while pending:
        label, function = pending.pop(0)
        submits = {
            step['access_site_id']: step
            for path in function['lifetime_trace'].get('paths', [])
            for step in path['steps']
            if step['kind'] == 'DEFERRED_ENQUEUE'
        }
        for submit in submits.values():
            if len(bindings) >= 4:
                raise ValueError('probe callback graph exceeds supported bound')
            callback = by_id[submit['callback_id']]
            callback_label = f'callback_{len(bindings)}'
            invocations.append(dict(
                invocation_id=callback_label,
                function_id=callback['function_id'],
                module_id=callback['module_id'],
                evidence='one callback instance for the exact listed submission',
            ))
            bindings.append(dict(
                enqueue_invocation_id=label,
                enqueue_access_site_id=submit['access_site_id'],
                callback_invocation_id=callback_label,
                mode=MODE,
                queue_state='UNQUEUED_BEFORE_LISTED_SUBMISSION',
                head_lifetime='ACTIVE_UNTIL_CALLBACK_COMPLETES',
                evidence='compile-only disjoint static head; supplied one-shot lifetime',
            ))
            pending.append((callback_label, callback))
    return dict(
        scope='FINITE_LIFETIME_ENTRIES_V1',
        analysis_run_id=indexed[0]['analysis_run_id'],
        allocation_outcome='SUCCESS',
        invocations=invocations,
        deferred_callbacks=bindings,
        srcu_domains=[
            dict(
                domain_id=identity,
                initialized=True,
                lifetime='ACTIVE_UNCHANGED',
                evidence='compile-only static domain with supplied active lifetime',
            )
            for identity in domain_ids
        ],
        before=[
            dict(before='init', after=item['invocation_id'], evidence='supplied initialization')
            for item in invocations
            if item['invocation_id'] != 'init'
        ] + [
            dict(before='submit', after='cleanup', evidence='initial submissions precede cleanup'),
        ],
    )


def main():
    """重放真实内核参数，校验头文件展开、有限协议及编译前后源码快照。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', type=Path, default=Path('results/manifest.jsonl'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--scanner', type=Path, default=Path('build/percpu-check'))
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1]
    records = [json.loads(line) for line in args.manifest.read_text().splitlines()]
    original = next(record for record in records if record['source'].endswith('/kernel/softirq.c'))
    kernel_root = Path(original['source']).parents[1]
    cpuhp_sources = source_hashes(kernel_root)
    srcu_files = ['include/linux/srcu.h', 'include/linux/srcutree.h', 'kernel/rcu/srcutree.c']
    srcu_sources = {name:digest_file(kernel_root/name) for name in srcu_files}
    async_files = ['include/linux/rcupdate.h', 'kernel/rcu/tree.c', 'kernel/rcu/srcutree.c']
    async_sources = {name:digest_file(kernel_root/name) for name in async_files}
    heap_files = ['include/linux/slab.h', 'mm/slub.c']
    heap_sources = {name: digest_file(kernel_root / name) for name in heap_files}
    timer_files = ['include/linux/hrtimer.h', 'kernel/time/hrtimer.c']
    timer_sources = {name: digest_file(kernel_root / name) for name in timer_files}
    governor_files = ['include/linux/cpuidle.h', 'drivers/cpuidle/governor.c', 'drivers/cpuidle/cpuidle.c']
    governor_sources = {name: digest_file(kernel_root / name) for name in governor_files}
    gfp_files = ['include/linux/gfp_types.h', 'include/linux/gfp.h', 'include/linux/types.h']
    gfp_sources = {name: digest_file(kernel_root / name) for name in gfp_files}
    skb_config = Path(original['directory']) / '.config'
    skb_config_hash = digest_file(skb_config)
    skb_sources = skb_source_contract(kernel_root, skb_config)
    owner_sources = owner_source_snapshot(kernel_root)
    source = project/'tests/kernel/semantic_probe.c'
    arguments = [str(source) if argument == original['source'] else argument
               for argument in original['compile_command'] if argument != '-emit-llvm']
    args.output.mkdir(parents=True, exist_ok=False)
    ir = args.output.resolve()/'probe.bc'
    command = replay_arguments(dict(arguments=arguments), ir)
    result = subprocess.run(command, cwd=original['directory'], capture_output=True, text=True)
    (args.output/'compile.log').write_text(result.stdout+result.stderr)
    if result.returncode:
        raise SystemExit(result.stderr)
    if source_hashes(kernel_root) != cpuhp_sources:
        raise ValueError('CPUHP source snapshot changed during compilation')
    if srcu_sources != {name:digest_file(kernel_root/name) for name in srcu_files}:
        raise ValueError('SRCU source snapshot changed during compilation')
    if async_sources != {name:digest_file(kernel_root/name) for name in async_files}:
        raise ValueError('asynchronous RCU source snapshot changed during compilation')
    if heap_sources != {name: digest_file(kernel_root / name) for name in heap_files}:
        raise ValueError('heap allocation source snapshot changed during compilation')
    if timer_sources != {name: digest_file(kernel_root / name) for name in timer_files}:
        raise ValueError('hrtimer source snapshot changed during compilation')
    if governor_sources != {name: digest_file(kernel_root / name) for name in governor_files}:
        raise ValueError('cpuidle governor source snapshot changed during compilation')
    if gfp_sources != {name: digest_file(kernel_root / name) for name in gfp_files}:
        raise ValueError('GFP source snapshot changed during compilation')
    if owner_sources != owner_source_snapshot(kernel_root):
        raise ValueError('Ownership source changed during compilation')
    if skb_sources != skb_source_contract(kernel_root, skb_config) or skb_config_hash != digest_file(skb_config):
        raise ValueError('SKB protocol source/config changed during compilation')
    index = args.output/'events.jsonl'
    with index.open('w') as output:
        subprocess.run(
            [str(args.scanner.resolve()), str(ir), '--lifetime-traces', '--context-sync'],
            stdout=output,
            check=True,
            timeout=30
        )
    events = [json.loads(line) for line in index.read_text().splitlines()]
    gfp_model = create_gfp_model(kernel_root, Path(original['directory']) / '.config', source, ir, index)
    (args.output / 'gfp-model.json').write_text(json.dumps(gfp_model, ensure_ascii=False, indent=2) + '\n')
    skb_model = create_skb_model(kernel_root, Path(original['directory']) / '.config', source, ir, index)
    (args.output / 'skb-model.json').write_text(json.dumps(skb_model, ensure_ascii=False, indent=2) + '\n')
    owner_model = create_owner_model(kernel_root, skb_config, source, ir, index, skb_model)
    (args.output / 'ownership-model.json').write_text(json.dumps(owner_model, ensure_ascii=False, indent=2) + '\n')
    skb_scenario = dict(schema_version=1, model_id=skb_model['model_id'],
                        assumptions={name: True for name in ASSUMPTIONS},
                        objects={'packet': dict(references=1, owners={'producer': 1})}, queues=['tx'],
                        events=[dict(op='SET_DESTRUCTOR', actor='producer', object='packet', target='tcp_wfree'),
                                dict(op='ENQUEUE', actor='producer', object='packet', queue='tx'),
                                dict(op='DEQUEUE', actor='consumer', queue='tx', result='$packet', expect='packet'),
                                dict(op='CONSUME', actor='consumer', object='$packet')])
    skb_result = verify_protocol(skb_scenario, skb_model, skb_model['config_sha256'])
    assert skb_result['result'] == 'VERIFIED_LISTED_PROTOCOL'
    assert len(skb_result['callbacks']) == 1 and skb_result['callbacks'][0]['shell_alive_at_entry']
    (args.output / 'skb-scenario.json').write_text(json.dumps(skb_scenario, ensure_ascii=False, indent=2) + '\n')
    (args.output / 'skb-result.json').write_text(json.dumps(skb_result, ensure_ascii=False, indent=2) + '\n')
    timer_entries = [event for event in events if event['kind'].startswith('entry_registration') and event.get('function') == 'checker_hrtimer_modes']
    assert {(event.get('entry_context'), event.get('hrtimer_mode')) for event in timer_entries if event['kind'] == 'entry_registration'} == {('HARDIRQ', 8), ('SOFTIRQ', 4)}
    assert {event.get('reason') for event in timer_entries if event['kind'] == 'entry_registration_unknown'} == {'HRTIMER_MODE_NOT_CONSTANT', 'HRTIMER_CONTEXT_NOT_EXPLICIT'}
    (args.output / 'hrtimer-entry-results.json').write_text(json.dumps(dict(source_hashes=timer_sources, registrations=timer_entries), ensure_ascii=False, indent=2))
    governor_entries = [event for event in events if event['kind'] == 'entry_registration' and event.get('function') == 'checker_cpuidle_registry']
    assert len(governor_entries) == 1 and governor_entries[0]['entry_context'] == 'TASK'
    assert governor_entries[0]['entry_cpu_affinity'] == 'KERNEL_IDLE_CPU'
    assert governor_entries[0]['descriptor_member'] == 'select'
    (args.output / 'cpuidle-entry-results.json').write_text(json.dumps(dict(source_hashes=governor_sources, registrations=governor_entries), ensure_ascii=False, indent=2))
    acquisitions = [event for event in events if event['kind'] == 'acquire' and event['symbol'] == 'checker_probe']
    assert any(event['cpu_selector'] == 'CURRENT_AT_ACQUIRE' for event in acquisitions)
    assert any(event['cpu_selector'] == 'EXPLICIT' for event in acquisitions)
    probe_accesses = [event for event in events if event['kind'] == 'access' and event['symbol'] == 'checker_probe']
    irq = next(event for event in probe_accesses if event['function'] == 'checker_irq_window')
    pinned = next(event for event in probe_accesses if event['function'] == 'checker_pinned')
    direct = next(event for event in probe_accesses if event['function'] == 'checker_direct_read')
    assert irq['irq_state'] == 'DISABLED'
    assert pinned['migration_interval'] == 'PROVEN_PROTECTED'
    assert direct['cpu_selector'] == 'CURRENT_AT_ACCESS'
    enabled = [e['irq_state'] for e in probe_accesses if e['function'] == 'checker_restore_enabled']
    disabled = [e['irq_state'] for e in probe_accesses if e['function'] == 'checker_restore_disabled']
    assert enabled == ['DISABLED', 'ENABLED'], enabled
    assert disabled == ['DISABLED', 'DISABLED'], disabled
    dynamic = [e for e in events if e.get('function') == 'checker_dynamic' and e['kind'].startswith('lifetime_')]
    assert {e['kind'] for e in dynamic} == {
        'lifetime_allocate',
        'lifetime_free',
        'lifetime_use'
    }, dynamic
    assert all(e['target_status'] == 'SINGLE_SSA_ALLOCATION_ORIGIN' for e in dynamic)
    parameter = [e for e in events if e['kind'] == 'summary_access' and e['function'] == 'checker_parameter_calls' and e['symbol'] == 'checker_probe']
    assert len(parameter) == 2, parameter
    gs = next(e for e in parameter if e['callee'] == 'checker_gs_parameter')
    pointer = next(e for e in parameter if e['callee'] == 'checker_pointer_parameter')
    assert gs['cpu_selector'] == 'CURRENT_AT_ACCESS' and gs['byte_offset'] == 0, gs
    assert 'acquire_function' not in gs
    assert pointer['cpu_selector'] == 'CURRENT_AT_ACQUIRE' and pointer['byte_offset'] == 0, pointer
    assert pointer['acquire_function'] == 'checker_pointer_parameter'
    returned = next(e for e in probe_accesses if e['function'] == 'checker_return_use')
    assert returned['migration_interval'] == 'PROVEN_PROTECTED', returned
    assert returned['migration_interval_scope'] == 'DIRECT_RETURN_CHAIN_CFG', returned
    assert returned['migration_return_chain'][0]['callee'] == 'checker_return_acquire', returned
    parameter_pinned = next(e for e in events if e['kind'] == 'summary_access' and e['function'] == 'checker_parameter_pinned' and e['symbol'] == 'checker_probe')
    assert parameter_pinned['migration_interval'] == 'PROVEN_PROTECTED', parameter_pinned
    assert parameter_pinned['migration_interval_scope'] == 'DIRECT_PARAMETER_CALL_CFG', parameter_pinned
    record = dict(source=str(source), directory=original['directory'], ir=str(ir), index=str(index.resolve()),
                compile_command=command, compile_returncode=0, scan_returncode=0, ir_sha256=digest_file(ir))
    record['cpuhp_sources'] = cpuhp_sources
    record['srcu_sources'] = srcu_sources
    record['async_rcu_sources'] = async_sources
    record['heap_sources'] = heap_sources
    record['hrtimer_sources'] = timer_sources
    record['cpuidle_governor_sources'] = governor_sources
    record['gfp_sources'] = gfp_sources
    record['scan_command'] = [str(args.scanner.resolve()), str(ir), '--lifetime-traces', '--context-sync']
    record['analyzer'] = analyzer_snapshot(project, args.scanner)
    record['probe_source_sha256'] = digest_file(source)
    record['config_sha256'] = digest_file(Path(original['directory'])/'.config')
    (args.output/'manifest.jsonl').write_text(json.dumps(record, ensure_ascii=False)+'\n')
    build_index(args.output/'manifest.jsonl', args.output/'identified', str(Path(original['source']).parents[1]),
                'kernel-header-probe', Path(original['directory'])/'.config')
    indexed = [json.loads(line) for line in (args.output/'identified/events.jsonl').read_text().splitlines()]
    functions = {e['function']:e for e in indexed if e['kind'] == 'function'}
    invocations = [dict(invocation_id=label, function_id=functions[name]['function_id'], module_id=functions[name]['module_id'],
                      evidence='real header probe finite initialization/entry') for label, name in
                 (
                     ('init', 'checker_lifetime_init'),
                     ('release', 'checker_lifetime_release'),
                     ('reader', 'checker_lifetime_read')
                 )]
    scenario = dict(scope='FINITE_LIFETIME_ENTRIES_V1', analysis_run_id=indexed[0]['analysis_run_id'], allocation_outcome='SUCCESS',
                  invocations=invocations, before=[dict(
                      before='init',
                      after=name,
                      evidence='supplied initialization phase'
                  )
                                                 for name in ('release', 'reader')])
    lifetime = verify_epoch_scenario(indexed, scenario, project/'build/percpu-smt')
    (args.output/'lifetime-scenario.json').write_text(json.dumps(
        scenario,
        ensure_ascii=False,
        indent=2
    ))
    (args.output/'lifetime-result.json').write_text(json.dumps(
        lifetime,
        ensure_ascii=False,
        indent=2
    ))
    assert lifetime['result'] == 'UNSAT', lifetime
    catalog = create_catalog(args.manifest, args.output/'cpuhp-catalog')
    hotplug_results = []
    for direction, reader, release, expected in [(
        'OFFLINE',
        'checker_cpuhp_use',
        'checker_cpuhp_release',
        'UNSAT'
    ),
                                              (
                                                  'ONLINE',
                                                  'checker_cpuhp_use',
                                                  'checker_cpuhp_release',
                                                  'SAT'
                                              ),
                                              (
                                                  'OFFLINE',
                                                  'checker_cpuhp_read_locked',
                                                  'checker_cpuhp_clear',
                                                  'UNSAT'
                                              )]:
        invocations = [dict(invocation_id=label, function_id=functions[name]['function_id'], module_id=functions[name]['module_id'],
                          evidence='compiled target header probe finite invocation') for label, name in
                     (('init', 'checker_lifetime_init'), ('release', release), ('reader', reader))]
        role = 'STARTUP' if direction == 'ONLINE' else 'TEARDOWN'
        callbacks = []
        for label, name in [(
            'release',
            release
        )]+([('reader', reader)] if reader == 'checker_cpuhp_use' else []):
            registration = next(e for e in indexed if e['kind'] == 'cpuhp_registration' and e['entry_function'] == name and e['callback_role'] == role)
            callbacks.append(dict(
                invocation_id=label,
                registration_site_id=registration['access_site_id']
            ))
        scenario = dict(scope='FINITE_LIFETIME_ENTRIES_V1', analysis_run_id=indexed[0]['analysis_run_id'], allocation_outcome='SUCCESS',
                      invocations=invocations, before=[dict(
                          before='init',
                          after=name,
                          evidence='supplied initialization phase'
                      ) for name in ('release', 'reader')],
                      hotplug_operations=[dict(operation_id='probe', cpu=0, direction=direction,
                        mode='SUCCESSFUL_SINGLE_INSTANCE_TRANSITION', registration_state='ACTIVE_UNCHANGED', after_invocations=['init'],
                        start_state=catalog['state_values']['CPUHP_OFFLINE' if direction == 'ONLINE' else 'CPUHP_ONLINE'],
                        end_state=catalog['state_values']['CPUHP_ONLINE' if direction == 'ONLINE' else 'CPUHP_OFFLINE'],
                        evidence='compile-only probe; successful active fixed-state transition is a supplied assumption', callbacks=callbacks)])
        checked = verify_epoch_scenario(indexed, scenario, project/'build/percpu-smt', catalog)
        hotplug_results.append(dict(scenario=scenario, validation=checked))
        assert checked['result'] == expected, checked
    (args.output/'cpuhp-results.json').write_text(json.dumps(
        hotplug_results,
        ensure_ascii=False,
        indent=2
    ))
    invocations = [dict(invocation_id=label, function_id=functions[name]['function_id'], module_id=functions[name]['module_id'],
                      evidence='real RCU header finite invocation') for label, name in
                 (
                     ('init', 'checker_lifetime_init'),
                     ('release', 'checker_rcu_release'),
                     ('reader', 'checker_rcu_read')
                 )]
    rcu_scenario = dict(scope='FINITE_LIFETIME_ENTRIES_V1', analysis_run_id=indexed[0]['analysis_run_id'], allocation_outcome='SUCCESS',
                      invocations=invocations, before=[dict(
                          before='init',
                          after=name,
                          evidence='supplied initialization phase'
                      )
                                                     for name in ('release', 'reader')])
    rcu = verify_epoch_scenario(indexed, rcu_scenario, project/'build/percpu-smt')
    (args.output/'rcu-scenario.json').write_text(json.dumps(
        rcu_scenario,
        ensure_ascii=False,
        indent=2
    ))
    (args.output/'rcu-result.json').write_text(json.dumps(rcu, ensure_ascii=False, indent=2))
    token_scenarios = [item for item in scenarios_for_candidates(
        indexed,
        collect_candidates(indexed),
        catalog
    )
                     if item.get('removal_certificate_id')]
    assert token_scenarios, 'real-header dynamic token certificate missing'
    token_results = [dict(
        scenario=item,
        validation=verify_epoch_scenario(indexed, item, project/'build/percpu-smt', catalog)
    ) for item in token_scenarios]
    assert all(item['validation']['result'] == 'UNSAT' and item['validation'].get('scope') == 'TARGET_PAIR_CALLBACK_REMOVAL_ORDER' for item in token_results), token_results
    (args.output/'token-removal-results.json').write_text(json.dumps(
        token_results,
        ensure_ascii=False,
        indent=2
    ))

    assert rcu['result'] == 'UNSAT', rcu
    # SRCU 域初始化/存活为显式有限场景输入；低层正常 API 与公共包装分别保留证据。
    srcu_results = []
    srcu_function = functions['checker_srcu_read']
    domain_ids = {step['domain_id'] for path in srcu_function['lifetime_trace'].get(
        'paths',
        []
    ) for step in path['steps'] if step['kind'] == 'SRCU_READ_LOCK'}
    assert len(domain_ids) == 1, srcu_function
    for reader in ('checker_srcu_read', 'checker_srcu_public_read'):
        supplied = dict(scope='FINITE_LIFETIME_ENTRIES_V1', analysis_run_id=indexed[0]['analysis_run_id'], allocation_outcome='SUCCESS',
            srcu_domains=[dict(
                domain_id=identity,
                initialized=True,
                lifetime='ACTIVE_UNCHANGED',
                evidence='compile-only DEFINE_STATIC_SRCU domain; supplied active lifetime'
            ) for identity in domain_ids],
            invocations=[dict(
                invocation_id=label,
                function_id=functions[name]['function_id'],
                module_id=functions[name]['module_id'],
                evidence='real header finite SRCU invocation'
            )
                         for label, name in [
                             ('init', 'checker_lifetime_init'),
                             ('release', 'checker_srcu_release'),
                             ('reader', reader)
                         ]],
            before=[dict(
                before='init',
                after=label,
                evidence='supplied initialization phase'
            ) for label in ('release', 'reader')])
        checked = verify_epoch_scenario(indexed, supplied, project/'build/percpu-smt')
        if reader == 'checker_srcu_read':
            assert checked['result'] == 'UNSAT', checked
        else:
            assert checked['result'] == 'UNSAT', checked
        srcu_results.append(dict(reader=reader, scenario=supplied, validation=checked))
    (args.output/'srcu-results.json').write_text(json.dumps(
        srcu_results,
        ensure_ascii=False,
        indent=2
    ))
    (args.output/'srcu-source-hashes.json').write_text(json.dumps(srcu_sources, indent=2))
    # 显式绑定一次提交与一次回调；同一对象字段通过 head/container_of 传入回调。
    async_results = []
    for flavor, retire, callback, reader in [(
        'RCU',
        'checker_async_rcu_retire',
        'checker_async_rcu_release',
        'checker_rcu_read'
    ),
                                         (
                                             'SRCU',
                                             'checker_async_srcu_retire',
                                             'checker_async_srcu_release',
                                             'checker_srcu_public_read'
                                         )]:
        submit = next(step for path in functions[retire]['lifetime_trace'].get(
            'paths',
            []
        ) for step in path['steps'] if step['kind'] == 'DEFERRED_ENQUEUE')
        supplied = dict(scope='FINITE_LIFETIME_ENTRIES_V1', analysis_run_id=indexed[0]['analysis_run_id'], allocation_outcome='SUCCESS',
            srcu_domains=[dict(
                domain_id=identity,
                initialized=True,
                lifetime='ACTIVE_UNCHANGED',
                evidence='compile-only static domain; supplied active lifetime'
            ) for identity in domain_ids] if flavor == 'SRCU' else [],
            invocations=[dict(
                invocation_id=label,
                function_id=functions[name]['function_id'],
                module_id=functions[name]['module_id'],
                evidence='real header deferred finite invocation'
            )
                         for label, name in [
                             ('init', 'checker_lifetime_init'),
                             ('retire', retire),
                             ('callback', callback),
                             ('reader', reader)
                         ]],
            deferred_callbacks=[dict(enqueue_invocation_id='retire', enqueue_access_site_id=submit['access_site_id'], callback_invocation_id='callback',
                mode=MODE, queue_state='UNQUEUED_BEFORE_LISTED_SUBMISSION', head_lifetime='ACTIVE_UNTIL_CALLBACK_COMPLETES', evidence='one supplied callback for a static live head; no reuse/requeue')],
            before=[dict(
                before='init',
                after=label,
                evidence='supplied initialization phase'
            ) for label in ('retire', 'callback', 'reader')])
        checked = verify_epoch_scenario(indexed, supplied, project/'build/percpu-smt')
        assert checked['result'] == 'UNSAT', checked
        assert any(item['validation'].get('deferred_waits') for item in checked['path_results']), checked
        async_results.append(dict(flavor=flavor, scenario=supplied, validation=checked))
    (args.output/'async-rcu-results.json').write_text(json.dumps(
        async_results,
        ensure_ascii=False,
        indent=2
    ))
    (args.output/'async-rcu-source-hashes.json').write_text(json.dumps(async_sources, indent=2))
    # 屏障等待已提交的回调完整返回；仅等待宽限期的清理方仍可能先释放对象。
    barrier_results = []
    barrier_cases = [
        ('RCU', 'checker_barrier_submit_rcu', 'checker_barrier_callback_rcu', 'checker_barrier_cleanup_rcu', 'UNSAT'),
        ('SRCU', 'checker_barrier_submit_srcu', 'checker_barrier_callback_srcu', 'checker_barrier_cleanup_srcu', 'UNSAT'),
        ('RCU', 'checker_barrier_submit_rcu', 'checker_barrier_callback_rcu', 'checker_barrier_cleanup_grace', 'SAT'),
    ]
    for flavor, submit_name, callback, cleanup, expected in barrier_cases:
        submit = next(
            step
            for path in functions[submit_name]['lifetime_trace'].get('paths', [])
            for step in path['steps']
            if step['kind'] == 'DEFERRED_ENQUEUE'
        )
        supplied = dict(
            scope='FINITE_LIFETIME_ENTRIES_V1',
            analysis_run_id=indexed[0]['analysis_run_id'],
            allocation_outcome='SUCCESS',
            invocations=[
                dict(
                    invocation_id=label,
                    function_id=functions[name]['function_id'],
                    module_id=functions[name]['module_id'],
                    evidence='real header finite callback barrier invocation',
                )
                for label, name in [
                    ('init', 'checker_lifetime_init'),
                    ('submit', submit_name),
                    ('callback', callback),
                    ('cleanup', cleanup),
                ]
            ],
            srcu_domains=[
                dict(
                    domain_id=identity,
                    initialized=True,
                    lifetime='ACTIVE_UNCHANGED',
                    evidence='compile-only static domain with supplied active lifetime',
                )
                for identity in domain_ids
            ] if flavor == 'SRCU' else [],
            deferred_callbacks=[
                dict(
                    enqueue_invocation_id='submit',
                    enqueue_access_site_id=submit['access_site_id'],
                    callback_invocation_id='callback',
                    mode=MODE,
                    queue_state='UNQUEUED_BEFORE_LISTED_SUBMISSION',
                    head_lifetime='ACTIVE_UNTIL_CALLBACK_COMPLETES',
                    evidence='one listed callback and a static live head',
                )
            ],
            before=[
                dict(before='init', after=label, evidence='supplied initialization')
                for label in ('submit', 'callback', 'cleanup')
            ] + [
                dict(before='submit', after='cleanup', evidence='submission precedes cleanup'),
            ],
        )
        checked = verify_epoch_scenario(indexed, supplied, project / 'build/percpu-smt')
        assert checked['result'] == expected, checked
        barrier_results.append(dict(flavor=flavor, cleanup=cleanup, scenario=supplied, validation=checked))
    (args.output / 'callback-barrier-results.json').write_text(
        json.dumps(barrier_results, ensure_ascii=False, indent=2)
    )



    # 对照独立回调、混合类型和父回调提交子回调的真实头文件模式。
    multiple_results = []
    multiple_cases = [
        ('independent', 'checker_multi_submit', 'checker_barrier_cleanup_rcu', 'UNSAT'),
        ('mixed_missing', 'checker_multi_submit_mixed', 'checker_barrier_cleanup_rcu', 'SAT'),
        ('mixed_complete', 'checker_multi_submit_mixed', 'checker_multi_cleanup_mixed', 'UNSAT'),
        ('chain_one_barrier', 'checker_chain_submit', 'checker_barrier_cleanup_rcu', 'SAT'),
        ('chain_two_barriers', 'checker_chain_submit', 'checker_multi_cleanup_twice', 'UNSAT'),
    ]
    for name, root, cleanup, expected in multiple_cases:
        supplied = multiple_callback_scenario(indexed, functions, root, cleanup, domain_ids)
        checked = verify_epoch_scenario(indexed, supplied, project / 'build/percpu-smt')
        assert checked['result'] == expected, (name, checked)
        multiple_results.append(dict(name=name, scenario=supplied, validation=checked))
    (args.output / 'multiple-callback-results.json').write_text(
        json.dumps(multiple_results, ensure_ascii=False, indent=2)
    )

    # 普通堆 head 的参数来自创建它的入口，字段读取也要复核容器自身的存活。
    heap_results = []
    heap_cases = [
        ('rcu_protected', 'checker_heap_retire_rcu', 'checker_rcu_read', 'UNSAT'),
        ('srcu_protected', 'checker_heap_retire_srcu', 'checker_srcu_public_read', 'UNSAT'),
        ('reader_unprotected', 'checker_heap_retire_rcu', 'checker_heap_unprotected_read', 'SAT'),
        ('container_early_free', 'checker_heap_retire_early_free', 'checker_rcu_read', 'SAT'),
    ]
    for name, retire, reader, expected in heap_cases:
        submit = next(
            step
            for path in functions[retire]['lifetime_trace'].get('paths', [])
            for step in path['steps']
            if step['kind'] == 'DEFERRED_ENQUEUE'
        )
        supplied = dict(
            scope='FINITE_LIFETIME_ENTRIES_V1',
            analysis_run_id=indexed[0]['analysis_run_id'],
            allocation_outcome='SUCCESS',
            invocations=[
                dict(
                    invocation_id=label,
                    function_id=functions[function]['function_id'],
                    module_id=functions[function]['module_id'],
                    evidence='real header finite heap-container invocation',
                )
                for label, function in [
                    ('init', 'checker_lifetime_init'),
                    ('retire', retire),
                    ('callback', 'checker_heap_release'),
                    ('reader', reader),
                ]
            ],
            srcu_domains=[
                dict(domain_id=identity, initialized=True, lifetime='ACTIVE_UNCHANGED', evidence='compile-only live static domain')
                for identity in domain_ids
            ] if name == 'srcu_protected' else [],
            deferred_callbacks=[dict(
                enqueue_invocation_id='retire',
                enqueue_access_site_id=submit['access_site_id'],
                callback_invocation_id='callback',
                mode=MODE,
                queue_state='UNQUEUED_BEFORE_LISTED_SUBMISSION',
                head_lifetime='LIVE_UNTIL_OWN_CALLBACK_RECLAIMS',
                evidence='fresh heap head; explicit modeled frees remain subject to lifecycle queries',
            )],
            before=[dict(before='init', after=label, evidence='supplied initialization') for label in ('retire', 'callback', 'reader')],
        )
        checked = verify_epoch_scenario(indexed, supplied, project / 'build/percpu-smt')
        assert checked['result'] == expected, (name, checked)
        heap_results.append(dict(name=name, scenario=supplied, validation=checked))
    (args.output / 'heap-container-results.json').write_text(json.dumps(heap_results, ensure_ascii=False, indent=2))
    (args.output / 'heap-source-hashes.json').write_text(json.dumps(heap_sources, indent=2))

    # 全局句柄、间接字段和 SELECT 弱写必须保持未命中对象的旧 payload。
    global_heap_results = []
    global_cases = [
        ('weak_may_write', 'checker_global_read_a', 'checker_global_free_a', None, 'SAT'),
        ('weak_must_write_a', 'checker_global_read_a', 'checker_global_free_a', 1, 'UNSAT'),
        ('weak_write_b', 'checker_global_read_a', 'checker_global_free_a', 0, 'SAT'),
        ('indirect_b', 'checker_global_read_indirect', 'checker_global_free_b', None, 'SAT'),
        ('indirect_not_a', 'checker_global_read_indirect', 'checker_global_free_a', None, 'UNSAT'),
    ]
    for name, reader, release, choice, expected in global_cases:
        entries = [('init', 'checker_global_initialize'), ('release', release), ('reader', reader)]
        writing = not name.startswith('indirect_')
        if writing:
            entries.insert(1, ('writer', 'checker_global_weak_write'))
        invocations = [dict(
            invocation_id=label,
            function_id=functions[function]['function_id'],
            module_id=functions[function]['module_id'],
            evidence='real header global heap invocation',
        ) for label, function in entries]
        if choice is not None:
            next(item for item in invocations if item['invocation_id'] == 'writer')['integer_arguments'] = {
                '0': dict(constant_unsigned=str(choice), width=1),
            }
        supplied = dict(
            scope='FINITE_LIFETIME_ENTRIES_V1',
            analysis_run_id=indexed[0]['analysis_run_id'],
            allocation_outcome='SUCCESS',
            invocations=invocations,
            before=[dict(before='init', after=label, evidence='supplied initialized phase') for label, function in entries if label != 'init'] +
                   ([dict(before='writer', after='reader', evidence='write precedes read')] if writing else []),
        )
        checked = verify_epoch_scenario(indexed, supplied, project / 'build/percpu-smt')
        assert checked['result'] == expected, (name, checked)
        global_heap_results.append(dict(name=name, scenario=supplied, validation=checked))
    for name, retire, expected in [
        ('global_snapshot', 'checker_global_retire', 'UNSAT'),
        ('global_late_unpublish', 'checker_global_retire_late', 'SAT'),
    ]:
        submit = next(step for path in functions[retire]['lifetime_trace'].get('paths', []) for step in path['steps'] if step['kind'] == 'DEFERRED_ENQUEUE')
        entries = [('init', 'checker_global_initialize'), ('retire', retire), ('callback', 'checker_global_release'), ('reader', 'checker_global_published_read')]
        supplied = dict(
            scope='FINITE_LIFETIME_ENTRIES_V1',
            analysis_run_id=indexed[0]['analysis_run_id'],
            allocation_outcome='SUCCESS',
            invocations=[dict(invocation_id=label, function_id=functions[function]['function_id'], module_id=functions[function]['module_id'], evidence='real header captured global heap callback') for label, function in entries],
            deferred_callbacks=[dict(
                enqueue_invocation_id='retire',
                enqueue_access_site_id=submit['access_site_id'],
                callback_invocation_id='callback',
                mode=MODE,
                queue_state='UNQUEUED_BEFORE_LISTED_SUBMISSION',
                head_lifetime='LIVE_UNTIL_OWN_CALLBACK_RECLAIMS',
                evidence='old global pointer snapshot passed to callback',
            )],
            before=[dict(before='init', after=label, evidence='supplied initialization') for label, function in entries if label != 'init'],
        )
        checked = verify_epoch_scenario(indexed, supplied, project / 'build/percpu-smt')
        assert checked['result'] == expected, (name, checked)
        global_heap_results.append(dict(name=name, scenario=supplied, validation=checked))
    (args.output / 'global-heap-results.json').write_text(json.dumps(global_heap_results, ensure_ascii=False, indent=2))

    summary = {name:[{key:event[key] for key in (
        'kind',
        'cpu_selector',
        'irq_state',
        'cpu_pinning',
        'migration_interval'
    )
                   if key in event} for event in events if event.get('function') == name and
                  event['kind'] in (
                      'access',
                      'acquire',
                      'architecture_sync',
                      'rq1_candidate',
                      'lifetime_allocate',
                      'lifetime_free',
                      'lifetime_use',
                      'summary_access'
                  )]
             for name in (
                 'checker_current_ptr',
                 'checker_explicit_ptr',
                 'checker_irq_window',
                 'checker_pinned',
                 'checker_direct_read',
                 'checker_dynamic',
                 'checker_restore_enabled',
                 'checker_restore_disabled',
                 'checker_parameter_calls',
                 'checker_return_use',
                 'checker_parameter_pinned'
             )}
    (args.output/'probe-summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    print(json.dumps(summary, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
