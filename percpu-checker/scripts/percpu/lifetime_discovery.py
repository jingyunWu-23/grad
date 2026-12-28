"""自动收集有限 RQ2 候选；对象闭包只表示 MayAlias，最终别名仍交给 SMT。"""
from collections import defaultdict
from copy import deepcopy
from itertools import combinations

from percpu.deferred_rcu import MODE, callback_arguments
from percpu.heap_fields import stamp_allocations, storage_uses
from percpu.identity import make_id
from percpu.lifetime_paths import TraceExpander


ASSUMPTION = 'SUPPLIED_INITIALIZATION_PHASE_NOT_SOURCE_ORDER_PROOF'


def discover_lifetimes(indexed, limit=128):
    """按批次连接分配、发布槽和堆字段，输出候选及所有不可覆盖入口。"""
    candidates = []
    scenarios = []
    diagnostics = []
    runs = sorted({event['analysis_run_id'] for event in indexed if event['kind'] == 'function'})
    for run in runs:
        expander = TraceExpander(indexed, run)
        graph = defaultdict(set)
        summaries = {}
        seeds = set()
        allocation_roots = defaultdict(set)
        bindings = {}

        def label(key):
            """发现与验证共用入口标识，保持跨入口读取快照的来源一致。"""
            return make_id('DISCOVERED_INVOCATION', run, key)

        def connect(tokens):
            """闭包只用于扩大候选，不将容器、payload 或两个分配等同。"""
            for token in tokens:
                graph[token]
            for left, right in combinations(tokens, 2):
                graph[left].add(right)
                graph[right].add(left)

        pending_roots = [(key, None, []) for key in sorted(expander.functions)]
        for key, prepared, inherited in pending_roots:
            effects = {}
            variants = deepcopy(prepared if prepared is not None else expander.expand(key, budget=16))
            stamp_allocations(variants, label(key))
            submits = {step['access_site_id']: step for variant in variants for step in variant['steps'] if step['kind'] == 'DEFERRED_ENQUEUE'}
            if submits:
                try:
                    # 首版自动绑定单次提交；多 head 和链式提交仍可通过显式场景复核。
                    if len(key) != 2 or len(submits) != 1:
                        raise ValueError('AUTOMATIC_CALLBACK_CHAIN_OR_MULTIPLE_SUBMISSIONS_REQUIRE_EXPLICIT_SCENARIO')
                    site, submit = next(iter(submits.items()))
                    definitions = expander.by_id.get(submit['callback_id'], [])
                    if len(definitions) != 1:
                        raise ValueError('AUTOMATIC_CALLBACK_DEFINITION_UNAVAILABLE_OR_AMBIGUOUS')
                    callback_key = (submit['callback_id'], definitions[0]['module_id'], make_id('CALLBACK_BINDING_CONTEXT', key, site))
                    lifetime = 'ACTIVE_UNTIL_CALLBACK_COMPLETES' if submit['target']['kind'] == 'STATIC_OBJECT' else 'LIVE_UNTIL_OWN_CALLBACK_RECLAIMS'
                    binding = dict(
                        enqueue_invocation_id=label(key),
                        enqueue_access_site_id=site,
                        callback_invocation_id=label(callback_key),
                        mode=MODE,
                        queue_state='UNQUEUED_BEFORE_LISTED_SUBMISSION',
                        head_lifetime=lifetime,
                        evidence='SUPPLIED_SINGLE_ENQUEUE_AND_HEAD_LIFETIME_CONTRACT',
                    )
                    arguments, signature = callback_arguments(binding, {label(key): variants},
                                                             dict(function_id=callback_key[0], module_id=callback_key[1]), expander)
                    if len(bindings) >= limit:
                        raise ValueError('AUTOMATIC_CALLBACK_BINDING_LIMIT')
                    bindings[callback_key] = (key, binding)
                    expanded = expander.expand(callback_key[:2], arguments, budget=16)
                    source_steps = [step for variant in variants for step in variant['steps']]
                    pending_roots.append((callback_key, expanded, source_steps))
                except (KeyError, ValueError) as error:
                    diagnostics.append(dict(analysis_run_id=run, function_id=key[0], module_id=key[1], result='Unknown', reason=str(error)))
            for variant in variants:
                if variant.get('excluded'):
                    continue
                steps = storage_uses(variant['steps'])
                lookup = {step.get('access_site_id'): step for step in inherited + steps}

                def tokens(node, seen=frozenset()):
                    """沿 SSA 读取追溯槽来源；循环或未知参数不猜测来源。"""
                    if not isinstance(node, dict):
                        return set()
                    kind = node.get('kind')
                    if kind == 'ALLOCATION':
                        # access_site 已包含模块/展开路径；回调所在模块不能改写来源对象身份。
                        token = ('allocation', node['access_site_id'])
                        allocation_roots[token].add(key)
                        if node.get('allocation_family', 'PERCPU') != 'HEAP':
                            seeds.add(token)
                        return {token}
                    if kind == 'STATIC_OBJECT':
                        return {('static', node['global_id'])}
                    if kind == 'POINTER_SELECT':
                        return tokens(node.get('left'), seen) | tokens(node.get('right'), seen)
                    if kind == 'HANDLE_LOAD':
                        site = node.get('access_site_id')
                        if site in seen:
                            return set()
                        source = lookup.get(site, node)
                        if source.get('handle_id'):
                            return {('handle', source['handle_id'])}
                        return tokens(source.get('target'), seen | {site})
                    return set()

                for step in steps:
                    target = tokens(step.get('target'))
                    value = tokens(step.get('value'))
                    handle = {('handle', step['handle_id'])} if step.get('handle_id') else set()
                    static = {('static', step['slot_global_id'])} if step.get('slot_global_id') else set()
                    connect(handle | static)
                    if step['kind'] == 'HANDLE_STORE':
                        connect(handle | value)
                    elif step['kind'] == 'HEAP_SLOT_STORE':
                        connect(target | value)
                    else:
                        connect(target | value)
                    if step['kind'] in ('FREE', 'USE', 'DEFERRED_ENQUEUE'):
                        identity = (step['kind'], step['access_site_id'])
                        effect = effects.setdefault(identity, dict(step=step, tokens=set()))
                        effect['tokens'].update(target)
                    if step['kind'] == 'UNKNOWN':
                        diagnostics.append(dict(
                            analysis_run_id=run,
                            function_id=key[0],
                            module_id=key[1],
                            access_site_id=step.get('access_site_id'),
                            result='Unknown',
                            reason=step.get('reason', 'INCOMPLETE_ENTRY_EXPANSION'),
                            evidence={name: step[name] for name in (
                                'callee', 'callee_id', 'function', 'caller_access_site_id',
                                'origin_access_site_id', 'origin_function_id', 'origin_module_id',
                                'call_path', 'file', 'directory', 'line',
                            ) if name in step},
                        ))
                for blocker in variant.get('blockers', []):
                    diagnostics.append(dict(
                        analysis_run_id=run,
                        function_id=key[0],
                        module_id=key[1],
                        result='Unknown',
                        reason=blocker.get('reason', 'INCOMPLETE_ENTRY_EXPANSION'),
                        evidence={name: blocker[name] for name in (
                            'callee', 'function', 'access_site_id', 'caller_access_site_id',
                            'origin_access_site_id', 'origin_function_id', 'call_path',
                            'file', 'directory', 'line',
                        ) if name in blocker},
                    ))
            summaries[key] = list(effects.values())

        components = {}
        for start in graph:
            if start in components:
                continue
            pending = [start]
            members = set()
            while pending:
                token = pending.pop()
                if token in members:
                    continue
                members.add(token)
                pending.extend(graph[token] - members)
            identifier = make_id('LIFETIME_MAY_COMPONENT', sorted(members))
            for token in members:
                components[token] = identifier
        relevant = {components[token] for token in seeds if token in components}
        initializers = defaultdict(set)
        for token, roots in allocation_roots.items():
            if token in components:
                initializers[components[token]].update(roots)
        frees = []
        uses = []
        for key, effects in summaries.items():
            for effect in effects:
                groups = {components[token] for token in effect['tokens'] if token in components} & relevant
                item = (key, effect['step'], groups)
                if effect['step']['kind'] == 'FREE':
                    frees.append(item)
                else:
                    uses.append(item)
        truncated = False
        for free_key, free, free_groups in frees:
            for use_key, use, use_groups in uses:
                shared = free_groups & use_groups
                if not shared:
                    continue
                if len(candidates) >= limit:
                    truncated = True
                    continue
                candidate_id = make_id('RQ2_SYMBOLIC_CANDIDATE', run, free_key, free['access_site_id'], use_key, use['access_site_id'])
                candidate = dict(
                    candidate_id=candidate_id,
                    analysis_run_id=run,
                    object_relation='MAY_ALIAS_COMPONENT_ONLY',
                    components=sorted(shared),
                    free=dict(function_id=free_key[0], module_id=free_key[1], access_site_id=free['access_site_id']),
                    use=dict(function_id=use_key[0], module_id=use_key[1], access_site_id=use['access_site_id']),
                    verdict='Unknown',
                )
                candidates.append(candidate)
                roots = sorted(set().union(*(initializers[group] for group in shared)))
                # 无初始化证据也保留候选，不能静默归零或假设 NULL 即安全。
                if not roots:
                    diagnostics.append(dict(candidate_id=candidate_id, result='Unknown', reason='INITIALIZATION_ROOT_NOT_FOUND'))
                for initializer in roots:
                    if len(scenarios) >= limit:
                        truncated = True
                        break
                    entries = list(dict.fromkeys([initializer, free_key, use_key]))
                    for key in list(entries):
                        if key in bindings and bindings[key][0] not in entries:
                            entries.append(bindings[key][0])
                    labels = {key: label(key) for key in entries}
                    scenarios.append(dict(
                        candidate_id=candidate_id,
                        scope='FINITE_LIFETIME_ENTRIES_V1',
                        analysis_run_id=run,
                        allocation_outcome='SUCCESS',
                        assumptions=[ASSUMPTION, 'ONE_INVOCATION_PER_SELECTED_ROOT'],
                        invocations=[dict(
                            invocation_id=labels[key],
                            function_id=key[0],
                            module_id=key[1],
                            evidence='AUTOMATIC_MAY_ALIAS_ROOT_SELECTION',
                        ) for key in entries],
                        before=[dict(before=labels[initializer], after=labels[key], evidence=ASSUMPTION) for key in entries if key != initializer],
                        deferred_callbacks=[bindings[key][1] for key in entries if key in bindings],
                        target_pair=dict(
                            free=dict(invocation_id=labels[free_key], access_site_id=free['access_site_id']),
                            use=dict(invocation_id=labels[use_key], access_site_id=use['access_site_id']),
                        ),
                    ))
        if truncated:
            diagnostics.append(dict(analysis_run_id=run, result='Unknown', reason='AUTOMATIC_DISCOVERY_LIMIT', limit=limit))
    # 不同路径重复暴露同一缺口时只记录一次，避免掩盖真实覆盖数量。
    unique = {make_id('DISCOVERY_DIAGNOSTIC', item): item for item in diagnostics}
    return dict(diagnostic_schema_version=2, candidates=candidates, scenarios=scenarios, diagnostics=list(unique.values()))
