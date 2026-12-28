"""RQ2 生命周期候选与有限事件偏序；不使用模型。"""
from collections import defaultdict

from percpu.identity import make_id
from percpu.smt import solve
from percpu.lifetime_cfg import acyclic_order, same_invocation_order, block_may_repeat


def collect_candidates(events):
    """按已导出的分配、释放和使用角色汇总候选，候选不等同真实漏洞。"""
    objects = defaultdict(list)
    for event in events:
        if event['kind'] in ('lifetime_allocate', 'lifetime_free', 'lifetime_use'):
            objects[event['allocation_id']].append(event)
    candidates = []
    orders = {(
        e['module_id'],
        e['function_id']
    ): acyclic_order(e) for e in events if e['kind'] == 'function'}
    functions = {(event['module_id'], event['function_id']): event for event in events if event['kind'] == 'function'}
    for allocation, group in objects.items():
        for free in [e for e in group if e['kind'] == 'lifetime_free']:
            for use in [e for e in group if e['kind'] == 'lifetime_use']:
                same_function = (
                    free['module_id'],
                    free['function_id']
                ) == (use['module_id'], use['function_id'])
                same_block = same_function and free['block_index'] == use['block_index']
                exact = same_block and free['target_status'] == use['target_status'] == 'SINGLE_SSA_ALLOCATION_ORIGIN'
                iteration_unknown = False
                if exact:
                    repeat = block_may_repeat(functions.get((free['module_id'], free['function_id']), {}), free['block_index'])
                    roots = [event for event in group if event['kind'] == 'lifetime_allocate' and
                             (event['module_id'], event['function_id'], event['block_index']) ==
                             (free['module_id'], free['function_id'], free['block_index'])]
                    fresh = len(roots) == 1 and roots[0]['instruction_index'] < min(free['instruction_index'], use['instruction_index'])
                    iteration_unknown = repeat is not False and not fresh
                    exact = not iteration_unknown
                cfg_order = None
                if same_function and not same_block and free['target_status'] == use['target_status'] == 'SINGLE_SSA_ALLOCATION_ORIGIN':
                    cfg_order = same_invocation_order(
                        free,
                        use,
                        group,
                        orders.get((free['module_id'], free['function_id']))
                    )
                    exact = cfg_order is not None
                selected = [e for e in group if (e['module_id'], e['function_id'], e['block_index']) ==
                            (
                                free['module_id'],
                                free['function_id'],
                                free['block_index']
                            )] if same_block else [free, use]
                selected.sort(key=lambda e:e['instruction_index'])
                records = [{'event_id':e['access_site_id'], 'kind':e['kind'].removeprefix('lifetime_').upper(),
                            'object_id':allocation} for e in selected]
                edges = [{'before':a['access_site_id'], 'after':b['access_site_id'],
                          'evidence':'SAME_BASIC_BLOCK_PROGRAM_ORDER'} for a, b in zip(
                              selected,
                              selected[1:]
                          )] if same_block else []
                if cfg_order in ('FREE_BEFORE_USE', 'USE_BEFORE_FREE'):
                    before, after = (free, use) if cfg_order == 'FREE_BEFORE_USE' else (use, free)
                    edges = [dict(before=before['access_site_id'], after=after['access_site_id'],
                                  evidence='SAME_INVOCATION_ACYCLIC_CFG_REACHABILITY')]
                candidates.append({'candidate_id':make_id(
                    'RQ2',
                    free['access_site_id'],
                    use['access_site_id'],
                    allocation
                ),
                                   'events':records, 'edges':edges, 'free_id':free['access_site_id'],
                                   'use_id':use['access_site_id'],
                                   'object_relation':'SAME' if exact else 'UNKNOWN',
                                   'iteration_identity':'UNKNOWN_REPEATED_OR_UNMODELED_BLOCK' if iteration_unknown else 'WITHIN_SELECTED_INVOCATION',
                                   'scope':'SAME_FUNCTION_ACYCLIC_SSA_ALLOCATION' if cfg_order else
                                           'SAME_BLOCK_SSA_ALLOCATION' if exact else 'PARTIAL_OBJECT_OR_PATH',
                                   'coexecution':'IMPOSSIBLE' if cfg_order == 'MUTUALLY_EXCLUSIVE_BLOCKS' else 'MAY_EXECUTE',
                                   'coexecution_evidence':cfg_order,
                                   'lifetime_protection':'UNKNOWN'})
    handles = defaultdict(list)
    for event in events:
        if event['kind'] in (
            'lifetime_handle_bind',
            'lifetime_handle_free',
            'lifetime_handle_use',
            'lifetime_handle_write'
        ):
            handles[event['handle_id']].append(event)
    for handle, group in handles.items():
        bindings = [e for e in group if e['kind'] == 'lifetime_handle_bind']
        if not bindings:
            continue
        for free in [e for e in group if e['kind'] == 'lifetime_handle_free']:
            for use in [e for e in group if e['kind'] == 'lifetime_handle_use']:
                candidates.append(dict(candidate_id=make_id(
                    'RQ2_HANDLE',
                    free['access_site_id'],
                    use['access_site_id'],
                    handle
                ),
                                       events=[dict(event_id=e['access_site_id'], kind=kind,
                                                    object_id=make_id(
                                                        'UNRESOLVED_HANDLE_VALUE',
                                                        handle,
                                                        e['access_site_id']
                                                    ))
                                               for e, kind in ((free, 'FREE'), (use, 'USE'))],
                                       edges=[], free_id=free['access_site_id'], use_id=use['access_site_id'],
                                       object_relation='UNKNOWN', handle_id=handle,
                                       binding_site_ids=sorted({e['access_site_id'] for e in bindings}),
                                       handle_write_site_ids=sorted({e['access_site_id'] for e in group if e['kind'] == 'lifetime_handle_write'}),
                                       possible_allocation_ids=sorted({e['allocation_id'] for e in bindings}),
                                       scope='GLOBAL_HANDLE_CANDIDATE_NOT_OBJECT_INSTANCE', lifetime_protection='UNKNOWN'))
    return candidates


def verify_lifetime(candidate, solver):
    """结合显式实例、有限顺序与保护证据验证生命周期，未支持语义保留 Unknown。"""
    def result(status, reason, retain=True, **extra):
        """统一生成有限验证状态与候选保留标记，避免将 SAT 直接记为漏洞。"""
        return dict(
            result=status,
            reason=reason,
            verdict='Unknown',
            retain_candidate=retain,
            **extra
        )
    events = {event['event_id']:event for event in candidate['events']}
    free = events.get(candidate['free_id'])
    use = events.get(candidate['use_id'])
    if not free or not use:
        return result('Unknown', 'EVENT_REFERENCE_UNAVAILABLE')
    if free['kind'] == 'INVALIDATE':
        return result('NOT_FREE', 'LOGICAL_INVALIDATION_IS_NOT_DEALLOCATION', False)
    if free['kind'] != 'FREE' or use['kind'] != 'USE':
        return result('Unknown', 'EVENT_KIND_MISMATCH')
    if candidate['object_relation'] == 'DIFFERENT':
        return result('NO_MATCH', 'DIFFERENT_OBJECTS', False)
    if candidate['object_relation'] != 'SAME' or free['object_id'] != use['object_id']:
        if candidate.get('iteration_identity') == 'UNKNOWN_REPEATED_OR_UNMODELED_BLOCK':
            return result('Unknown', 'DYNAMIC_ITERATION_IDENTITY_NOT_PROVEN')
        return result('Unknown', 'OBJECT_INSTANCE_NOT_PROVEN')
    if candidate.get('coexecution') == 'IMPOSSIBLE':
        if candidate.get('coexecution_evidence') != 'MUTUALLY_EXCLUSIVE_BLOCKS' or candidate['scope'] != 'SAME_FUNCTION_ACYCLIC_SSA_ALLOCATION':
            return result('Unknown', 'COEXECUTION_EVIDENCE_UNAVAILABLE')
        return result('UNSAT', 'NO_COMMON_ACYCLIC_CFG_PATH', False, scope=candidate['scope'])
    symbols = {event:'e'+str(index) for index, event in enumerate(events)}
    smt = ''.join('(declare-const '+symbol+' Int)\n' for symbol in symbols.values())
    for edge in candidate['edges']:
        if edge['before'] not in symbols or edge['after'] not in symbols or not edge.get('evidence'):
            return result('Unknown', 'ORDER_EVIDENCE_UNAVAILABLE')
        smt += f"(assert (< {symbols[edge['before']]} {symbols[edge['after']]}))\n"
    baseline = solve(smt, solver)
    if baseline['result'] != 'SAT':
        return result('Unknown', 'INCONSISTENT_OR_UNKNOWN_BASE_ORDER', smtlib=smt)
    smt += f"(assert (< {symbols[candidate['free_id']]} {symbols[candidate['use_id']]}))\n"
    solved = solve(smt, solver)
    if solved['result'] == 'Unknown':
        return result('Unknown', solved['reason'], smtlib=smt)
    return result(solved['result'], 'FREE_BEFORE_USE_WITHIN_EVENT_MODEL', solved['result'] == 'SAT',
                  model=solved['model'], smtlib=smt, scope=candidate['scope'])
