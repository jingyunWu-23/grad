"""入口/路径绑定与同步上下文连接；原始访问事实保留用于复核。"""
from collections import defaultdict
from pathlib import PurePosixPath

from percpu.identity import make_id, merge_access_bindings


SYNC_FIELDS = ('cpu_pinning', 'preempt_min_depth', 'migration_min_depth',
               'bh_min_depth', 'bh_state', 'irq_state')


def boundary_blocks(boundary, phase):
    """退出阶段根可沿退出代码传播 Unknown；SoftIRQ 边界仍截断，绝不转成 HARDIRQ。"""
    return bool(boundary) and not (phase == 'IRQ_EXIT' and boundary in ('IRQ_EXIT_TRANSITION', 'IRQ_EXIT_TRANSITION_SUFFIX'))


def bind_contexts(events, entries, max_depth=8, irq_subsystems=(), *, resource_distance=None,
                  sync_context_loader=None, bound_sink=None, diagnostic_sink=None):
    """沿有界调用路径绑定入口及同步上下文，多定义或缺失映射保留 Unknown。"""
    bodies = {}
    definitions = defaultdict(set)
    edges, accesses, summaries = (defaultdict(list) for _ in range(3))
    contexts = {}
    registrations = []
    unresolved = []
    sync_gaps = []
    for event in events:
        kind = event['kind']
        if kind == 'function':
            body = event['function_id'], event['module_id']
            bodies[body] = event
            definitions[body[0]].add(body)
        elif kind == 'sync_context':
            contexts[event['sync_context_id']] = dict(
                body=(event['function_id'], event['module_id']),
                sites={site['access_site_id']: site for site in event['sites']},
                calls={call['access_site_id']: call.get('child_sync_context_id') for call in event['calls']})
        elif kind in ('call_edge', 'access', 'summary_access'):
            target = edges if kind == 'call_edge' else accesses if kind == 'access' else summaries
            target[(event['function_id'], event['module_id'])].append(event)
        elif kind == 'entry_registration':
            registrations.append(dict(function_id=event['entry_function_id'], context=event['entry_context'],
                                      evidence=event['access_site_id'], registration_module=event['module_id'],
                                      cpu_affinity=event.get('entry_cpu_affinity'),
                                      callback_slot_status=event.get('descriptor_callback_slot_status'),
                                      target_status=event.get('descriptor_target_status', 'DIRECT_SSA_FUNCTION')))
        elif kind == 'entry_registration_unknown':
            unresolved.append(dict(kind='context_unknown', reason='ENTRY_REGISTRY_UNRESOLVED',
                                   call_site=event['access_site_id'], detail=event['reason']))
        elif kind == 'analysis_stats' and event.get('sync_flag_trace_budget_hits'):
            sync_gaps.append(dict(kind='context_unknown', reason='SYNC_FLAG_TRACE_BUDGET',
                                  module_id=event['module_id'], hits=event['sync_flag_trace_budget_hits']))
    bound = []
    diagnostics = unresolved + sync_gaps
    if diagnostic_sink is not None:
        for row in diagnostics:
            diagnostic_sink(row)
        diagnostics.clear()
    report = diagnostics.append if diagnostic_sink is None else diagnostic_sink

    def choose_body(function, module=None, prefer=None):
        """优先选择调用所在模块的唯一定义，歧义时不任意挑选同名函数。"""
        if module is not None:
            return (function, module) if (function, module) in bodies else None
        if prefer is not None and (function, prefer) in bodies:
            return function, prefer
        options = definitions[function]
        return next(iter(options)) if len(options) == 1 else None

    def default_context(body):
        """取得函数导出的未知入口根上下文，不补造入口保护。"""
        return bodies[body].get('sync_root_context_id')

    def node_for(context_id, body):
        """确认同步上下文属于指定函数模块，拒绝跨函数错配。"""
        if not context_id:
            return None
        node = contexts.get(context_id)
        if node is None and sync_context_loader is not None:
            node = sync_context_loader(context_id)
        if not node or node['body'] != body:
            report(dict(kind='context_unknown', reason='SYNC_CONTEXT_REFERENCE_UNAVAILABLE',
                                    sync_context_id=context_id, function_id=body[0], module_id=body[1]))
            return None
        return node

    def contextualize(event, context_id, body):
        """将已认证的同步站点状态附加到访问，缺失上下文不生成保护证明。"""
        node = node_for(context_id, body)
        if node is None:
            return True
        site = node['sites'].get(event['access_site_id'])
        if site is None:
            report(dict(kind='context_filtered', reason='SYNC_CONTEXT_UNREACHABLE_SITE',
                                    sync_context_id=context_id, access_site_id=event['access_site_id']))
            return False
        event['function_local_sync'] = {key:event[key] for key in SYNC_FIELDS if key in event}
        event.update({key:site[key] for key in SYNC_FIELDS})
        event['sync_context_id'] = context_id
        event['context_sync_scope'] = 'FUNCTION_UNKNOWN_ENTRY_CONTEXT' if context_id == default_context(body) else 'CALL_PATH_CFG_CONTEXT'
        return True

    for entry in entries + registrations:
        phase = entry.get('execution_phase') if entry.get('source_contract_validated') is True else None
        phase_entry = phase == 'IRQ_EXIT' and entry['context'] == 'UNKNOWN'
        if not phase_entry:
            phase = None
        if entry.get('target_status') == 'INITIALIZER_CANDIDATE':
            report(dict(kind='context_unknown', reason='ENTRY_DESCRIPTOR_STATE_NOT_ANALYZED',
                                    call_site=entry['evidence'], function_id=entry['function_id']))
        function = entry['function_id']
        body = choose_body(function, entry.get('module_id'), entry.get('registration_module'))
        if body is None:
            reason = 'ENTRY_BODY_AMBIGUOUS' if definitions[function] else 'ENTRY_BODY_UNAVAILABLE'
            report(dict(kind='context_unknown', reason=reason, entry=entry))
            continue
        if irq_subsystems and entry['context'] == 'HARDIRQ':
            source = bodies[body].get('translation_unit')
            if not source or source.startswith('external:'):
                report(dict(kind='context_unknown', reason='IRQ_ENTRY_SCOPE_UNAVAILABLE',
                                        entry=entry, translation_unit=source))
                continue
            if not any(PurePosixPath(source).is_relative_to(directory) for directory in irq_subsystems):
                report(dict(kind='context_outside_scope', reason='IRQ_ENTRY_OUTSIDE_SUBSYSTEMS',
                                        entry=entry, translation_unit=source))
                continue
        if (entry['context'] not in ('TASK', 'HARDIRQ') and not phase_entry) or not entry.get('evidence'):
            reason = 'ENTRY_CONTEXT_UNSUPPORTED' if entry['context'] not in (
                'TASK',
                'HARDIRQ'
            ) else 'ENTRY_EVIDENCE_UNSUPPORTED'
            report(dict(kind='context_unknown', reason=reason, entry=entry))
            continue
        entry_id = make_id('ENTRY', function, entry['context'], entry['evidence'])
        pending = [(body, (), (body,), default_context(body))]
        while pending:
            current, path, active, context_id = pending.pop()
            node = node_for(context_id, current)
            path_id = make_id('CALL_PATH', entry_id, path)
            for access in accesses[current]:
                if node and access['access_site_id'] not in node['sites']:
                    report(dict(kind='context_filtered', reason='SYNC_CONTEXT_UNREACHABLE_SITE',
                                            sync_context_id=context_id, access_site_id=access['access_site_id']))
                    continue
                if boundary_blocks(access.get('execution_context_boundary'), phase):
                    report(dict(kind='context_unknown', reason='CONTEXT_TRANSITION_OUTSIDE_SCOPE',
                                            access_site_id=access['access_site_id'], context=access['execution_context_boundary']))
                    continue
                event = dict(access)
                event.update(kind='access_event', entry_id=entry_id,
                             entry_function_id=function, execution_context=entry['context'],
                             entry_evidence=entry['evidence'], entry_target_status=entry.get(
                                 'target_status',
                                 'EXPLICIT_ENTRY_EVIDENCE'
                             ), call_path_id=path_id,
                             call_sites=list(path), context_status='BOUND_WITHIN_MODEL',
                             context_sync_scope='CALLEE_LOCAL_FACTS_NO_INHERITED_STATE')
                if entry.get('cpu_affinity'):
                    event['entry_cpu_affinity'] = entry['cpu_affinity']
                if phase_entry:
                    event['entry_execution_phase'] = phase
                if entry.get('callback_slot_status'):
                    event['entry_descriptor_callback_status'] = entry['callback_slot_status']
                event['access_event_id'] = make_id('EVENT', access['analysis_run_id'],
                                                  access['access_site_id'], entry_id, path_id)
                if contextualize(event, context_id, current):
                    bound.append(event)
            for summary in summaries[current]:
                if node and summary['access_site_id'] not in node['sites']:
                    continue
                boundary = next((summary.get(name) for name in ('execution_context_boundary', 'callee_context_boundary', 'callee_site_context_boundary') if boundary_blocks(summary.get(name), phase)), None)
                if boundary:
                    report(dict(kind='context_unknown', reason='CONTEXT_TRANSITION_OUTSIDE_SCOPE',
                                            call_site=summary['access_site_id'], context=boundary))
                    continue
                if len(path) >= max_depth:
                    report(dict(kind='context_unknown', reason='CALL_PATH_BOUND',
                                            entry_id=entry_id, call_site=summary['access_site_id']))
                    continue
                event = dict(summary)
                call_sites = path + (summary['access_site_id'],)
                summary_path_id = make_id('CALL_PATH', entry_id, call_sites)
                event.update(kind='access_event', function_id=summary['callee_id'],
                             function_linkage=summary['callee_linkage'],
                             function=summary['callee'], access_site_id=summary['callee_access_site_id'],
                             callsite_access_site_id=summary['access_site_id'],
                             entry_id=entry_id, entry_function_id=function, execution_context=entry['context'],
                             entry_evidence=entry['evidence'], entry_target_status=entry.get(
                                 'target_status',
                                 'EXPLICIT_ENTRY_EVIDENCE'
                             ), call_path_id=summary_path_id,
                             call_sites=list(call_sites), context_status='BOUND_PARAMETER_SUMMARY',
                             context_sync_scope='CALLEE_SYNC_UNKNOWN_CALLSITE_NOT_INHERITED')
                if entry.get('cpu_affinity'):
                    event['entry_cpu_affinity'] = entry['cpu_affinity']
                if phase_entry:
                    event['entry_execution_phase'] = phase
                if entry.get('callback_slot_status'):
                    event['entry_descriptor_callback_status'] = entry['callback_slot_status']
                for key in ('instruction_ir', 'file', 'directory', 'line', 'column'):
                    if 'callee_' + key in summary:
                        event['callsite_' + key] = event.get(key)
                        event[key] = summary['callee_' + key]
                if 'callee_source_location_id' in summary:
                    event['source_location_id'] = summary['callee_source_location_id']
                else:
                    event.pop('source_location_id', None)
                event['access_event_id'] = make_id('EVENT', summary['analysis_run_id'],
                                                  summary['summary_access_id'], entry_id, summary_path_id)
                callee_body = summary['callee_id'], summary['module_id']
                child = node['calls'].get(summary['access_site_id']) if node else None
                if not child and node and callee_body in bodies:
                    child = default_context(callee_body)
                if contextualize(event, child, callee_body):
                    bound.append(event)
            for edge in edges[current]:
                if node and edge['access_site_id'] not in node['sites']:
                    continue
                if boundary_blocks(edge.get('execution_context_boundary'), phase):
                    report(dict(kind='context_unknown', reason='CONTEXT_TRANSITION_OUTSIDE_SCOPE',
                                            call_site=edge['access_site_id'], context=edge['execution_context_boundary']))
                    continue
                callee = choose_body(
                    edge['callee_id'],
                    prefer=edge['module_id'] if edge.get('callee_defined') else None
                )
                if callee is None:
                    if definitions[edge['callee_id']]:
                        report(dict(kind='context_unknown', reason='CALLEE_BODY_AMBIGUOUS',
                                                entry_id=entry_id, call_site=edge['access_site_id']))
                    continue
                if callee in active or len(path) >= max_depth:
                    report(dict(kind='context_unknown', reason='CALL_PATH_BOUND',
                                            entry_id=entry_id, call_site=edge['access_site_id']))
                    continue
                if resource_distance is not None and resource_distance.get(callee[0], max_depth + 1) > max_depth - len(path) - 1:
                    continue
                child = node['calls'].get(edge['access_site_id']) if node else None
                pending.append((callee, path + (edge['access_site_id'],), active + (callee,),
                                child or default_context(callee)))
        if bound_sink is not None and bound:
            bound_sink(merge_access_bindings(bound))
            bound.clear()
    return merge_access_bindings(bound), diagnostics


def iter_field_conflicts(bound):
    """按资源及字段范围枚举跨上下文冲突，不把对象实例相等当成默认前提。"""
    by_resource = defaultdict(list)
    for event in bound:
        by_resource[event['resource_id']].append(event)
    writes = {'write', 'rmw', 'cmpxchg'}
    for resource, accesses in by_resource.items():
        tasks = [e for e in accesses if e['execution_context'] == 'TASK']
        interrupts = [e for e in accesses if e['execution_context'] == 'HARDIRQ']
        for task in tasks:
            for irq in interrupts:
                if task['operation'] not in writes and irq['operation'] not in writes:
                    continue
                if task.get('offset_status') == irq.get('offset_status') == 'KNOWN' and 'access_bytes' in task and 'access_bytes' in irq:
                    if task['byte_offset'] + task['access_bytes'] <= irq['byte_offset'] or \
                            irq['byte_offset'] + irq['access_bytes'] <= task['byte_offset']:
                        continue
                    overlap = 'OVERLAP'
                else:
                    overlap = 'UNKNOWN'
                left_cpu = task.get('cpu_constant_unsigned') if task.get('cpu_selector') == 'EXPLICIT' else None
                right_cpu = irq.get('cpu_constant_unsigned') if irq.get('cpu_selector') == 'EXPLICIT' else None
                if left_cpu is not None and right_cpu is not None and left_cpu != right_cpu:
                    continue
                relation = 'SAME_EXPLICIT_CPU' if left_cpu is not None and left_cpu == right_cpu else 'SAME_CPU_REQUIRED_NOT_PROVEN'
                state = task['irq_state']
                nesting = 'BLOCKED_BY_LOCAL_IRQ' if state == 'DISABLED' else \
                    'POSSIBLE_IF_SAME_CPU' if state == 'ENABLED' else 'UNKNOWN'
                yield {
                    'kind': 'rq3_pair', 'pair_id': make_id(
                        'PAIR',
                        task['access_event_id'],
                        irq['access_event_id']
                    ),
                    'resource_id': resource, 'task_event_id': task['access_event_id'],
                    'irq_event_id': irq['access_event_id'], 'field_overlap': overlap,
                    'nesting': nesting, 'cpu_relation': relation,
                    'verdict': 'Unknown', 'scope': 'TASK_HARDIRQ_SINGLE_NESTING_LOCAL_ACCESS_POINT',
                }


def field_conflicts(bound):
    """为需要列表的既有入口收集冲突，流式入口复用相同判定。"""
    return list(iter_field_conflicts(bound))
