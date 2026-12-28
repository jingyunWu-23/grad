"""围绕字段数据依赖组织 Q3 候选区间，字段相关不等于不变量或同实例已证明。"""
from collections import defaultdict

from percpu.identity import make_id


WRITES = {'write', 'rmw', 'cmpxchg'}


def read_sites(value):
    """仅提取已经绑定的真实读取站点，不从文本字段名称猜测依赖。"""
    if isinstance(value, dict):
        if 'read_access_site_id' in value:
            yield value['read_access_site_id']
        for child in value.values():
            yield from read_sites(child)
    elif isinstance(value, list):
        for child in value:
            yield from read_sites(child)


def field_dependencies(indexed):
    """从读值和必要分支守卫建立可能依赖，不把控制依赖当成联合可达证明。"""
    by_site = defaultdict(list)
    for event in indexed:
        if event['kind'] in ('access', 'summary_access') and event.get('field_id'):
            by_site[event['access_site_id']].append(event)
    dependencies = {}
    for event in indexed:
        if event.get('operation') not in WRITES | {'read'} or not event.get('field_id'):
            continue
        expressions = []
        if event['operation'] in WRITES:
            expressions.append(('DATA_VALUE', [event.get('stored_value_expression'), event.get('stored_value_paths')]))
        conditions = event.get('control_conditions', {}).get('conditions', [])
        expressions.extend(('CONTROL_GUARD', condition.get('read_dependency_expression')) for condition in conditions)
        for dependency_kind, expression in expressions:
            for site in set(read_sites(expression)):
                for read in by_site[site]:
                    if read['resource_id'] != event['resource_id'] or read['field_id'] == event['field_id']:
                        continue
                    item = dict(resource_id=event['resource_id'], source_field_id=read['field_id'],
                                target_field_id=event['field_id'], read_site_id=site,
                                write_site_id=event['access_site_id'], target_operation=event['operation'],
                                dependency_kind=dependency_kind,
                                provenance_status='MAY_DATA_DEPENDENCE_NOT_INVARIANT' if dependency_kind == 'DATA_VALUE'
                                                  else 'MAY_CONTROL_DEPENDENCE_NOT_INVARIANT',
                                execution='MAY_EXECUTE')
                    identifier = make_id('FIELD_DEPENDENCY', item)
                    dependencies[identifier] = dict(item, dependency_id=identifier)
    return sorted(dependencies.values(), key=lambda item: item['dependency_id'])


def region_paths(task_events, indexed, executions=None):
    """保留显式线性路径中的读写及中断切点，不把块编号当作执行顺序。"""
    first = task_events[0]
    if executions is not None:
        joint_paths = []
        for root in executions['roots']:
            if root['function_id'] != first.get('entry_function_id'):
                continue
            for path in root['paths']:
                if not path['complete']:
                    continue
                order = []
                cuts = []
                state = 'UNKNOWN'
                for step in path['events']:
                    state = step['irq_state'] if 'irq_state' in step else state
                    if step['operation'] == 'sync':
                        cuts.append(dict(after_sync_site_id=step['site'], irq_state=state))
                    matches = [event['access_event_id'] for event in task_events
                               if event['access_site_id'] == step['site'] and event.get('call_sites', []) == step['call_sites'] and
                               event.get('resource_id') == step.get('pointer', {}).get('root') and
                               event.get('byte_offset') == step.get('pointer', {}).get('offset')]
                    if matches:
                        order.append(sorted(matches))
                        cuts.append(dict(before_event_ids=sorted(matches), irq_state=state))
                if order:
                    cuts.append(dict(after_event_ids=order[-1], irq_state=state))
                    joint_paths.append(dict(path_id=path['path_id'], path_conditions=path['constraints'],
                                            event_order=order, interruption_points=cuts,
                                            whole_linear_trace=len(root['paths']) == 1,
                                            status='SUPPORTED_FINITE_JOINT_CALL_PATH',
                                            assumptions=path['assumptions'], call_instances=path['calls']))
        if joint_paths:
            return joint_paths
    body = next((event for event in indexed if event['kind'] == 'function' and
                 (event['function_id'], event['module_id']) == (first['function_id'], first['module_id'])), None)
    trace = body.get('linear_trace', {}) if body else {}
    paths = [trace] if trace.get('status') == 'SUPPORTED' else []
    paths.extend(path for path in trace.get('paths', []) if path.get('status') == 'SUPPORTED')
    by_position = defaultdict(list)
    for event in task_events:
        by_position[event['block_index'], event['instruction_index']].append(event['access_event_id'])
    result = []
    for path in paths:
        order = []
        cuts = []
        state = 'UNKNOWN'
        for step in path.get('steps', []):
            if step['kind'] == 'IRQ_STATE':
                state = step['state']
                cuts.append(dict(after_sync_instruction_index=step.get('instruction_index'), irq_state=state))
            if step['kind'] in ('READ', 'WRITE'):
                events = by_position.get((step.get('block_index', 0), step['instruction_index']), [])
                if events:
                    cuts.append(dict(before_event_ids=sorted(events), irq_state=state))
                    order.append(sorted(events))
        if order:
            cuts.append(dict(after_event_ids=order[-1], irq_state=state))
            result.append(dict(path_id=path.get('path_id'), path_conditions=path.get('path_conditions', []),
                               event_order=order, interruption_points=cuts,
                               whole_linear_trace=path is trace and trace.get('status') == 'SUPPORTED',
                               status='SUPPORTED_FINITE_PATH'))
    return result


def candidate_atomic_regions(indexed, bound, slices, graph, summaries, max_pairs=128, executions=None):
    """不同字段只有存在导出的读写依赖才配对，所有候选仍保留实例和路径义务。"""
    if max_pairs <= 0:
        raise ValueError('atomic region budget must be positive')
    dependencies = field_dependencies(indexed)
    by_fields = defaultdict(list)
    for dependency in dependencies:
        by_fields[dependency['resource_id'], frozenset((dependency['source_field_id'], dependency['target_field_id']))].append(dependency)
    by_resource = defaultdict(list)
    for event in bound:
        by_resource[event['resource_id']].append(event)
    slice_sites = defaultdict(set)
    graph_nodes = {node['id']: node for node in graph['nodes']}
    for item in slices['slices']:
        site = graph_nodes[item['root_node_id']].get('access_site_id')
        if site:
            slice_sites[site].add(item['slice_id'])
    versions = {(item['function_id'], item['module_id']): item['summary_version'] for item in summaries['summaries']}
    regions = {}
    pairs = []
    pending = []
    gaps = []
    for resource, events in sorted(by_resource.items()):
        tasks = [event for event in events if event['execution_context'] == 'TASK']
        interrupts = [event for event in events if event['execution_context'] == 'HARDIRQ']
        for task in tasks:
            for irq in interrupts:
                if not task.get('field_id') or not irq.get('field_id') or task['field_id'] == irq['field_id']:
                    continue
                # 已有字节重叠仍由原冲突通道处理，避免不同访问宽度重复计为跨字段候选。
                if not all(event.get('offset_status') == 'KNOWN' and event.get('access_bytes') for event in (task, irq)):
                    continue
                if task['byte_offset'] < irq['byte_offset'] + irq['access_bytes'] and irq['byte_offset'] < task['byte_offset'] + task['access_bytes']:
                    continue
                links = by_fields.get((resource, frozenset((task['field_id'], irq['field_id']))), [])
                if not links or task['operation'] not in WRITES and irq['operation'] not in WRITES:
                    continue
                left_cpu = task.get('cpu_constant_unsigned') if task.get('cpu_selector') == 'EXPLICIT' else None
                right_cpu = irq.get('cpu_constant_unsigned') if irq.get('cpu_selector') == 'EXPLICIT' else None
                if left_cpu is not None and right_cpu is not None and left_cpu != right_cpu:
                    continue
                identifier = make_id('RELATED_FIELD_PAIR', task['access_event_id'], irq['access_event_id'],
                                     [link['dependency_id'] for link in links])
                if len(pairs) >= max_pairs:
                    pending.append(dict(pair_id=identifier, task_event_id=task['access_event_id'],
                                        irq_event_id=irq['access_event_id']))
                    continue
                task_group = [event for event in tasks if
                              (event['entry_id'], event['call_path_id'], event['function_id'], event['module_id']) ==
                              (task['entry_id'], task['call_path_id'], task['function_id'], task['module_id'])]
                irq_group = [event for event in interrupts if
                             (event['entry_id'], event['call_path_id'], event['function_id'], event['module_id']) ==
                             (irq['entry_id'], irq['call_path_id'], irq['function_id'], irq['module_id'])]
                if executions is not None:
                    task_group = [event for event in tasks if event['entry_id'] == task['entry_id']]
                    irq_group = [event for event in interrupts if event['entry_id'] == irq['entry_id']]
                paths = region_paths(task_group, indexed, executions)
                event_ids = sorted(event['access_event_id'] for event in task_group + irq_group)
                region_id = make_id('ATOMIC_REGION', resource, event_ids, [link['dependency_id'] for link in links], paths)
                covered = {identifier for path in paths for group in path['event_order'] for identifier in group}
                complete_linear = len(paths) == 1 and paths[0]['whole_linear_trace'] and {event['access_event_id'] for event in task_group} <= covered
                all_disabled = complete_linear and all(point['irq_state'] == 'DISABLED' for path in paths for point in path['interruption_points'])
                nesting = 'BLOCKED_BY_LOCAL_IRQ' if all_disabled else 'POSSIBLE_IF_SAME_CPU' if any(
                    point['irq_state'] == 'ENABLED' for path in paths for point in path['interruption_points']) else 'UNKNOWN'
                related = task_group + irq_group
                region = dict(region_id=region_id, resource_id=resource, field_dependency_ids=[link['dependency_id'] for link in links],
                              event_ids=event_ids, observation_event_ids=sorted(event['access_event_id'] for event in related if event['operation'] == 'read'),
                              task_paths=paths, path_status='FINITE_PATHS_NOT_EXHAUSTIVENESS_PROOF' if paths else 'UNKNOWN',
                              slice_ids=sorted({identifier for event in related for identifier in slice_sites[event['access_site_id']]}),
                              summary_versions=sorted({versions[event['function_id'], event['module_id']] for event in related
                                                       if (event['function_id'], event['module_id']) in versions}),
                              instance_relation='NOT_PROVEN', invariant_status='REQUIRES_SEMANTIC_REVIEW', verdict='Unknown')
                regions[region_id] = region
                if not paths:
                    gaps.append(dict(reason='ATOMIC_REGION_PATH_UNAVAILABLE', region_id=region_id))
                pairs.append(dict(kind='rq3_pair', pair_id=identifier, resource_id=resource,
                                  task_event_id=task['access_event_id'], irq_event_id=irq['access_event_id'],
                                  field_overlap='RELATED_FIELDS', nesting=nesting,
                                  cpu_relation='SAME_EXPLICIT_CPU' if left_cpu is not None and left_cpu == right_cpu else 'SAME_CPU_REQUIRED_NOT_PROVEN',
                                  atomic_region_id=region_id, field_dependency_ids=region['field_dependency_ids'],
                                  verdict='Unknown', scope='DEPENDENCY_LINKED_FIELDS_FINITE_ATOMIC_REGION'))
    if pending:
        gaps.append(dict(reason='ATOMIC_REGION_PAIR_BUDGET', pending_pairs=pending))
    return dict(schema_version=1, analysis_run_id=graph['analysis_run_id'],
                dependencies=dependencies, regions=sorted(regions.values(), key=lambda item: item['region_id']),
                pairs=pairs, pending_pairs=pending, gaps=gaps)
