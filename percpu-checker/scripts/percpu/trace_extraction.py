"""从扫描器导出的线性 IR 轨迹连接到入口绑定事件；初值和实例关系显式提供。"""


def function_traces(request, invariant, indexed, bound):
    """选择与不变量实际字段访问对应的唯一 TASK/HARDIRQ 函数轨迹。"""
    catalog = request['entity_catalog']
    fields = set(invariant['related_field_ids'])
    functions = {(e['function_id'], e['module_id']): e for e in indexed if e['kind'] == 'function'}
    relevant = [e for e in bound if e['access_event_id'] in catalog and e.get('field_id') in fields]
    tasks = {(
        e['function_id'],
        e['module_id']
    ) for e in relevant if e['execution_context'] == 'TASK'}
    interrupts = {(
        e['function_id'],
        e['module_id']
    ) for e in relevant if e['execution_context'] == 'HARDIRQ'}
    if len(tasks) != 1 or len(interrupts) != 1:
        raise ValueError('single task and IRQ function required')
    task_function, irq_function = next(iter(tasks)), next(iter(interrupts))
    if task_function not in functions or irq_function not in functions:
        raise ValueError('function body unavailable in indexed input')
    task_trace = functions[task_function].get('linear_trace', {})
    irq_trace = functions[irq_function].get('linear_trace', {})
    return relevant, task_function, irq_function, task_trace, irq_trace


def extract_trace(request, invariant, indexed, bound, initial, instance_relation='UNKNOWN',
                  task_path=None, irq_path=None):
    """从指定路径导出真实读写切点，未支持写入、别名或多次执行时拒绝建模。"""
    fields = set(invariant['related_field_ids'])
    relevant, task_function, irq_function, task_trace, irq_trace = function_traces(
        request,
        invariant,
        indexed,
        bound
    )
    selections = []
    def select(trace, path_id, function):
        """按导出的路径 ID 选择完整轨迹，不把缺失路径替换为任意可用路径。"""
        if path_id is None:
            return trace
        paths = [path for path in trace.get('paths', []) if path['path_id'] == path_id]
        if len(paths) != 1 or paths[0]['status'] != 'SUPPORTED':
            raise ValueError('selected IR path unavailable or unsupported')
        path = paths[0]
        selections.append(dict(function_id=function[0], module_id=function[1], path_id=path_id,
                               path_conditions=path['path_conditions']))
        return path
    task_trace = select(task_trace, task_path, task_function)
    irq_trace = select(irq_trace, irq_path, irq_function)
    if task_trace.get('status') != 'SUPPORTED' or irq_trace.get('status') != 'SUPPORTED':
        raise ValueError('linear IR extraction unsupported: ' + str([
            task_trace.get('reason'),
            irq_trace.get('reason')
        ]))
    if all(request['entity_catalog'][event].get('execution_context') == 'TASK' for event in invariant['observation_event_ids']):
        return extract_reader_trace(request, invariant, relevant, task_function, irq_function,
                                    task_trace, irq_trace, initial, instance_relation, selections)
    mapping = {}
    for event in relevant:
        if event['context_status'] == 'BOUND_PARAMETER_SUMMARY':
            raise ValueError('parameter summary paths require interprocedural extraction')
        key = (
            event['function_id'],
            event['module_id']
        ), event['block_index'], event['instruction_index']
        if key in mapping:
            raise ValueError('multiple invocation paths must be split before extraction')
        mapping[key] = event
    observed_ranges = {(
        e['byte_offset'],
        e['access_bytes']
    ) for e in relevant if e.get('field_id') in fields}
    all_task_events = {(e['block_index'], e['instruction_index']): e for e in bound
                       if (e['function_id'], e['module_id']) == task_function and
                       e['resource_id'] == request['resource_id']}
    writes = []
    task_reads = []
    symbolic = False
    masks = [set()]
    state = 'UNKNOWN'
    for step in task_trace['steps']:
        if step['kind'] == 'IRQ_STATE':
            state = step['state']
            masks[-1].add(state)
            continue
        position = step.get('block_index', 0), step['instruction_index']
        event = mapping.get((task_function, *position))
        if step['kind'] == 'READ' and event:
            if event['operation'] != 'read':
                raise ValueError('task read evidence mismatch')
            task_reads.append(dict(
                access_event_id=event['access_event_id'],
                before_write=len(writes)
            ))
        if step['kind'] == 'WRITE' and not event and position in all_task_events:
            other = all_task_events[position]
            if any(other['byte_offset'] < offset + width and offset < other['byte_offset'] + other['access_bytes']
                   for offset, width in observed_ranges):
                raise ValueError('overlapping field write requires byte-level memory model')
        if step['kind'] == 'WRITE' and event:
            if event['operation'] != 'write':
                raise ValueError('write evidence mismatch')
            if 'value_expression' in step:
                expected = event.get(
                    'stored_value_paths',
                    {}
                ).get(task_path, event.get('stored_value_expression'))
                if step['value_expression'] != expected:
                    raise ValueError('symbolic write evidence mismatch')
                writes.append(dict(
                    access_event_id=event['access_event_id'],
                    value_expression=step['value_expression']
                ))
                symbolic = True
            else:
                if int(event['stored_constant_unsigned']) != int(step['value_unsigned']):
                    raise ValueError('write evidence mismatch')
                writes.append(dict(
                    access_event_id=event['access_event_id'],
                    value=int(step['value_unsigned'])
                ))
            masks.append({state})
    observations = set(invariant['observation_event_ids'])
    irq_reads = []
    all_irq_events = {(e['block_index'], e['instruction_index']): e for e in bound
                      if (e['function_id'], e['module_id']) == irq_function and
                      e['resource_id'] == request['resource_id']}
    for step in irq_trace['steps']:
        if step['kind'] == 'IRQ_STATE':
            continue
        event = mapping.get((irq_function, step.get('block_index', 0), step['instruction_index']))
        other = all_irq_events.get((step.get('block_index', 0), step['instruction_index']))
        if step['kind'] == 'WRITE' and other and any(
                other['byte_offset'] < offset + width and offset < other['byte_offset'] + other['access_bytes']
                for offset, width in observed_ranges):
            raise ValueError('IRQ writes overlapping observed fields are not supported')
        if event and step['kind'] == 'WRITE':
            raise ValueError('IRQ writes are not supported')
        if event and event['access_event_id'] in observations and step['kind'] == 'READ':
            irq_reads.append(event['access_event_id'])
    if set(irq_reads) != observations or set(initial) != fields:
        raise ValueError('initial fields or actual observation events mismatch')
    merge = lambda states: 'ENABLED' if 'ENABLED' in states else 'UNKNOWN' if 'UNKNOWN' in states or not states else 'DISABLED'
    return dict(scope='TASK_HARDIRQ_SINGLE_PATH_SYMBOLIC_WRITES' if symbolic or selections else 'TASK_HARDIRQ_SINGLE_PATH_CONSTANT_WRITES', instance_relation=instance_relation,
                origin='AUTOMATIC_LINEAR_IR_WITH_SUPPLIED_INITIAL_AND_INSTANCE', initial=initial,
                task_writes=writes, irq_reads=irq_reads, irq_at_cuts=[merge(states) for states in masks],
                path_selections=selections, task_reads=task_reads)


def extract_reader_trace(request, invariant, relevant, task_function, irq_function,
                         task_trace, irq_trace, initial, instance_relation, selections):
    """连接完整无环 TASK 读取与 IRQ 更新路径；未知调用、重叠或缺少写值一律拒绝。"""
    fields = set(invariant['related_field_ids'])
    ranges = {(event['byte_offset'], event['access_bytes']) for event in relevant if event['field_id'] in fields}
    mapping = {}
    for event in relevant:
        key = (event['function_id'], event['module_id'], event['block_index'], event['instruction_index'])
        if key in mapping:
            raise ValueError('multiple invocation or target paths require separate extraction')
        mapping[key] = event
    programs = []
    masks = []
    for trace, function in ((task_trace, task_function), (irq_trace, irq_function)):
        program = []
        state = 'UNKNOWN'
        for step in trace['steps']:
            if step['kind'] == 'IRQ_STATE':
                state = step['state']
                if function == task_function and masks:
                    if masks[-1] != state:
                        masks[-1] = 'UNKNOWN'
                continue
            if step['kind'] not in ('READ', 'WRITE'):
                raise ValueError('reader trace step unsupported')
            event = mapping.get((*function, step.get('block_index', 0), step['instruction_index']))
            if event is None:
                raise ValueError('reader trace memory access has no bound event')
            if event['field_id'] not in fields:
                if step['kind'] == 'WRITE' and any(event['byte_offset'] < offset + size and offset < event['byte_offset'] + event['access_bytes'] for offset, size in ranges):
                    raise ValueError('overlapping reader field write')
                continue
            if event['operation'].upper() != step['kind']:
                raise ValueError('reader trace operation mismatch')
            item = dict(kind=step['kind'], access_event_id=event['access_event_id'])
            if step['kind'] == 'WRITE':
                path = next((entry['path_id'] for entry in selections if entry['function_id'] == function[0]), None)
                if 'value_expression' in step:
                    expected = event.get('stored_value_paths', {}).get(path, event.get('stored_value_expression'))
                    if expected != step['value_expression']:
                        raise ValueError('reader write expression differs from IR event')
                    item['value_expression'] = expected
                else:
                    value = int(step['value_unsigned'])
                    if value != int(event['stored_constant_unsigned']):
                        raise ValueError('reader write constant differs from IR event')
                    item['value'] = value
            if function == task_function:
                if not masks:
                    masks.append(state)
                masks.append(state)
            program.append(item)
        programs.append(program)
    return dict(scope='TASK_READ_IRQ_WRITE_FINITE_V1', origin='AUTOMATIC_COMPLETE_ACYCLIC_IR_PATH',
                instance_relation=instance_relation, initial=initial, task_steps=programs[0], irq_steps=programs[1],
                irq_at_cuts=masks, path_selections=selections)


def extract_path_traces(request, invariant, indexed, bound, initial, instance_relation='UNKNOWN'):
    """枚举导出的全部路径对；未知路径也保留记录，不用支持路径掩盖覆盖缺口。"""
    _, _, _, task, irq = function_traces(request, invariant, indexed, bound)
    tasks = [path['path_id'] for path in task.get('paths', [])] or [None]
    interrupts = [path['path_id'] for path in irq.get('paths', [])] or [None]
    records = []
    for task_path in tasks:
        for irq_path in interrupts:
            record = dict(task_path=task_path, irq_path=irq_path)
            try:
                record['trace'] = extract_trace(request, invariant, indexed, bound, initial,
                                                 instance_relation, task_path, irq_path)
            except ValueError as error:
                record['result'] = dict(
                    result='Unknown',
                    reason=str(error),
                    verdict='Unknown',
                    retain_candidate=True
                )
            records.append(record)
    return records
