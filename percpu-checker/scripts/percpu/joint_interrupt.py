"""把完整跨调用联合路径连接到 Q3 读取快照与一次中断交错求解。"""
import json
import re

from percpu.finite_execution import FiniteExecutions
from percpu.model_interface import validate_response
from percpu.predicates import compile_predicate, PredicateError
from percpu.smt import solve


def joint_interrupt_records(request, validation, indexed, bound, initial, instance, solver, budget=64, executions=None):
    """只接受静态可核对的实际访问和显式同实例/初值，未知路径阻止有限 UNSAT 汇总。"""
    if instance != 'SAME':
        raise ValueError('JOINT_INTERRUPT_SAME_INSTANCE_EVIDENCE_REQUIRED')
    checked = validate_response(request, json.dumps(validation['response']))
    if not checked.get('accepted'):
        raise ValueError('JOINT_INTERRUPT_INVARIANT_NOT_VALIDATED')
    if len(checked['response']['invariants']) != 1:
        raise ValueError('JOINT_INTERRUPT_ONE_INVARIANT_REQUIRED')
    invariant = checked['response']['invariants'][0]
    catalog = request['entity_catalog']
    fields = set(invariant['related_field_ids'])
    widths = {field: catalog[field]['width'] for field in fields}
    if set(initial) != fields or any(type(initial[field]) is not int or not 0 <= initial[field] < 2 ** widths[field] for field in fields):
        raise ValueError('JOINT_INTERRUPT_INITIAL_FIELDS_INVALID')
    relevant = [event for event in bound if event['access_event_id'] in request['allowed_entities']['access_event_ids']
                and event.get('field_id') in fields]
    roots = {context: {event['entry_function_id'] for event in relevant if event['execution_context'] == context}
             for context in ('TASK', 'HARDIRQ')}
    if any(len(value) != 1 for value in roots.values()):
        raise ValueError('JOINT_INTERRUPT_UNIQUE_ENTRY_REQUIRED')
    if executions is None:
        executions = FiniteExecutions(indexed, dict(analysis_run_id=request['analysis_run_id'])).build(
            preferred=set.union(*roots.values()))
    elif (executions['analysis_run_id'] != request['analysis_run_id'] or
          request.get('analysis_evidence', {}).get('input_index_sha256') not in (None, executions.get('input_index_sha256'))):
        raise ValueError('JOINT_INTERRUPT_EXECUTION_INPUT_MISMATCH')
    programs = {}
    for context, functions in roots.items():
        selected = [root for root in executions['roots'] if root['function_id'] in functions]
        if len(selected) != 1:
            raise ValueError('JOINT_INTERRUPT_ENTRY_BODY_UNAVAILABLE')
        programs[context] = selected[0]['paths']
    records = []
    for task in programs['TASK']:
        for irq in programs['HARDIRQ']:
            if len(records) >= budget:
                records.append(dict(result=dict(result='Unknown', verdict='Unknown', retain_candidate=True,
                                                reason='JOINT_INTERRUPT_PATH_PAIR_BUDGET')))
                return records
            identity = dict(task_joint_path_id=task['path_id'], irq_joint_path_id=irq['path_id'])
            if not task['complete'] or not irq['complete']:
                records.append(dict(**identity, result=dict(result='Unknown', verdict='Unknown', retain_candidate=True,
                                    reason='JOINT_INTERRUPT_INCOMPLETE_EXECUTION')))
                continue
            try:
                result = verify_pair(request, invariant, relevant, initial, widths, task, irq, solver)
            except (ValueError, KeyError, PredicateError) as error:
                result = dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=str(error))
            records.append(dict(**identity, result=result))
    return records


def verify_pair(request, invariant, bound, initial, widths, task, irq, solver):
    """对每个中断切点重新播放实际读写，保留旧 SSA 读取而非重新读取最终状态。"""
    declarations = {}
    guards_by_actor = {'task': [], 'irq': []}
    programs = []
    names_by_actor = {}
    for actor, path in (('task', task), ('irq', irq)):
        names = {name: actor + '_' + name for name in path['declarations']}
        names_by_actor[actor] = names
        declarations.update({names[name]: sort for name, sort in path['declarations'].items()})

    def renamed(text, actor):
        """只重命名编译器证据构建器生成的符号，隔离任务和中断输入。"""
        return re.sub(r'\b[A-Za-z_][A-Za-z_0-9]*\b', lambda match: names_by_actor[actor].get(match[0], match[0]), text)

    for actor, path, context in (('task', task, 'TASK'), ('irq', irq, 'HARDIRQ')):
        guards_by_actor[actor].extend(renamed(value, actor) for value in path['guard_constraints'])
        steps = []
        for event in path['events']:
            if context == 'HARDIRQ' and event['operation'] == 'schedule':
                raise ValueError('JOINT_INTERRUPT_SCHEDULING_IN_IRQ_UNSUPPORTED')
            pointer = event.get('pointer')
            if event['operation'] in ('read', 'write'):
                if 'scalar_width' not in event:
                    if pointer['kind'] != 'STACK':
                        raise ValueError('JOINT_INTERRUPT_SHARED_POINTER_INTERLEAVING_UNSUPPORTED')
                    continue
                if pointer.get('cpu_selector') == 'EXPLICIT':
                    raise ValueError('JOINT_INTERRUPT_EXPLICIT_CPU_BINDING_REQUIRED')
                if pointer['kind'] == 'RESOURCE':
                    candidates = [item for item in bound if item['execution_context'] == context and
                                  item['access_site_id'] == event['site'] and item.get('call_sites', []) == event['call_sites'] and
                                  item['resource_id'] == pointer['root'] and item['byte_offset'] == pointer['offset']]
                    if len(candidates) != 1 or candidates[0].get('target_alternatives'):
                        raise ValueError('JOINT_INTERRUPT_ACCESS_BINDING_UNRESOLVED')
                    access = candidates[0]
                    if event['scalar_width'] != widths[access['field_id']]:
                        raise ValueError('JOINT_INTERRUPT_FIELD_WIDTH_MISMATCH')
                    cpu = pointer.get('cpu', event['cpu'])
                    guards_by_actor[actor].append('(= ' + renamed(cpu, actor) + ' (_ bv0 32))')
                    steps.append(dict(event, field_id=access['field_id'], access_event_id=access['access_event_id']))
                elif pointer['kind'] == 'STACK':
                    steps.append(dict(event, private_location=(pointer['root'], pointer['offset'], event['scalar_width'])))
                else:
                    raise ValueError('JOINT_INTERRUPT_EXTRA_MEMORY_STATE_UNDECLARED')
            elif event['operation'] in ('free',):
                raise ValueError('JOINT_INTERRUPT_LIFETIME_EFFECT_UNSUPPORTED')
            else:
                steps.append(event)
        programs.append(steps)
    task_steps, irq_steps = programs
    masks = ['UNKNOWN']
    for step in task_steps:
        masks.append(step.get('irq_state', masks[-1]))
    observations = set(invariant['observation_event_ids'])
    programs_smt = []
    statuses = []
    cuts = list(range(len(task_steps) + 1))
    if all(any(step.get('access_event_id') == event for step in task_steps) for event in observations):
        cuts = [-1] + cuts
    for cut in cuts:
        if cut >= 0 and masks[cut] == 'DISABLED':
            continue
        state = {field: f'(_ bv{value} {widths[field]})' for field, value in initial.items()}
        private = {}
        constraints = list(guards_by_actor['task'])
        if cut >= 0:
            constraints.extend(guards_by_actor['irq'])
        snapshots = {}
        steps = [('task', step) for step in task_steps] if cut == -1 else (
            [('task', step) for step in task_steps[:cut]] + [('irq', step) for step in irq_steps] +
            [('task', step) for step in task_steps[cut:]])
        for actor, step in steps:
            if step['operation'] not in ('read', 'write'):
                continue
            field = step.get('field_id')
            location = step.get('private_location')
            values = state if field else private
            key = field if field else location
            if step['operation'] == 'read':
                if key not in values:
                    raise ValueError('JOINT_INTERRUPT_PRIVATE_READ_UNINITIALIZED')
                symbol = renamed(step['read_symbol'], actor)
                constraints.append(f'(= {symbol} {values[key]})')
                if field and step['access_event_id'] in observations:
                    if step['access_event_id'] in snapshots:
                        raise ValueError('JOINT_INTERRUPT_REPEATED_OBSERVATION')
                    snapshots[step['access_event_id']] = symbol, widths[field], field
            else:
                values[key] = renamed(step['value_expression'], actor)
        if set(snapshots) != observations:
            raise ValueError('JOINT_INTERRUPT_OBSERVATION_MISSING')
        field_values = {}
        for symbol, _, field in snapshots.values():
            if field in field_values and field_values[field] != symbol:
                field_values[field] = None
            else:
                field_values.setdefault(field, symbol)
        pending = [invariant['predicate_ast']]
        while pending:
            node = pending.pop()
            if 'field_id' in node and field_values.get(node['field_id']) is None:
                raise ValueError('JOINT_INTERRUPT_MULTIPLE_READS_REQUIRE_EXPLICIT_READ_EVENTS')
            pending.extend(node.get('args', []))
        predicate, kind, _ = compile_predicate(invariant['predicate_ast'], widths, field_values, snapshots)
        if kind != 'bool':
            raise ValueError('JOINT_INTERRUPT_BOOLEAN_INVARIANT_REQUIRED')
        smt = '(set-logic QF_AUFBV)\n' + '\n'.join(f'(declare-fun {name} () {sort})' for name, sort in declarations.items())
        smt += '\n' + '\n'.join(f'(assert {value})' for value in constraints)
        smt += '\n(assert (not ' + predicate + '))\n(check-sat)\n(get-model)\n'
        result = solve(smt, solver)
        statuses.append(result['result'])
        programs_smt.append(dict(cut=cut, result=result, smtlib=smt))
    status = 'SAT' if 'SAT' in statuses else 'UNSAT' if statuses and all(value == 'UNSAT' for value in statuses) else 'Unknown'
    return dict(result=status, verdict='Unknown', retain_candidate=status != 'UNSAT',
                reason='FINITE_JOINT_CALL_INTERRUPTION_MODEL', cut_records=programs_smt,
                assumptions=task['assumptions'] + ['DECLARED_SAME_CPU_RESOURCE_INSTANCE', 'ONE_COMPLETE_IRQ_INVOCATION'],
                global_safety_proven=False)
