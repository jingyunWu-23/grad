"""有限 TASK 读/IRQ 写模型；逐读取切点插入一次完整中断，保留实际读取快照。"""
import json

from percpu.model_interface import validate_response
from percpu.predicates import PredicateError, compile_predicate
from percpu.scalar_values import compile_value
from percpu.smt import solve


def verify_reader_interrupt(request, validation, trace, solver):
    """验证显式初值、同实例及完整路径下的一次中断；不把有界 UNSAT 当作真实安全。"""
    def unknown(reason):
        """统一保存未覆盖的状态，不放宽证据检查。"""
        return dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=reason)
    if not validation.get('accepted') or not validate_response(request, json.dumps(validation['response']))['accepted']:
        return unknown('INVARIANT_NOT_VALIDATED')
    if trace.get('instance_relation') != 'SAME':
        return unknown('UNSUPPORTED_EXECUTION_OR_INSTANCE_MODEL')
    invariants = validation['response']['invariants']
    if len(invariants) != 1:
        return unknown('ONE_INVARIANT_REQUIRED')
    invariant = invariants[0]
    catalog = request['entity_catalog']
    widths = {field: catalog[field]['width'] for field in invariant['related_field_ids']}
    clauses = []
    programs = []
    try:
        task = trace['task_steps']
        irq = trace['irq_steps']
        if len(task) + len(irq) > 128:
            return unknown('READER_TRACE_BUDGET')
        masks = trace['irq_at_cuts']
        if len(masks) != len(task) + 1 or any(mask not in ('ENABLED', 'DISABLED') for mask in masks):
            return unknown('IRQ_CUT_STATE_UNKNOWN')
        if set(trace['initial']) != set(widths):
            return unknown('INITIAL_FIELDS_MISMATCH')
        initial = {}
        for field, width in widths.items():
            value = trace['initial'][field]
            if type(value) is not int or not 0 <= value < 2 ** width:
                return unknown('UNSUPPORTED_INITIAL_VALUE')
            initial[field] = f'(_ bv{value} {width})'
        all_events = []
        for steps, context in ((task, 'TASK'), (irq, 'HARDIRQ')):
            for step in steps:
                event_id = step['access_event_id']
                if event_id not in request['allowed_entities']['access_event_ids']:
                    return unknown('TRACE_EVENT_OUTSIDE_ALLOWED_SET')
                event = catalog[event_id]
                if event['field_id'] not in widths or event['execution_context'] != context or event['function_id'] not in validation['response']['function_ids']:
                    return unknown('TRACE_CONTEXT_OR_FIELD_MISMATCH')
                if step['kind'] != event['operation'] or step['kind'] not in ('READ', 'WRITE'):
                    return unknown('TRACE_OPERATION_MISMATCH')
                if context == 'TASK' and step['kind'] != 'READ':
                    return unknown('TASK_WRITES_REQUIRE_OTHER_MODEL')
                all_events.append(event_id)
        executions = [catalog[event].get('access_execution_id', event) for event in all_events]
        if len(executions) != len(set(executions)):
            return unknown('REPEATED_OR_ALTERNATIVE_EXECUTION')
        if any(catalog[event].get('target_alternatives') for event in all_events):
            return unknown('UNRESOLVED_TARGET_ALTERNATIVES')
        cpus = {catalog[event]['cpu_constant_unsigned'] for event in all_events if 'cpu_constant_unsigned' in catalog[event]}
        if len(cpus) > 1:
            return unknown('STATIC_CPU_INSTANCE_CONFLICT')
        observations = invariant['observation_event_ids']
        if not set(observations) <= {step['access_event_id'] for step in task}:
            return unknown('OBSERVATION_REQUIRES_TASK_READS')
        selections = {}
        for selection in trace.get('path_selections', []):
            function = selection['function_id']
            path = {key: selection[key] for key in ('module_id', 'path_id', 'path_conditions')}
            if function in selections or path not in catalog[function].get('branch_paths', []):
                return unknown('PATH_CONDITION_EVIDENCE_MISMATCH')
            selections[function] = selection
        if any(catalog[catalog[event]['function_id']].get('branch_paths') and catalog[event]['function_id'] not in selections for event in all_events):
            return unknown('PATH_SELECTION_REQUIRED')
        for cut in range(-1, len(task) + 1):
            if cut >= 0 and masks[cut] == 'DISABLED':
                continue
            state = dict(initial)
            reads = {}
            snapshots = {}
            symbols = {}
            steps = task if cut == -1 else task[:cut] + irq + task[cut:]
            for step in steps:
                event_id = step['access_event_id']
                event = catalog[event_id]
                field = event['field_id']
                key = event['function_id'], event['access_site_id']
                if step['kind'] == 'READ':
                    if key in reads:
                        return unknown('REPEATED_STATIC_READ')
                    reads[key] = state[field], widths[field]
                    snapshots[event_id] = state[field], widths[field], field
                elif 'value_expression' in step:
                    path_id = selections.get(event['function_id'], {}).get('path_id')
                    expected = event.get('value_paths', {}).get(path_id, event.get('value_expression'))
                    if expected != step['value_expression']:
                        return unknown('WRITE_VALUE_NOT_SUPPORTED_BY_STATIC_EVIDENCE')
                    state[field] = compile_value(expected, widths[field], event['function_id'], symbols, read_values=reads)
                else:
                    value = step['value']
                    if type(value) is not int or value != event.get('constant_value') or not 0 <= value < 2 ** widths[field]:
                        return unknown('WRITE_VALUE_NOT_SUPPORTED_BY_STATIC_EVIDENCE')
                    state[field] = f'(_ bv{value} {widths[field]})'
            field_values = {}
            for event_id in observations:
                value, width, field = snapshots[event_id]
                if field in field_values and field_values[field] != value:
                    # 多次读必须显式指定 read_event_id，禁止偷偷选择其中一次快照。
                    field_values[field] = None
                else:
                    field_values.setdefault(field, value)
            def has_ambiguous_field(node):
                """递归拒绝同字段多快照下的隐式字段引用。"""
                return ('field_id' in node and field_values.get(node['field_id']) is None) or any(has_ambiguous_field(arg) for arg in node.get('args', []))
            if has_ambiguous_field(invariant['predicate_ast']):
                return unknown('AMBIGUOUS_FIELD_REQUIRES_READ_EVENT')
            expression, kind, _ = compile_predicate(invariant['predicate_ast'], widths, field_values,
                                                   {event: snapshots[event] for event in observations})
            if kind != 'bool':
                return unknown('BOOLEAN_PREDICATE_REQUIRED')
            guards = []
            for function, selection in selections.items():
                for guard in selection['path_conditions']:
                    value = compile_value(guard['expression'], 1, function, symbols, read_values=reads)
                    guards.append(f'(= {value} (_ bv{int(guard["required"])} 1))')
            declarations = ''.join(f'(declare-const {name} (_ BitVec {width}))\n' for name, width in symbols.values())
            formula = '(and ' + ' '.join(guards + ['(not ' + expression + ')']) + ')'
            solved = solve(declarations + '(assert ' + formula + ')\n', solver)
            programs.append(dict(cut=cut, result=solved['result'], smtlib=declarations + '(assert ' + formula + ')\n'))
            clauses.append(solved['result'])
    except (KeyError, TypeError, PredicateError, RecursionError) as error:
        return unknown('READER_TRACE_INVALID: ' + str(error))
    status = 'SAT' if 'SAT' in clauses else 'UNSAT' if all(value == 'UNSAT' for value in clauses) else 'Unknown'
    return dict(result=status, verdict='Unknown', retain_candidate=status != 'UNSAT', cuts=programs,
                scope='TASK_READ_IRQ_WRITE_FINITE_V1', trace_origin=trace.get('origin', 'MANUAL_FINITE_INPUT'),
                assumptions=['explicit same CPU instance and initial values', 'one complete IRQ, task paused during IRQ',
                             'sequential consistency, supplied masks, selected complete acyclic paths'],
                interpretation='finite model only; not a real vulnerability or whole-program safety proof')
