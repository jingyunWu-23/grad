"""有限 TASK/HARDIRQ 路径、实际读取快照与固定宽度标量写入。"""
import json
import re
from percpu.smt import solve

from percpu.model_interface import validate_response

from percpu.predicates import PredicateError, compile_predicate
from percpu.scalar_values import compile_value, bitvector_model


def verify_interrupt(request, validation, trace, solver):
    """核对实际读取、路径、位宽和写来源，再验证有限 TASK/HARDIRQ 交错。"""
    if trace.get('scope') == 'TASK_READ_IRQ_WRITE_FINITE_V1':
        from percpu.reader_interrupt import verify_reader_interrupt
        return verify_reader_interrupt(request, validation, trace, solver)
    def unknown(reason):
        """统一保留无法建模的候选并报告具体缺口。"""
        return {'result': 'Unknown', 'reason': reason, 'verdict': 'Unknown',
                'retain_candidate': True}
    if not validation.get('accepted'):
        return unknown('INVARIANT_NOT_VALIDATED')
    if trace.get('scope') not in (
        'TASK_HARDIRQ_SINGLE_PATH_CONSTANT_WRITES',
        'TASK_HARDIRQ_SINGLE_PATH_SYMBOLIC_WRITES'
    ) or trace.get('instance_relation') != 'SAME':
        return unknown('UNSUPPORTED_EXECUTION_OR_INSTANCE_MODEL')
    checked = validate_response(request, json.dumps(validation['response']))
    if not checked['accepted']:
        return unknown('REQUEST_CHANGED_OR_REFERENCES_INVALID')
    catalog = request['entity_catalog']
    invariant_list = validation['response'].get('invariants', [])
    if len(invariant_list) != 1:
        return unknown('ONE_INVARIANT_REQUIRED')
    invariant = invariant_list[0]
    fields = invariant['related_field_ids']
    widths = {field: catalog[field]['width'] for field in fields}
    state = {}
    symbols = {}
    write_values = []
    read_values = {}
    read_bindings = []
    try:
        selected_paths = {}
        for selection in trace.get('path_selections', []):
            function = selection['function_id']
            path = {key: selection[key] for key in ('module_id', 'path_id', 'path_conditions')}
            if function in selected_paths or function not in validation['response']['function_ids'] or \
                    path not in catalog[function].get('branch_paths', []):
                return unknown('PATH_CONDITION_EVIDENCE_MISMATCH')
            selected_paths[function] = selection['path_id']
        for field in fields:
            value = trace['initial'][field]
            width = widths[field]
            if type(value) is not int or not 0 <= value < 2 ** width:
                return unknown('UNSUPPORTED_INITIAL_VALUE')
            state[field] = f'(_ bv{value} {width})'
        snapshots = [dict(state)]
        scheduled_reads = {}
        read_positions = {}
        for step in trace.get('task_reads', []):
            cut = step['before_write']
            if type(cut) is not int or not 0 <= cut <= len(trace['task_writes']):
                return unknown('TASK_READ_POSITION_INVALID')
            scheduled_reads.setdefault(cut, []).append(step['access_event_id'])
            read_positions[step['access_event_id']] = cut
        def record_reads(cut):
            """在指定写入切点记录真实 TASK 读取快照，禁止重复静态读伪装成多次执行。"""
            for event_id in scheduled_reads.get(cut, []):
                if event_id not in request['allowed_entities']['access_event_ids']:
                    raise PredicateError('task read outside allowed set')
                event = catalog[event_id]
                field = event['field_id']
                if event['operation'] != 'READ' or event.get('execution_context') != 'TASK' or \
                        event['function_id'] not in validation['response']['function_ids'] or field not in widths:
                    raise PredicateError('task read evidence mismatch or field outside model')
                key = event['function_id'], event['access_site_id']
                if key in read_values:
                    raise PredicateError('repeated static read requires an iteration model')
                read_values[key] = state[field], widths[field]
                read_bindings.append((event_id, state[field], widths[field]))
        for index, step in enumerate(trace['task_writes']):
            record_reads(index)
            if step['access_event_id'] not in request['allowed_entities']['access_event_ids']:
                return unknown('TRACE_EVENT_OUTSIDE_ALLOWED_SET')
            event = catalog[step['access_event_id']]
            field = event['field_id']
            if event['operation'] != 'WRITE' or field not in widths or event.get('execution_context') != 'TASK' or event['function_id'] not in validation['response']['function_ids']:
                return unknown('TRACE_WRITE_EVIDENCE_MISMATCH')
            if 'value_expression' in step:
                expected = event.get(
                    'value_paths',
                    {}
                ).get(selected_paths.get(event['function_id']), event.get('value_expression'))
                if trace['scope'] != 'TASK_HARDIRQ_SINGLE_PATH_SYMBOLIC_WRITES' or step['value_expression'] != expected:
                    return unknown('WRITE_VALUE_NOT_SUPPORTED_BY_STATIC_EVIDENCE')
                value = compile_value(
                    step['value_expression'],
                    widths[field],
                    event['function_id'],
                    symbols,
                    read_values=read_values
                )
            else:
                value = step['value']
                if value != event.get('constant_value'):
                    return unknown('WRITE_VALUE_NOT_SUPPORTED_BY_STATIC_EVIDENCE')
                if type(value) is not int or not 0 <= value < 2 ** widths[field]:
                    return unknown('UNSUPPORTED_WRITE_VALUE')
                value = f'(_ bv{value} {widths[field]})'
            state[field] = value
            write_values.append((value, widths[field]))
            snapshots.append(dict(state))
        record_reads(len(trace['task_writes']))
        reads = trace['irq_reads']
        if set(reads) != set(invariant['observation_event_ids']):
            return unknown('OBSERVATION_EVENT_MISMATCH')
        observed = [catalog[event] for event in reads]
        if any(event['operation'] != 'READ' or event.get('execution_context') != 'HARDIRQ' for event in observed) or \
                {event['field_id'] for event in observed} != set(fields):
            return unknown('OBSERVATION_REQUIRES_ACTUAL_READS')
        for index, event in enumerate(observed):
            if event.get('access_site_id'):
                key = event['function_id'], event['access_site_id']
                if key in read_values:
                    return unknown('OBSERVATION_REFERENCE_AMBIGUOUS')
                read_values[key] = f'observed_{index}', widths[event['field_id']]
        participating = reads + [step['access_event_id'] for step in trace['task_writes']] + [
            event for event,
            _,
            _ in read_bindings
        ]
        selected_functions = set()
        guards = []
        for selection in trace.get('path_selections', []):
            function = selection['function_id']
            path = {key: selection[key] for key in ('module_id', 'path_id', 'path_conditions')}
            if function in selected_functions or function not in validation['response']['function_ids'] or \
                    path not in catalog[function].get('branch_paths', []):
                return unknown('PATH_CONDITION_EVIDENCE_MISMATCH')
            selected_functions.add(function)
            for condition in path['path_conditions']:
                expression = compile_value(
                    condition['expression'],
                    1,
                    function,
                    symbols,
                    read_values=read_values
                )
                required = 1 if condition['required'] else 0
                guards.append(f'(= {expression} (_ bv{required} 1))')
        if any(catalog[catalog[event]['function_id']].get('branch_paths') and
               catalog[event]['function_id'] not in selected_functions for event in participating):
            return unknown('PATH_SELECTION_REQUIRED')
        if any(catalog[event].get('target_alternatives') for event in participating):
            return unknown('UNRESOLVED_TARGET_ALTERNATIVES')
        constants = {catalog[event]['cpu_constant_unsigned'] for event in participating
                     if 'cpu_constant_unsigned' in catalog[event]}
        if len(constants) > 1:
            return unknown('STATIC_CPU_INSTANCE_CONFLICT')
        masks = trace['irq_at_cuts']
        if len(masks) != len(snapshots) or any(mask not in (
            'ENABLED',
            'DISABLED'
        ) for mask in masks):
            return unknown('IRQ_CUT_STATE_UNKNOWN')
        clauses = []
        for cut, values in enumerate(snapshots):
            if masks[cut] == 'DISABLED':
                continue
            snapshots_at_cut = {event: (values[catalog[event]['field_id']], widths[catalog[event]['field_id']],
                                         catalog[event]['field_id']) for event in reads}
            expression, kind, _ = compile_predicate(invariant['predicate_ast'], widths, values, snapshots_at_cut)
            if kind != 'bool':
                raise PredicateError('invariant is not boolean')
            clauses.append(f'(and (= cut {cut}) (not {expression}))')
        formula = '(or ' + ' '.join(clauses) + ')' if clauses else 'false'
        smt = ''.join(
            f'(declare-const {name} (_ BitVec {width}))\n' for name,
            width in symbols.values()
        )
        # cut 用 Int，字段用 BitVec；保持字段宽度和溢出语义。
        smt += '(declare-const cut Int)\n(assert ' + formula + ')\n'
        for index, (value, width) in enumerate(write_values):
            smt += f'(declare-const written_{index} (_ BitVec {width}))\n(assert (= written_{index} {value}))\n'
        for index, (_, value, width) in enumerate(read_bindings):
            smt += f'(declare-const task_read_{index} (_ BitVec {width}))\n(assert (= task_read_{index} {value}))\n'
        for index, event in enumerate(reads):
            field = catalog[event]['field_id']
            value = snapshots[-1][field]
            for cut in reversed(range(len(snapshots) - 1)):
                value = f'(ite (= cut {cut}) {snapshots[cut][field]} {value})'
            smt += f'(declare-const observed_{index} (_ BitVec {widths[field]}))\n(assert (= observed_{index} {value}))\n'
        smt += ''.join(f'(assert {guard})\n' for guard in guards)
    except (KeyError, PredicateError) as error:
        return unknown('TRACE_OR_PREDICATE_INVALID: ' + str(error))
    solved = solve(smt, solver)
    if solved['result'] == 'Unknown':
        return {**unknown(solved['reason']), 'smtlib': smt}
    status, model = solved['result'].lower(), solved['model']
    counterexample = None
    if status == 'sat':
        match = re.search(r'cut\s+\(\)\s+Int\s+(\d+)', model)
        if match:
            cut = int(match.group(1))
            values = bitvector_model(model)
            counterexample = {'cut': cut, 'task_prefix': trace['task_writes'][:cut],
                              'task_read_snapshots': [dict(access_event_id=event, value=values.get(f'task_read_{index}'),
                                                          before_write=read_positions[event])
                                                      for index, (
                                                          event,
                                                          _,
                                                          _
                                                      ) in enumerate(read_bindings)],
                              'path_selections': trace.get('path_selections', []),
                              'symbol_values': [dict(function_id=function, parameter_index=argument,
                                                     width=width, value=values.get(name))
                                                for (
                                                    function,
                                                    argument
                                                ), (name, width) in symbols.items()],
                              'irq_observations': [dict(access_event_id=event,
                                                       field_id=catalog[event]['field_id'],
                                                       value=values.get(f'observed_{index}'))
                                                   for index, event in enumerate(trace['irq_reads'])]}
    return {'counterexample': counterexample, 'result': status.upper(), 'verdict': 'Unknown',
            'retain_candidate': status == 'sat', 'model': model, 'smtlib': smt,
            'scope': trace['scope'], 'trace_origin': trace.get(
                'origin',
                'MANUAL_INPUT_NOT_AUTOMATIC_IR_EXTRACTION'
            ),
            'assumptions': ['same CPU instance', 'one supplied straight-line path',
                            'fixed-width constants or defined scalar parameters with modular add/sub; supplied initial values',
                            'supplied IRQ state at every cut; selected acyclic branch guards when present',
                            'sequentially consistent single-level interrupt; task paused during IRQ'],
            'interpretation': 'feasible model candidate' if status == 'sat' else 'excluded within supplied finite model'}
