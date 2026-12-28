"""有限跨入口分配实例/句柄快照和互斥锁偏序。RQ2 不调用模型。"""
from collections import defaultdict
from copy import deepcopy
import re

from percpu.identity import make_id
from percpu.smt import solve
from percpu.srcu import active_domains
from percpu.heap_fields import storage_uses
from percpu.symbolic_heap import (
    PointerModel,
    field_formulas,
    heap_address_condition,
    materialized_pointer,
    overlap,
)
from percpu.cpuhp import hotplug_order, HotplugError
from percpu.scalar_values import compile_value
from percpu.predicates import PredicateError
from percpu.cpuhp_removal import matching_certificate, PHASE
from percpu.cpuhp import REMOVAL_CONTRACT


class EpochError(ValueError):
    """无法满足有限生命周期契约时，保留候选并返回 Unknown。"""
    pass


def _integers(model):
    """提取时间/对象整数模型，支持 Z3 的括号负数格式。"""
    result = {}
    for name, value in re.findall(
        r'([A-Za-z_][A-Za-z_0-9]*)\s+\(\)\s+Int\s+(\d+|\(-\s+\d+\))',
        model
    ):
        result[name] = -int(re.search(
            r'\d+',
            value
        ).group()) if value.startswith('(') else int(value)
    return result


def build_epoch_model(indexed, scenario, cpuhp_model=None, prepared_traces=None):
    """为给定入口实例构建对象快照、保护区间和目标 Free/Use 的有限偏序约束。"""
    if scenario.get('scope') != 'FINITE_LIFETIME_ENTRIES_V1' or scenario.get('allocation_outcome') != 'SUCCESS':
        raise EpochError('FINITE_SCOPE_AND_SUCCESS_ASSUMPTION_REQUIRED')
    invocations = scenario.get('invocations', [])
    if not 1 <= len(invocations) <= 16:
        raise EpochError('INVOCATION_LIMIT_OR_EMPTY_SCENARIO')
    functions = defaultdict(list)
    for event in indexed:
        if event['kind'] == 'function' and event['analysis_run_id'] == scenario.get('analysis_run_id'):
            functions[event['function_id'], event['module_id']].append(event)
    derived_edges, hotplug = hotplug_order(indexed, scenario, cpuhp_model, prepared_traces)
    scenario_id = make_id(
        'LIFETIME_SCENARIO',
        scenario,
        cpuhp_model['catalog_id']
    ) if hotplug else make_id('LIFETIME_SCENARIO', scenario)
    events, objects, loads, stores, locks = [], {}, [], defaultdict(list), defaultdict(list)
    ranges, clauses, declarations = {}, [], []
    initial_states = defaultdict(set)
    heap_loads = []
    heap_stores = []
    heap_checks = []
    pointer_symbols = {}
    heap_initialization = []
    allocation_numbers = {}
    selected_traces = {}
    cpu_readers, cpu_writers = [], []
    rcu_readers, grace_periods = [], []
    deferred_submits, deferred_entries, deferred_exits = [], [], []
    callback_barriers = []
    srcu_readers, srcu_periods = [], []
    # 域初始化/存活不是从锁名字推断；仅接受带证据的显式有限场景契约。
    try:
        srcu_domains = active_domains(scenario)
    except ValueError as error:
        raise EpochError(str(error)) from error
    scalar_values, scalar_symbols, path_guards = {}, {}, []
    callback_ids = {item['callback_invocation_id'] for item in scenario.get(
        'deferred_callbacks',
        []
    )}
    # 先给全部入口中的分配编号，跨入口 head 引用不依赖列表书写顺序。
    for invocation in invocations:
        identifier = invocation['invocation_id']
        if not isinstance(identifier, str) or not identifier or identifier in selected_traces or not invocation.get('evidence'):
            raise EpochError('INVOCATION_ID_OR_EVIDENCE_INVALID')
        definitions = functions[invocation['function_id'], invocation['module_id']]
        if len(definitions) != 1:
            raise EpochError('FUNCTION_DEFINITION_UNAVAILABLE_OR_AMBIGUOUS')
        trace = (prepared_traces or {}).get(identifier, definitions[0].get('lifetime_trace', {}))
        if trace.get('status') != 'SUPPORTED' or trace.get('model_version') != 'FINITE_LIFETIME_V1':
            raise EpochError('LIFETIME_TRACE_UNSUPPORTED: ' + trace.get('reason', 'NOT_EXPORTED'))
        selected_traces[identifier] = dict(trace, steps=storage_uses(trace['steps']))
        for step in trace['steps']:
            if step['kind'] != 'ALLOCATE':
                continue
            site = step['access_site_id']
            key = identifier, site
            if key in allocation_numbers:
                raise EpochError('DUPLICATE_ALLOCATION_SITE_IN_ENTRY')
            number = len(objects) + 1
            allocation_numbers[key] = str(number)
            objects[number] = dict(
                object_id=make_id('ALLOCATION_EPOCH', scenario_id, identifier, site),
                allocation_event_id=make_id('LIFETIME_EVENT', scenario_id, identifier, site),
                invocation_id=identifier,
                allocation_site_id=site,
                origin_allocation_site_id=step.get('origin_access_site_id', site),
                allocation_family=step.get('allocation_family', 'PERCPU'),
                object_size=step.get('object_size'),
            )
    # 读取符号预先分配，回调参数引用的是来源入口的 SSA 值而非回调时重新读取。
    for identifier, trace in selected_traces.items():
        for step in trace['steps']:
            site = step['access_site_id']
            if step['kind'] in ('HANDLE_LOAD', 'HEAP_SLOT_LOAD'):
                name = f'pointer_read_{len(pointer_symbols)}'
                pointer_symbols[identifier, site] = name
                declarations.append(f'(declare-const {name} Int)')
            if 'scalar_width' in step and step['kind'] in ('USE', 'SCALAR_READ', 'SRCU_READ_LOCK'):
                width = step['scalar_width']
                if type(width) is not int or not 1 <= width <= 64:
                    raise EpochError('LIFETIME_SCALAR_WIDTH_UNSUPPORTED')
                name = f'scalar_read_{len(scalar_values)}'
                scalar_values[identifier, site] = name, width
                declarations.append(f'(declare-const {name} (_ BitVec {width}))')
    addresses = PointerModel(
        allocation_numbers, pointer_symbols, scalar_values, scalar_symbols, declarations, clauses,
    )
    initial_cells = set()

    def collect_static_cells(node, invocation):
        # 只接纳前端按真实静态布局证明为 NULL 的指针单元。
        """收集前端明确认证的静态空指针单元，不推断未初始化字段。"""
        if isinstance(node, dict):
            if node.get('kind') == 'STATIC_OBJECT' and node.get('pointer_slots'):
                obj, base = addresses.address(dict(node, byte_offset=0), invocation)
                for slot in node['pointer_slots']:
                    if slot['width_bytes'] == 8:
                        initial_cells.add((obj, str(slot['byte_offset'])))
            for value in node.values():
                collect_static_cells(value, invocation)
        elif isinstance(node, list):
            for value in node:
                collect_static_cells(value, invocation)
    for identifier, trace in selected_traces.items():
        collect_static_cells(trace, identifier)
    for invocation in sorted(invocations, key=lambda item:item['invocation_id'] in callback_ids):
        invocation_id = invocation['invocation_id']
        if not isinstance(
            invocation_id,
            str
        ) or not invocation_id or invocation_id in ranges or not invocation.get('evidence'):
            raise EpochError('INVOCATION_ID_OR_EVIDENCE_INVALID')
        definitions = functions[invocation['function_id'], invocation['module_id']]
        if len(definitions) != 1:
            raise EpochError('FUNCTION_DEFINITION_UNAVAILABLE_OR_AMBIGUOUS')
        trace = selected_traces[invocation_id]
        if trace.get('status') != 'SUPPORTED' or trace.get('model_version') != 'FINITE_LIFETIME_V1':
            raise EpochError('LIFETIME_TRACE_UNSUPPORTED: ' + trace.get('reason', 'NOT_EXPORTED'))
        if not trace['steps']:
            raise EpochError('EMPTY_LIFETIME_INVOCATION')
        active, active_cpu, active_rcu = {}, {}, None
        active_srcu = {}
        start = len(events)
        def pointer(value):
            """在调用实例命名空间内求对象根，地址不可解时保留异常来源。"""
            try:
                return addresses.address(value, invocation_id)[0]
            except ValueError as error:
                raise EpochError(str(error)) from error

        def displacement(value):
            """在同一调用实例内恢复常量位移，不把偏移当成对象身份。"""
            try:
                return addresses.address(value, invocation_id)[1]
            except ValueError as error:
                raise EpochError(str(error)) from error
        for step in trace['steps']:
            grace_begin = None
            if step['kind'] in ('RCU_SYNC', 'SRCU_SYNC', 'RCU_BARRIER', 'SRCU_BARRIER'):
                position = len(events)
                if position >= 127:
                    raise EpochError('LIFETIME_EVENT_LIMIT_EXCEEDED')
                if step['kind'] in ('RCU_BARRIER', 'SRCU_BARRIER'):
                    grace_kind = step['kind'] + '_BEGIN'
                else:
                    grace_kind = 'SRCU_GP_BEGIN' if step['kind'] == 'SRCU_SYNC' else 'RCU_GP_BEGIN'
                site = make_id(grace_kind, step['access_site_id'])
                grace_begin = dict(kind=grace_kind, domain_id=step.get('domain_id'), access_site_id=site,
                                   event_id=make_id(
                                       'LIFETIME_EVENT',
                                       scenario_id,
                                       invocation_id,
                                       site
                                   ),
                                   invocation_id=invocation_id, function_id=invocation['function_id'],
                                   module_id=invocation['module_id'], time_symbol=f't{position}')
                declarations.append(f'(declare-const t{position} Int)')
                clauses.append(f'(>= t{position} 0)')
                if position > start:
                    clauses.append(f'(< t{position - 1} t{position})')
                events.append(grace_begin)
            position = len(events)
            if position >= 128:
                raise EpochError('LIFETIME_EVENT_LIMIT_EXCEEDED')
            site = step['access_site_id']
            event = dict(step, event_id=make_id('LIFETIME_EVENT', scenario_id, invocation_id, site),
                         invocation_id=invocation_id, function_id=invocation['function_id'],
                         module_id=invocation['module_id'], time_symbol=f't{position}')
            kind = event['kind']
            if kind.startswith('SRCU_') and event.get('domain_id') not in srcu_domains:
                raise EpochError('SRCU_INITIALIZED_ACTIVE_DOMAIN_ASSUMPTION_REQUIRED')
            declarations.append(f'(declare-const t{position} Int)')
            clauses.append(f'(>= t{position} 0)')
            if position > start:
                clauses.append(f'(< t{position - 1} t{position})')
            if kind in ('HEAP_SLOT_LOAD', 'HEAP_SLOT_STORE'):
                if materialized_pointer(event['target']):
                    raise EpochError('HEAP_FIELD_CPU_MATERIALIZATION_UNSUPPORTED')
                storage = pointer(event['target'])
                offset = displacement(event['target'])
                event.update(
                    kind='HANDLE_LOAD' if kind == 'HEAP_SLOT_LOAD' else 'HANDLE_STORE',
                    handle_id=make_id('SYMBOLIC_HEAP_FIELD', storage, offset, 8),
                    initial_state='UNINITIALIZED',
                    heap_field=True,
                    storage_object_expression=storage,
                    storage_offset_expression=offset,
                    slot_width_bytes=8,
                )
                kind = event['kind']
            if kind in ('HANDLE_LOAD', 'HANDLE_STORE') and not event.get('heap_field'):
                storage = event.get('slot_global_id') or make_id('LEGACY_HANDLE_STORAGE', event['handle_id'])
                obj, offset = addresses.address(dict(
                    kind='STATIC_OBJECT', global_id=storage, byte_offset=event.get('slot_byte_offset', 0),
                ), invocation_id)
                event['storage_object_expression'] = obj
                event['storage_offset_expression'] = offset
                if event.get('initial_state') == 'NULL':
                    initial_cells.add((obj, offset))
            if kind == 'ALLOCATE':
                event['object_expression'] = allocation_numbers[invocation_id, site]
            elif kind == 'HANDLE_LOAD':
                name = pointer_symbols[invocation_id, site]
                event['object_expression'] = name
                initial_states[event['handle_id']].add(event['initial_state'])
                if event.get('heap_field'):
                    heap_loads.append(event)
                else:
                    loads.append(event)
            elif kind == 'HANDLE_STORE':
                event['object_expression'] = pointer(event['value'])
                initial_states[event['handle_id']].add(event['initial_state'])
                if event.get('heap_field'):
                    heap_stores.append(event)
                else:
                    stores[event['handle_id']].append(event)
            elif kind in ('FREE', 'USE'):
                event['object_expression'] = pointer(event['target'])
                event['offset_expression'] = displacement(event['target'])
                target = event['target']
                if kind == 'USE' and target.get('allocation_family') == 'HEAP':
                    offset = target.get('byte_offset', 0)
                    size = event.get('memory_bytes')
                    if target.get('materialized') or type(size) is not int or size <= 0 or offset < 0 or offset + size > target['object_size']:
                        raise EpochError('HEAP_ACCESS_OFFSET_OR_BOUNDS_UNSUPPORTED')
            elif kind in ('BOUNDARY', 'SCALAR_WRITE'):
                pass
            elif kind == 'SCALAR_READ':
                pass
            elif kind == 'GUARD':
                expression = event['expression']
                if 'pointer_compare' in expression:
                    left, right = pointer(expression['left']), pointer(expression['right'])
                    value = f'(= {left} {right})' if expression['pointer_compare'] == 'EQ' else f'(distinct {left} {right})'
                else:
                    bit = compile_value(
                        expression,
                        1,
                        invocation_id,
                        scalar_symbols,
                        read_values=scalar_values
                    )
                    value = f'(= {bit} (_ bv1 1))'
                path_guards.append(value if event['required'] else f'(not {value})')
            elif kind == 'LOCK':
                lock = event['lock_id']
                if lock in active:
                    raise EpochError('RECURSIVE_MUTEX_NOT_SUPPORTED')
                active[lock] = event
            elif kind == 'UNLOCK':
                lock = event['lock_id']
                if lock not in active:
                    raise EpochError('UNBALANCED_MUTEX_PROTOCOL')
                locks[lock].append((active.pop(lock), event))
            elif kind in ('CPU_READ_LOCK', 'CPU_WRITE_LOCK'):
                if active_cpu:
                    raise EpochError('NESTED_CPU_HOTPLUG_LOCK_NOT_SUPPORTED')
                active_cpu[kind] = event
            elif kind in ('CPU_READ_UNLOCK', 'CPU_WRITE_UNLOCK'):
                acquire_kind = kind.replace('UNLOCK', 'LOCK')
                if acquire_kind not in active_cpu:
                    raise EpochError('UNBALANCED_CPU_HOTPLUG_LOCK')
                intervals = cpu_readers if kind == 'CPU_READ_UNLOCK' else cpu_writers
                intervals.append((active_cpu.pop(acquire_kind), event))
            elif kind == 'DEFERRED_ENQUEUE':
                event['object_expression'] = pointer(event['target'])
                event['offset_expression'] = displacement(event['target'])
                if event.get('flavor') == 'SRCU' and event.get('domain_id') not in srcu_domains:
                    raise EpochError('SRCU_INITIALIZED_ACTIVE_DOMAIN_ASSUMPTION_REQUIRED')
                deferred_submits.append(event)
            elif kind == 'DEFERRED_CALLBACK_BEGIN':
                deferred_entries.append(event)
            elif kind == 'DEFERRED_CALLBACK_END':
                deferred_exits.append(event)
            elif kind in ('RCU_BARRIER', 'SRCU_BARRIER'):
                callback_barriers.append((grace_begin, event))
            elif kind == 'SRCU_READ_LOCK':
                active_srcu[site] = event
            elif kind == 'SRCU_READ_UNLOCK':
                # token 必须直接来自本次入口的某次 lock；数值碰巧相同不足以证明配对。
                token = event.get('expression', {})
                acquire = active_srcu.get(token.get('read_access_site_id'))
                if set(token) != {
                    'read_access_site_id',
                    'width'
                } or token.get('width') != 32 or acquire is None:
                    raise EpochError('SRCU_UNLOCK_TOKEN_NOT_MATCHED')
                if acquire['domain_id'] != event['domain_id']:
                    raise EpochError('SRCU_UNLOCK_DOMAIN_MISMATCH')
                srcu_readers.append((active_srcu.pop(token['read_access_site_id']), event))
            elif kind == 'SRCU_SYNC':
                srcu_periods.append((grace_begin, event))
            elif kind == 'RCU_READ_LOCK':
                if active_rcu is not None:
                    raise EpochError('NESTED_RCU_READER_NOT_SUPPORTED')
                active_rcu = event
            elif kind == 'RCU_READ_UNLOCK':
                if active_rcu is None:
                    raise EpochError('UNBALANCED_RCU_READER')
                rcu_readers.append((active_rcu, event))
                active_rcu = None
            elif kind == 'RCU_SYNC':
                grace_periods.append((grace_begin, event))
            else:
                raise EpochError('LIFETIME_EVENT_KIND_UNSUPPORTED')
            if 'scalar_width' in event and kind in ('USE', 'SCALAR_READ', 'SRCU_READ_LOCK'):
                width = event['scalar_width']
                if type(width) is not int or not 1 <= width <= 64:
                    raise EpochError('LIFETIME_SCALAR_WIDTH_UNSUPPORTED')
                symbol, width = scalar_values[invocation_id, site]
                if 'scalar_range' in event:
                    low = int(event['scalar_range']['low_unsigned'])
                    high = int(event['scalar_range']['high_unsigned'])
                    if not 0 <= low < high < 2**width:
                        raise EpochError('LIFETIME_SCALAR_RANGE_UNSUPPORTED')
                    clauses.append(f'(and (bvuge {symbol} (_ bv{low} {width})) (bvult {symbol} (_ bv{high} {width})))')
                scalar_values[invocation_id, site] = symbol, width
            events.append(event)
        if active:
            raise EpochError('UNBALANCED_MUTEX_PROTOCOL')
        if active_cpu:
            raise EpochError('UNBALANCED_CPU_HOTPLUG_LOCK')
        if active_srcu:
            raise EpochError('UNBALANCED_SRCU_READER')
        if active_rcu is not None:
            raise EpochError('UNBALANCED_RCU_READER')
        ranges[invocation_id] = start, len(events) - 1
    for operation in hotplug:
        boundaries = []
        for kind in ('CPUHP_BEGIN', 'CPUHP_END'):
            position = len(events)
            if position >= 128:
                raise EpochError('LIFETIME_EVENT_LIMIT_EXCEEDED')
            site = make_id('CPUHP_BOUNDARY', scenario_id, operation['operation_id'], kind)
            event = dict(kind=kind, access_site_id=site, event_id=site,
                         invocation_id='hotplug:' + operation['operation_id'], function_id=None, module_id=None,
                         time_symbol=f't{position}', operation_id=operation['operation_id'])
            declarations.append(f'(declare-const t{position} Int)')
            clauses.append(f'(>= t{position} 0)')
            events.append(event)
            boundaries.append(event)
        begin, end = boundaries
        clauses.append(f'(< {begin["time_symbol"]} {end["time_symbol"]})')
        for invocation_id in operation['after_invocations']:
            clauses.append(f'(< t{ranges[invocation_id][1]} {begin["time_symbol"]})')
        for callback in operation['callbacks']:
            left, right = ranges[callback['invocation_id']]
            clauses.append(f'(< {begin["time_symbol"]} t{left})')
            clauses.append(f'(< t{right} {end["time_symbol"]})')
        cpu_writers.append((begin, end))
    times = ' '.join(event['time_symbol'] for event in events)
    clauses.append(f'(distinct {times})')
    for edge in scenario.get('before', []) + derived_edges:
        if edge['before'] not in ranges or edge['after'] not in ranges or not edge.get('evidence'):
            raise EpochError('ENTRY_ORDER_EVIDENCE_INVALID')
        left, right = ranges[edge['before']][1], ranges[edge['after']][0]
        clauses.append(f'(< t{left} t{right})')
    by_site = {(event['invocation_id'], event['access_site_id']): event for event in events}
    for edge in scenario.get('event_before', []):
        selected = []
        for key in ('before', 'after'):
            reference = edge[key]
            event = by_site.get((reference['invocation_id'], reference['access_site_id']))
            if not event or not edge.get('evidence'):
                raise EpochError('ENTRY_EVENT_ORDER_EVIDENCE_INVALID')
            selected.append(event['time_symbol'])
        clauses.append(f'(< {selected[0]} {selected[1]})')
    for load in loads:
        if initial_states[load['handle_id']] != {'NULL'}:
            raise EpochError('HANDLE_INITIAL_VALUE_NOT_PROVEN_NULL')
    all_pointer_loads = loads + heap_loads
    all_pointer_stores = [item for group in stores.values() for item in group] + heap_stores
    try:
        heap_initialization = field_formulas(all_pointer_loads, all_pointer_stores, initial_cells)
    except ValueError as error:
        raise EpochError(str(error)) from error
    for access in heap_loads + heap_stores:
        heap_checks.append(dict(
            condition=heap_address_condition(access, objects, 8, initial_cells),
            reason='HEAP_FIELD_STORAGE_BOUNDS_NOT_PROVEN',
            access_site_id=access['access_site_id'],
        ))
    for intervals in locks.values():
        for index, (acquire, release) in enumerate(intervals):
            for other_acquire, other_release in intervals[index + 1:]:
                clauses.append(f'(or (< {release["time_symbol"]} {other_acquire["time_symbol"]}) '
                               f'(< {other_release["time_symbol"]} {acquire["time_symbol"]}))')
    for index, (acquire, release) in enumerate(cpu_writers):
        for other_acquire, other_release in cpu_readers + cpu_writers[index + 1:]:
            clauses.append(f'(or (< {release["time_symbol"]} {other_acquire["time_symbol"]}) '
                           f'(< {other_release["time_symbol"]} {acquire["time_symbol"]}))')
    for begin, end in grace_periods:
        for acquire, release in rcu_readers:
            # 调用前已进入的读者必须退出；调用后新进入的读者没有此等待保证。
            clauses.append(f'(or (< {begin["time_symbol"]} {acquire["time_symbol"]}) '
                           f'(< {release["time_symbol"]} {end["time_symbol"]}))')
    srcu_waits = []
    for begin, end in srcu_periods:
        for acquire, release in srcu_readers:
            if begin['domain_id'] != acquire['domain_id']:
                continue
            # 只等待同一域内在调用前进入的读者；不能等待未来任意进入的读者。
            clauses.append(f'(or (< {begin["time_symbol"]} {acquire["time_symbol"]}) '
                           f'(< {release["time_symbol"]} {end["time_symbol"]}))')
            srcu_waits.append(dict(domain_id=begin['domain_id'], reader_acquire=acquire['event_id'],
                                   reader_release=release['event_id'], grace_begin=begin['event_id'],
                                   grace_end=end['event_id'], rule='SAME_DOMAIN_PRE_EXISTING_READERS_ONLY'))
    deferred_waits = []
    if len(deferred_submits) != len(deferred_entries) or len(deferred_entries) != len(deferred_exits):
        raise EpochError('ASYNC_RCU_UNBOUND_OR_MULTIPLE_ENQUEUE')
    for submit in deferred_submits:
        entries = [entry for entry in deferred_entries if entry['enqueue_invocation_id'] == submit['invocation_id'] and
                 entry['enqueue_access_site_id'] == submit['access_site_id']]
        if len(entries) != 1:
            raise EpochError('ASYNC_RCU_ENQUEUE_CALLBACK_PAIR_NOT_EXACT')
        entry = entries[0]
        exits = [exit for exit in deferred_exits if exit['invocation_id'] == entry['invocation_id']]
        if len(exits) != 1:
            raise EpochError('ASYNC_RCU_CALLBACK_EXIT_NOT_EXACT')
        entry['callback_end'] = exits[0]
        if submit['flavor'] != entry['flavor'] or submit.get('domain_id') != entry.get('domain_id'):
            raise EpochError('ASYNC_RCU_FLAVOR_OR_DOMAIN_MISMATCH')
        clauses.append(f'(< {submit["time_symbol"]} {entry["time_symbol"]})')
        readers = rcu_readers if submit['flavor'] == 'RCU' else [pair for pair in srcu_readers if pair[0]['domain_id'] == submit['domain_id']]
        for acquire, release in readers:
            # 回调至少等过提交前的匹配读者；不约束提交函数何时返回或未来读者。
            clauses.append(f'(or (< {submit["time_symbol"]} {acquire["time_symbol"]}) '
                           f'(< {release["time_symbol"]} {entry["time_symbol"]}))')
            deferred_waits.append(dict(enqueue=submit['event_id'], callback_entry=entry['event_id'],
                reader_acquire=acquire['event_id'], reader_release=release['event_id'], flavor=submit['flavor'],
                domain_id=submit.get('domain_id'), rule='MATCHING_PRE_EXISTING_READERS_ONLY'))
    # 对符号字段地址复核所有可能别名，不能因某个地址不是常量就跳过覆盖检查。
    cells = list(heap_loads + heap_stores)
    for access in events:
        if 'slot_global_id' in access and not access.get('heap_field'):
            obj, offset = addresses.address(dict(
                kind='STATIC_OBJECT', global_id=access['slot_global_id'],
                byte_offset=access['slot_byte_offset'],
            ), access['invocation_id'])
            cells.append(dict(access, storage_object_expression=obj, storage_offset_expression=offset))
    heads = []
    for submit in deferred_submits:
        head = dict(
            submit,
            storage_object_expression=submit['object_expression'],
            storage_offset_expression=submit['offset_expression'],
        )
        if submit['target']['kind'] != 'STATIC_OBJECT':
            heap_checks.append(dict(
                condition=heap_address_condition(head, objects, submit['head_bytes']),
                reason='HEAP_CALLBACK_HEAD_BOUNDS_NOT_PROVEN',
                access_site_id=submit['access_site_id'],
            ))
        for other in heads:
            heap_checks.append(dict(
                condition='(not ' + overlap(head, other, 16, 16) + ')',
                reason='ASYNC_RCU_HEAD_REQUEUE_OR_OVERLAP_UNSUPPORTED',
                access_site_id=submit['access_site_id'],
            ))
        heads.append(head)
        for cell in cells:
            heap_checks.append(dict(
                condition='(not ' + overlap(cell, head, 8, 16) + ')',
                reason='ASYNC_RCU_HEAD_STORAGE_ACCESS_OR_MUTATION_UNSUPPORTED',
                access_site_id=cell['access_site_id'],
            ))
    for access in events:
        writing = access['kind'] == 'SCALAR_WRITE' or access['kind'] == 'USE' and access.get('operation') == 'write'
        if not writing or access.get('storage_access'):
            continue
        obj, offset = addresses.address(access['target'], access['invocation_id'])
        footprint = dict(access, storage_object_expression=obj, storage_offset_expression=offset)
        size = access.get('memory_bytes')
        if type(size) is not int or size <= 0:
            if cells or heads:
                raise EpochError('POINTER_FIELD_WRITE_SIZE_NOT_EXACT')
            continue
        for cell in cells:
            heap_checks.append(dict(
                condition='(not ' + overlap(footprint, cell, size, 8) + ')',
                reason='HEAP_POINTER_FIELD_PARTIAL_OR_NONPOINTER_WRITE',
                access_site_id=access['access_site_id'],
            ))
        for head in heads:
            heap_checks.append(dict(
                condition='(not ' + overlap(footprint, head, size, 16) + ')',
                reason='ASYNC_RCU_HEAD_STORAGE_ACCESS_OR_MUTATION_UNSUPPORTED',
                access_site_id=access['access_site_id'],
            ))
    barrier_waits = []
    for begin, end in callback_barriers:
        flavor = 'SRCU' if end['kind'] == 'SRCU_BARRIER' else 'RCU'
        for submit in deferred_submits:
            if submit['flavor'] != flavor:
                continue
            if flavor == 'SRCU' and submit['domain_id'] != end['domain_id']:
                continue
            entry = next(item for item in deferred_entries if
                         item['enqueue_invocation_id'] == submit['invocation_id'] and
                         item['enqueue_access_site_id'] == submit['access_site_id'])
            completed = entry['callback_end']
            # 只等待屏障调用前已经提交的回调；未来提交不能反向约束屏障返回。
            clauses.append(f'(or (< {begin["time_symbol"]} {submit["time_symbol"]}) '
                           f'(< {completed["time_symbol"]} {end["time_symbol"]}))')
            barrier_waits.append(dict(
                enqueue=submit['event_id'],
                callback_end=completed['event_id'],
                barrier_begin=begin['event_id'],
                barrier_end=end['event_id'],
                flavor=flavor,
                domain_id=end.get('domain_id'),
                rule='MATCHING_PRE_EXISTING_CALLBACKS_ONLY',
            ))
    pairs = [(free, use) for free in events if free['kind'] == 'FREE'
             for use in events if use['kind'] in ('USE', 'DEFERRED_ENQUEUE')]
    if 'target_pair' in scenario:
        selected = scenario['target_pair']
        pairs = [(free, use) for free, use in pairs if all(
            event['invocation_id'] == selected[key]['invocation_id'] and
            event['access_site_id'] == selected[key]['access_site_id']
            for key, event in (('free', free), ('use', use)))]
    if not pairs:
        raise EpochError('FREE_USE_PAIR_UNAVAILABLE')
    hazards = [f'(and (> {free["object_expression"]} 0) '
               f'(= {free["object_expression"]} {use["object_expression"]}) '
               f'(< {free["time_symbol"]} {use["time_symbol"]}))' for free, use in pairs]
    declarations.extend(
        f'(declare-const {name} (_ BitVec {width}))' for name,
        width in scalar_symbols.values()
    )
    clauses.extend(item['value_clause'] for item in heap_initialization if item['condition'] == 'true')
    baseline = '\n'.join(declarations + ['(assert ' + clause + ')' for clause in clauses]) + '\n'
    return dict(scenario_id=scenario_id, events=events, objects=objects, pairs=pairs,
                derived_cpuhp_order=derived_edges, hotplug_operations=hotplug,
                path_guards=''.join('(assert '+guard+')\n' for guard in path_guards),
                normal_rcu_waits=[dict(reader_acquire=acquire['event_id'], reader_release=release['event_id'],
                                      grace_begin=begin['event_id'], grace_end=end['event_id'], rule='PRE_EXISTING_READERS_ONLY')
                                  for begin, end in grace_periods for acquire, release in rcu_readers],
                heap_initialization=heap_initialization, heap_checks=heap_checks,
                callback_barrier_waits=barrier_waits,
                deferred_waits=deferred_waits, deferred_submissions=deferred_submits,
                srcu_waits=srcu_waits, srcu_domains=list(srcu_domains.values()),
                baseline=baseline, query='(assert (or ' + ' '.join(hazards) + '))\n')


def _verify_epoch_scenario(indexed, scenario, solver, cpuhp_model=None, prepared_traces=None):
    """先校验基础时序及路径可行性，再查询目标缺陷，避免用矛盾前提证明安全。"""
    def unknown(reason, **extra):
        """保留代次、别名或生命周期证据缺口，输出不确定结论。"""
        return dict(
            result='Unknown',
            reason=reason,
            verdict='Unknown',
            retain_candidate=True,
            **extra
        )
    try:
        model = build_epoch_model(indexed, scenario, cpuhp_model, prepared_traces)
    except (KeyError, TypeError, ValueError, HotplugError, PredicateError) as error:
        return unknown(str(error))
    smt = model['baseline']
    baseline = solve(smt, solver)
    if baseline['result'] != 'SAT':
        return unknown('BASE_LIFECYCLE_ORDER_INCONSISTENT_OR_UNKNOWN', smtlib=smt)
    if model['path_guards']:
        smt += model['path_guards']
        feasible = solve(smt, solver)
        if feasible['result'] == 'UNSAT':
            return dict(
                result='UNSAT',
                reason='LIFETIME_PATH_CONDITIONS_INFEASIBLE',
                verdict='Unknown',
                retain_candidate=False,
                smtlib=smt
            )
        if feasible['result'] != 'SAT':
            return unknown(feasible.get('reason', 'PATH_FEASIBILITY_UNKNOWN'), smtlib=smt)
    pending = [item for item in model['heap_initialization'] if item['condition'] != 'true']
    known_initial = [item for item in model['heap_initialization'] if item['condition'] == 'true']
    if known_initial:
        smt += ''.join('(assert ' + item['value_clause'] + ')\n' for item in known_initial)
        if solve(smt, solver)['result'] != 'SAT':
            return unknown('POINTER_VALUE_MODEL_INCONSISTENT', smtlib=smt)
    # 分层加入已证明初始化的读值关系，允许多级指针；不联立假设一个循环恰好初始化了自己。
    while pending:
        proved = []
        for obligation in pending:
            checked = solve(smt + '(assert (not ' + obligation['condition'] + '))\n', solver)
            if checked['result'] == 'UNSAT':
                smt += '(assert ' + obligation['value_clause'] + ')\n'
                if solve(smt, solver)['result'] != 'SAT':
                    return unknown('HEAP_POINTER_FIELD_VALUE_MODEL_INCONSISTENT', smtlib=smt)
                proved.append(obligation)
        if not proved:
            return unknown('HEAP_POINTER_FIELD_NOT_DEFINITELY_INITIALIZED', obligations=pending, smtlib=smt)
        for obligation in proved:
            pending.remove(obligation)
    for obligation in model['heap_checks']:
        checked = solve(smt + '(assert (not ' + obligation['condition'] + '))\n', solver)
        if checked['result'] != 'UNSAT':
            return unknown(obligation['reason'], obligation=obligation, smtlib=smt)
    if any(item['allocation_family'] == 'HEAP' for item in model['objects'].values()) or any(event['kind'] == 'FREE' and event.get('allocation_family') == 'HEAP' for event in model['events']):
        # 即使堆对象经普通句柄流入 Use，也不能借“整对象生命周期”忽略越界或错误 CPU 物化。
        for event in model['events']:
            if event['kind'] != 'USE':
                continue
            target = event['target']
            offset = event.get('offset_expression', '0')
            size = event.get('memory_bytes')
            allowed = []
            for number, item in model['objects'].items():
                if item['allocation_family'] != 'HEAP':
                    allowed.append(f'(= {event["object_expression"]} {number})')
                elif type(size) is int and size > 0 and not materialized_pointer(target):
                    allowed.append(
                        f'(and (= {event["object_expression"]} {number}) '
                        f'(>= {offset} 0) (<= (+ {offset} {size}) {item["object_size"]}))'
                    )
            valid = '(or (<= ' + event['object_expression'] + ' 0) ' + ' '.join(allowed) + ')'
            checked = solve(smt + '(assert (not ' + valid + '))\n', solver)
            if checked['result'] != 'UNSAT':
                return unknown('HEAP_ACCESS_BOUNDS_NOT_PROVEN', access_site_id=event['access_site_id'], smtlib=smt)
        for event in model['events']:
            if event['kind'] != 'FREE':
                continue
            family = event.get('allocation_family', 'PERCPU')
            allowed = [str(number) for number, item in model['objects'].items() if item['allocation_family'] == family]
            valid = '(or (= ' + event['object_expression'] + ' 0) ' + ' '.join('(= ' + event['object_expression'] + ' ' + number + ')' for number in allowed) + ')'
            checked = solve(smt + '(assert (not ' + valid + '))\n', solver)
            if checked['result'] != 'UNSAT':
                return unknown('ALLOCATION_FREE_FAMILY_NOT_PROVEN', access_site_id=event['access_site_id'], smtlib=smt)
    smt += model['query']
    solved = solve(smt, solver)
    if solved['result'] == 'Unknown':
        return unknown(solved['reason'], smtlib=smt)
    witness = None
    if solved['result'] == 'SAT':
        values = _integers(solved['model'])
        def value(expression):
            """读取整数字面量或已绑定小值域符号，不执行任意表达式。"""
            return int(expression) if re.fullmatch(r'-?\d+', expression) else values.get(expression)
        timeline = []
        for event in model['events']:
            resolved = value(event.get('object_expression', '0'))
            timeline.append(dict(event_id=event['event_id'], access_site_id=event['access_site_id'],
                                 invocation_id=event['invocation_id'], kind=event['kind'],
                                 order=values.get(event['time_symbol']), object_number=resolved,
                                 object_id=model['objects'].get(resolved, {}).get('object_id'),
                                 handle_id=event.get('handle_id'), lock_id=event.get('lock_id'), domain_id=event.get('domain_id')))
            if 'storage_object_expression' in event:
                storage = value(event['storage_object_expression'])
                timeline[-1].update(
                    storage_object_number=storage,
                    storage_object_id=model['objects'].get(storage, {}).get('object_id'),
                    storage_byte_offset=value(event['storage_offset_expression']),
                )
            timeline[-1].update({key:event[key] for key in (
                'origin_access_site_id',
                'origin_function_id',
                'call_path'
            ) if key in event})
        if any(event['order'] is None or event['object_number'] is None for event in timeline):
            return unknown('LIFETIME_MODEL_VALUES_UNAVAILABLE', smtlib=smt, model=solved['model'])
        timeline.sort(key=lambda event: event['order'])
        for free, use in model['pairs']:
            target = value(free['object_expression'])
            if target and target == value(use['object_expression']) and values[free['time_symbol']] < values[use['time_symbol']]:
                witness = dict(free_event_id=free['event_id'], use_event_id=use['event_id'],
                               object_id=model['objects'][target]['object_id'], timeline=timeline)
                break
        if witness is None:
            return unknown(
                'LIFETIME_COUNTEREXAMPLE_NOT_RECOVERED',
                smtlib=smt,
                model=solved['model']
            )
    return dict(result=solved['result'], verdict='Unknown', retain_candidate=solved['result'] == 'SAT',
                scope=scenario['scope'], scenario_id=model['scenario_id'], counterexample=witness,
                allocation_epochs=list(model['objects'].values()), model=solved['model'], smtlib=smt,
                derived_cpuhp_order=model['derived_cpuhp_order'], hotplug_operations=model['hotplug_operations'],
                heap_initialization=model['heap_initialization'],normal_rcu_waits=model['normal_rcu_waits'], callback_barrier_waits=model['callback_barrier_waits'], deferred_waits=model['deferred_waits'], deferred_submissions=model['deferred_submissions'], srcu_waits=model['srcu_waits'], srcu_domains=model['srcu_domains'],
                interpretation='finite model candidate' if solved['result'] == 'SAT' else 'excluded within supplied finite entry model',
                assumptions=['only supplied finite entry invocations and ordering evidence', 'successful allocations; fresh logical epochs; no address reuse',
                             'module NULL initial pointer cells; sequentially consistent pointer loads/stores',
                             'normal initialized kernel allocator APIs, fixed positive heap sizes, explicit pointer-field initialization proved before value constraints',
                             'direct static mutex identity; balanced acquisition/release; no unlisted writers or synchronization',
                             'CPUHP ordering only for supplied successful fixed-state operations with active unchanged registrations; matching target catalog',
                             'normal RCU grace periods wait only for pre-existing modeled read sections; no implicit deferred callback/refcount inference',
                             'bounded listed callbacks for disjoint initially unqueued static or fresh heap heads; modeled frees remain in lifecycle queries; exact callback pointer and head snapshot; no requeue or cancellation inference; matching callback barriers wait only for pre-existing submissions',
                             'SRCU only for supplied initialized active domains, matching SSA tokens, balanced same-entry readers and synchronous same-domain grace periods'])


def verify_epoch_scenario(indexed, scenario, solver, cpuhp_model=None):
    """按导出版本选择路径展开或旧轨迹后端，统一保留未支持原因。"""
    selected = {(
        item.get('function_id'),
        item.get('module_id')
    ) for item in scenario.get('invocations', [])}
    if scenario.get('deferred_callbacks') or any(event['kind'] == 'function' and (
        event['function_id'],
        event['module_id']
    ) in selected and
           event.get(
               'lifetime_trace',
               {}
           ).get('model_version') == 'FINITE_LIFETIME_PATHS_V2' for event in indexed):
        from percpu.lifetime_paths import verify_paths
        return verify_paths(indexed, scenario, solver, cpuhp_model, _verify_epoch_scenario)
    return _verify_epoch_scenario(indexed, scenario, solver, cpuhp_model)


def scenarios_for_candidates(indexed, candidates, cpuhp_model=None):
    """仅为满足入口证据的静态候选生成有限场景，不补造缺失的 SRCU 域前提。"""
    """初始化一次后让 Free/Use 入口并发；不从 CPUHP 角色捏造执行顺序。"""
    by_site = {e['access_site_id']: e for e in indexed if 'access_site_id' in e and e['kind'] in
               ('lifetime_handle_bind', 'lifetime_handle_free', 'lifetime_handle_use')}
    scenarios = []
    for candidate in candidates:
        if 'handle_id' not in candidate:
            continue
        free, use = by_site[candidate['free_id']], by_site[candidate['use_id']]
        bindings = { (by_site[site]['function_id'], by_site[site]['module_id']): by_site[site]
                    for site in candidate['binding_site_ids'] }
        for binding in bindings.values():
            invocations = [dict(invocation_id=name, function_id=event['function_id'], module_id=event['module_id'],
                                evidence='static handle candidate; one supplied finite invocation')
                           for name, event in (
                               ('initialize', binding),
                               ('release', free),
                               ('reader', use)
                           )]
            scenario = dict(scope='FINITE_LIFETIME_ENTRIES_V1', analysis_run_id=free['analysis_run_id'],
                                  allocation_outcome='SUCCESS', candidate_id=candidate['candidate_id'],
                                  invocations=invocations, origin='AUTOMATIC_CANDIDATE_WITH_FINITE_INITIALIZATION_ASSUMPTION',
                                  target_pair=dict(free=dict(
                                      invocation_id='release',
                                      access_site_id=free['access_site_id']
                                  ),
                                                   use=dict(
                                                       invocation_id='reader',
                                                       access_site_id=use['access_site_id']
                                                   )),
                                  before=[dict(
                                      before='initialize',
                                      after=name,
                                      evidence='SUPPLIED_INITIALIZATION_PHASE'
                                  )
                                          for name in ('release', 'reader')])
            registrations = [e for e in indexed if e['kind'] == 'cpuhp_registration' and e['callback_role'] == 'TEARDOWN']
            frees = [e for e in registrations if e['entry_function_id'] == free['function_id']]
            readers = [e for e in registrations if e['entry_function_id'] == use['function_id']]
            if cpuhp_model and frees:
                for free_registration in frees:
                    for reader_registration in readers or [None]:
                        selected = deepcopy(scenario)
                        callbacks = [dict(
                            invocation_id='release',
                            registration_site_id=free_registration['access_site_id']
                        )]
                        if reader_registration:
                            callbacks.append(dict(
                                invocation_id='reader',
                                registration_site_id=reader_registration['access_site_id']
                            ))
                        selected['origin'] = 'CPUHP_REGISTRATION_WITH_SUPPLIED_SUCCESSFUL_OFFLINE_OPERATION'
                        selected['hotplug_operations'] = [dict(operation_id='offline', direction='OFFLINE', cpu=0,
                            after_invocations=['initialize'],
                            mode='SUCCESSFUL_SINGLE_INSTANCE_TRANSITION', registration_state='ACTIVE_UNCHANGED',
                            start_state=cpuhp_model['state_values']['CPUHP_ONLINE'], end_state=cpuhp_model['state_values']['CPUHP_OFFLINE'],
                            evidence='supplied one successful CPU offline operation; initialization and active registrations assumed', callbacks=callbacks)]
                        scenarios.append(selected)
            else:
                proof = matching_certificate(indexed, candidate, binding)
                if proof and cpuhp_model and cpuhp_model.get('removal_contract') == REMOVAL_CONTRACT:
                    scenario['registration_phase_assumption'] = PHASE
                    scenario['removal_certificate_id'] = proof['certificate_id']
                scenarios.append(scenario)
    return scenarios
