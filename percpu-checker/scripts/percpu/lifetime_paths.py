"""有界路径/直接调用展开；保留未知路径，不用支持子集证明完整安全。"""
from copy import deepcopy
from itertools import product

from percpu.identity import make_id
from percpu.cpuhp import hotplug_order, HotplugError
from percpu.scalar_values import compile_value
from percpu.cpuhp_removal import verify_removal_certificate
from percpu.srcu import active_domains
from percpu.heap_fields import stamp_allocations, storage_uses
from percpu.symbolic_heap import base_pointer, materialized_pointer
from percpu.deferred_rcu import (
    callback_arguments,
    callback_bindings,
    callback_order,
    validate_heads,
    validate_submissions,
)


class ExpansionLimit(ValueError):
    """无法完整覆盖指定有界展开时的显式缺口。"""
    pass


def _constant(node):
    """对完全已知的有限位宽表达式求值；未知引用不猜测。"""
    if not isinstance(node, dict):
        return None
    if 'constant_unsigned' in node:
        return int(node['constant_unsigned'])
    if 'constant_int' in node:
        return node['constant_int']
    if node.get('kind') == 'NULL':
        return ('pointer', 0)
    if node.get('kind') in ('ALLOCATION', 'STATIC_OBJECT', 'STACK_OBJECT'):
        return ('pointer', node.get('access_site_id', node.get('global_id')))
    if 'pointer_compare' in node:
        left, right = _constant(node['left']), _constant(node['right'])
        if left is None or right is None:
            return None
        return int((left == right) if node['pointer_compare'] == 'EQ' else (left != right))
    if 'op' not in node:
        return None
    args = [_constant(value) for value in node['args']]
    if any(value is None or isinstance(value, tuple) for value in args):
        return None
    op = node['op']
    mask = 2**node['width']-1
    if op in ('TRUNC', 'ZEXT'):
        return args[0]&mask
    if op == 'SEXT':
        source = node['args'][0]['width']
        return (args[0]-(2**source if args[0] & (1<<(source-1)) else 0))&mask
    if op == 'SELECT':
        return args[1] if args[0] else args[2]
    if op == 'ADD':
        return (args[0]+args[1])&mask
    if op == 'SUB':
        return (args[0]-args[1])&mask
    if op == 'BAND':
        return args[0]&args[1]
    if op == 'BOR':
        return args[0]|args[1]
    if op == 'BXOR':
        return args[0]^args[1]
    if op == 'EQ':
        return int(args[0] == args[1])
    if op == 'NE':
        return int(args[0] != args[1])
    if op in ('ULT', 'ULE', 'UGT', 'UGE'):
        return int({
            'ULT':args[0] < args[1],
            'ULE':args[0] <= args[1],
            'UGT':args[0] > args[1],
            'UGE':args[0] >= args[1]
        }[op])
    if op in ('SLT', 'SLE', 'SGT', 'SGE'):
        width = node['args'][0]['width']
        left, right = [value-(2**width if value&(1<<(width-1)) else 0) for value in args]
        return int({
            'SLT':left < right,
            'SLE':left <= right,
            'SGT':left > right,
            'SGE':left >= right
        }[op])
    return None


def _range_guard_excludes(steps, domains):
    """只用未知效应之前的精确 SSA 小值域证明分支不可达；超预算不裁剪。"""
    ranges = {}

    def evaluate(node, values):
        """用同一组 SSA 赋值替换全部重复引用，维持表达式内相关性。"""
        if not isinstance(node, dict):
            return node
        if 'read_access_site_id' in node:
            identity = node['read_access_site_id']
            if identity not in values or ranges[identity][0] != node.get('width'):
                return node
            return dict(constant_unsigned=str(values[identity]), width=node['width'])
        return {key:[evaluate(item, values) for item in value] if isinstance(value, list)
                else evaluate(
                    value,
                    values
                ) if isinstance(value, dict) else value for key, value in node.items()}

    for step in steps:
        if step['kind'] == 'UNKNOWN':
            break
        # !range 是 IR 的已定义值约束；SRCU token 的 {0,1} 还需要有效域契约。
        if 'scalar_range' in step and step['kind'] in ('SCALAR_READ', 'USE', 'SRCU_READ_LOCK'):
            if step['kind'] == 'SRCU_READ_LOCK' and step.get('domain_id') not in domains:
                continue
            width = step.get('scalar_width')
            low = int(step['scalar_range']['low_unsigned'])
            high = int(step['scalar_range']['high_unsigned'])
            if type(width) is int and 1 <= width <= 64 and 0 <= low < high < 2**width and high-low <= 8:
                ranges[step['access_site_id']] = (width, range(low, high))
        if step['kind'] != 'GUARD':
            continue
        # 仅枚举表达式实际引用的 SSA；无关读值不消耗组合预算。
        needed = set()
        def collect(node):
            """收集本条件实际依赖的读取，避免无关状态放大枚举空间。"""
            if isinstance(node, dict):
                if 'read_access_site_id' in node:
                    needed.add(node['read_access_site_id'])
                for value in node.values():
                    collect(value)
            elif isinstance(node, list):
                for value in node:
                    collect(value)
        collect(step.get('expression'))
        if not needed or not needed <= ranges.keys():
            continue
        keys = sorted(needed)
        count = 1
        for key in keys:
            count *= len(ranges[key][1])
        if count > 64:
            continue
        outcomes = [_constant(evaluate(step['expression'], dict(zip(keys, values))))
                  for values in product(*(ranges[key][1] for key in keys))]
        if outcomes and all(value is not None and not isinstance(
            value,
            tuple
        ) and bool(value) != step['required'] for value in outcomes):
            return True
    return False


class TraceExpander:
    """按调用实例展开路径，并隔离返回绑定、事件位置和分配 epoch。"""
    def __init__(self, indexed, run):
        """收集当前分析批次定义，保留重复定义以拒绝歧义绑定。"""
        self.functions = {}
        self.by_id = {}
        for event in indexed:
            if event['kind'] == 'function' and event['analysis_run_id'] == run:
                key = event['function_id'], event['module_id']
                self.functions.setdefault(key, []).append(event)
                self.by_id.setdefault(event['function_id'], []).append(event)
        self.limit = 128

    def expand(self, key, arguments=None, call_path=(), stack=(), budget=None):
        """完整展开预算内无环直接调用；超预算在调用边界留下 Unknown。"""
        budget = self.limit if budget is None else budget
        if len(call_path) > 8 or key in stack:
            return [dict(
                steps=[dict(kind='UNKNOWN', reason='LIFETIME_RECURSION_OR_DEPTH_LIMIT')],
                selections=[]
            )]
        definitions = self.functions.get(key, [])
        if len(definitions) != 1:
            return [dict(
                steps=[dict(kind='UNKNOWN', reason='FUNCTION_DEFINITION_UNAVAILABLE_OR_AMBIGUOUS')],
                selections=[]
            )]
        function = definitions[0]
        trace = function.get('lifetime_trace', {})
        summary = function.get('lifetime_scalar_summary', {})
        def summarized():
            """为当前调用实例的标量摘要建立独立站点身份。"""
            origin = make_id('LIFETIME_SCALAR_SUMMARY_SITE', key)
            site = make_id(
                'LIFETIME_CALL_INSTANCE_SITE',
                key,
                call_path,
                origin
            ) if call_path else origin
            step = dict(kind='BOUNDARY', boundary='SCALAR_EFFECT_SUMMARY', access_site_id=site,
                      origin_function_id=key[0], call_path=list(call_path), summary_proof=summary)
            returned = None
            kind = 'VOID'
            if 'return_width' in summary:
                kind = 'SCALAR'
                width = summary['return_width']
                if 'constant_unsigned' in summary:
                    returned = dict(constant_unsigned=summary['constant_unsigned'], width=width)
                else:
                    step.update(
                        kind='SCALAR_READ',
                        scalar_width=width,
                        scalar_origin='PROVEN_STATIC_SCALAR_SUMMARY'
                    )
                    returned = dict(read_access_site_id=site, width=width)
            prepared = dict(
                status='SUPPORTED',
                model_version='FINITE_LIFETIME_V1',
                steps=[step],
                return_kind=kind,
                return_value=returned
            )
            if returned and _constant(returned) == 0:
                prepared['return_integer'] = 0
            return [dict(trace=prepared, steps=[step], return_kind=kind, return_value=returned, selections=[dict(function_id=key[0],
                module_id=key[1], function=function['function'], path_id='STATIC_SCALAR_EFFECT_SUMMARY', call_path=list(call_path))], blockers=[], excluded=False)]
        has_summary = summary.get('status') == 'PROVEN_STATIC_SCALAR_EFFECTS' and summary.get('model_version') == 'STATIC_SCALAR_EFFECTS_V1'
        if trace.get('status') == 'SUPPORTED' and trace.get('model_version') == 'FINITE_LIFETIME_V1':
            paths = [dict(trace, path_id='single')]
        elif trace.get('model_version') == 'FINITE_LIFETIME_PATHS_V2' and trace.get('status') == 'PATHS':
            paths = trace['paths']
            if has_summary and any(step['kind'] == 'UNKNOWN' for path in paths for step in path['steps']):
                return summarized()
        else:
            if has_summary:
                return summarized()
            return [dict(
                steps=[dict(
                    kind='UNKNOWN',
                    reason=trace.get('reason', 'NOT_EXPORTED'),
                    function=function['function']
                )],
                selections=[]
            )]
        if len(paths) > budget:
            if has_summary:
                return summarized()
            return [dict(
                steps=[dict(
                    kind='UNKNOWN',
                    reason='LIFETIME_CALLEE_BRANCH_BUDGET',
                    function=function['function']
                )],
                selections=[]
            )]
        path_budget = max(1, budget//len(paths))
        def scoped(site):
            """将静态站点限定到当前调用帧，防止同名 SSA 跨帧混用。"""
            return make_id(
                'LIFETIME_CALL_INSTANCE_SITE',
                key,
                call_path,
                site
            ) if call_path else site
        def bind(node, state, pointer=False):
            """把实参、返回和局部对象映射到当前调用实例，未支持载荷显式标记未知。"""
            if node is None:
                return dict(kind='UNKNOWN', reason='ARGUMENT_OR_RETURN_VALUE_UNSUPPORTED')
            if not isinstance(node, dict):
                return node
            kind = node.get('kind')
            index = node.get('parameter_index')
            if index is not None:
                if arguments is None:
                    return deepcopy(node) if not pointer else dict(
                        kind='UNKNOWN',
                        reason='ROOT_POINTER_ARGUMENT_UNBOUND'
                    )
                if index >= len(arguments) or arguments[index]['value'] is None:
                    return dict(kind='UNKNOWN', reason='CALL_ARGUMENT_UNBOUND')
                expected = 'POINTER' if pointer else 'SCALAR'
                if arguments[index]['type'] != expected:
                    return dict(kind='UNKNOWN', reason='CALL_ARGUMENT_TYPE_MISMATCH')
                result = deepcopy(arguments[index]['value'])
                if not pointer and result.get('width') != node.get('width'):
                    return dict(kind='UNKNOWN', reason='CALL_ARGUMENT_WIDTH_MISMATCH')
                if pointer:
                    result['byte_offset'] = result.get('byte_offset', 0)+node.get('byte_offset', 0)
                    result['materialized'] = result.get(
                        'materialized',
                        False
                    ) or node.get('materialized', False)
                return result
            if kind in ('CALL_RESULT', 'SLOT_LOAD'):
                result = deepcopy(state['pointer_aliases'].get(
                    node['access_site_id'],
                    dict(kind='UNKNOWN', reason='CALL_POINTER_RETURN_UNAVAILABLE')
                ))
                result['byte_offset'] = result.get('byte_offset', 0)+node.get('byte_offset', 0)
                result['materialized'] = result.get(
                    'materialized',
                    False
                ) or node.get('materialized', False)
                return result
            if 'read_access_site_id' in node:
                site = node['read_access_site_id']
                if site in state['scalar_aliases']:
                    value = state['scalar_aliases'][site]
                    if value.get('width') != node['width']:
                        return dict(kind='UNKNOWN', reason='CALL_RETURN_WIDTH_MISMATCH')
                    return deepcopy(value)
                return dict(node, read_access_site_id=scoped(site))
            result = {}
            for name, value in node.items():
                if isinstance(value, list):
                    result[name] = [bind(item, state) for item in value]
                elif isinstance(value, dict):
                    result[name] = bind(
                        value,
                        state,
                        pointer=(name in ('left', 'right') and ('pointer_compare' in node or node.get('kind') == 'POINTER_SELECT'))
                    )
                else:
                    result[name] = value
            if pointer and 'access_site_id' in result:
                result['access_site_id'] = scoped(result['access_site_id'])
            return result
        results = []
        for path in paths:
            call_count = sum(step['kind'] == 'CALL' for step in path['steps'])
            call_step_budget = max(1, (512-len(path['steps']))//max(1, call_count))
            states = [dict(steps=[], pointer_aliases={}, scalar_aliases={}, selections=[dict(function_id=key[0], module_id=key[1],
                function=function['function'], path_id=path['path_id'], call_path=list(call_path))])]
            for original in path['steps']:
                following = []
                for state in states:
                    step = deepcopy(original)
                    origin = step.get(
                        'access_site_id',
                        make_id('LIFETIME_DIAGNOSTIC', key, path['path_id'], len(state['steps']))
                    )
                    step.update(access_site_id=scoped(origin), origin_access_site_id=origin, origin_function_id=key[0],
                                origin_module_id=key[1], call_path=list(call_path))
                    for name in ('target', 'value'):
                        if name in step:
                            step[name] = bind(step[name], state, pointer=True)
                    if 'expression' in step:
                        step['expression'] = bind(step['expression'], state)
                    if step['kind'] in ('SLOT_LOAD', 'SLOT_STORE'):
                        target = step['target']
                        offset = target.get('byte_offset', 0)
                        loading = step['kind'] == 'SLOT_LOAD'
                        heap = target.get('kind') in ('HANDLE_LOAD', 'POINTER_SELECT') or target.get('kind') == 'ALLOCATION' and target.get('allocation_family') == 'HEAP'
                        if heap:
                            valid = not materialized_pointer(target)
                            if target.get('kind') == 'ALLOCATION':
                                valid = valid and offset >= 0 and offset % 8 == 0 and offset + 8 <= target.get('object_size', 0)
                            if valid:
                                step['kind'] = 'HEAP_SLOT_LOAD' if loading else 'HEAP_SLOT_STORE'
                            else:
                                step.update(kind='UNKNOWN', reason='HEAP_POINTER_FIELD_OFFSET_OR_BOUNDS_UNSUPPORTED')
                        else:
                            slots = [
                                slot
                                for slot in target.get('pointer_slots', [])
                                if slot['byte_offset'] == offset and slot['width_bytes'] == 8
                            ]
                            if target.get('kind') != 'STATIC_OBJECT' or target.get('materialized') or len(slots) != 1:
                                step.update(kind='UNKNOWN', reason='LIFETIME_STATIC_POINTER_SLOT_NOT_EXACT_OR_NULL_INITIALIZED')
                            else:
                                step.update(
                                    kind='HANDLE_LOAD' if loading else 'HANDLE_STORE',
                                    initial_state='NULL',
                                    handle_id=target.get('handle_id') if offset == 0 and target.get('handle_id') else make_id(
                                        'LIFETIME_STATIC_SLOT', target['global_id'], offset, 8,
                                    ),
                                    slot_global_id=target['global_id'],
                                    slot_byte_offset=offset,
                                    slot_width_bytes=8,
                                )
                        if loading and step['kind'] != 'UNKNOWN':
                            state['pointer_aliases'][origin] = dict(
                                kind='HANDLE_LOAD', access_site_id=step['access_site_id'],
                            )

                    if step['kind'] == 'SCALAR_WRITE' and step.get(
                        'target',
                        {}
                    ).get('kind') == 'STATIC_OBJECT':
                        target = step['target']
                        offset = target.get('byte_offset', 0)
                        size = step.get('memory_bytes')
                        if any(size is None or offset < slot['byte_offset']+slot['width_bytes'] and slot['byte_offset'] < offset+size
                               for slot in target.get('pointer_slots', [])):
                            step.update(
                                kind='UNKNOWN',
                                reason='LIFETIME_POINTER_SLOT_PARTIAL_OR_NONPOINTER_WRITE'
                            )
                    if step['kind'] == 'CALL':
                        callees = self.by_id.get(step['callee_id'], [])
                        if len(callees) != 1:
                            step.update(
                                kind='UNKNOWN',
                                reason='LIFETIME_CALLEE_DEFINITION_MISSING' if not callees else 'LIFETIME_CALLEE_DEFINITION_AMBIGUOUS'
                            )
                            state['steps'].append(step)
                            following.append(state)
                            continue
                        callee = callees[0]
                        args = [dict(
                            type=arg['type'],
                            value=bind(arg['value'], state, pointer=arg['type'] == 'POINTER')
                        ) for arg in step['arguments']]
                        try:
                            variants = self.expand(
                                (callee['function_id'], callee['module_id']),
                                args,
                                call_path+(origin,),
                                stack+(key,),
                                max(1, path_budget//len(states))
                            )
                        except ExpansionLimit as error:
                            variants = [dict(
                                steps=[dict(
                                    kind='UNKNOWN',
                                    reason=str(error),
                                    function=callee['function']
                                )],
                                selections=[]
                            )]
                        if len(states)*len(variants) > path_budget:
                            variants = [dict(
                                steps=[dict(
                                    kind='UNKNOWN',
                                    reason='LIFETIME_CALLEE_VARIANT_BUDGET',
                                    function=callee['function']
                                )],
                                selections=[]
                            )]
                        for variant in variants:
                            if len(variant['steps'])+1 > call_step_budget:
                                variant = dict(
                                    steps=[dict(
                                        kind='UNKNOWN',
                                        reason='LIFETIME_CALLEE_STEP_BUDGET',
                                        function=callee['function']
                                    )],
                                    selections=[]
                                )
                            expanded = deepcopy(state)
                            expanded['steps'].append(dict(
                                step,
                                kind='BOUNDARY',
                                boundary='CALL_ENTER'
                            ))
                            for nested in deepcopy(variant['steps']):
                                if nested['kind'] == 'UNKNOWN' and not nested.get('access_site_id'):
                                    nested.update(
                                        callee=callee['function'],
                                        caller_access_site_id=step['access_site_id'],
                                        call_path=list(call_path+(origin,))
                                    )
                                expanded['steps'].append(nested)
                            expanded['steps'].append(dict(
                                step,
                                kind='BOUNDARY',
                                boundary='CALL_EXIT',
                                access_site_id=make_id('LIFETIME_CALL_EXIT', step['access_site_id'])
                            ))
                            expanded['selections'].extend(variant['selections'])
                            if step.get('returns_pointer'):
                                expanded['pointer_aliases'][origin] = variant.get('return_value') if variant.get('return_kind') == 'POINTER' and variant.get('return_value') is not None else dict(
                                    kind='UNKNOWN',
                                    reason='CALL_POINTER_RETURN_UNAVAILABLE'
                                )
                            elif 'scalar_width' in step:
                                expanded['scalar_aliases'][origin] = variant.get('return_value') if variant.get('return_kind') == 'SCALAR' and variant.get('return_value') is not None else dict(
                                    kind='UNKNOWN',
                                    reason='CALL_SCALAR_RETURN_UNAVAILABLE'
                                )
                            following.append(expanded)
                    else:
                        if step['kind'] == 'GUARD' and 'pointer_compare' in step.get(
                            'expression',
                            {}
                        ):
                            if any(not base_pointer(step['expression'][name]) for name in ('left', 'right')):
                                step.update(
                                    kind='UNKNOWN',
                                    reason='LIFETIME_POINTER_GUARD_OFFSET_OR_INSTANCE_NOT_MODELED'
                                )
                        if step['kind'] in ('FREE', 'HANDLE_STORE', 'HEAP_SLOT_STORE'):
                            target = step['target' if step['kind'] == 'FREE' else 'value']
                            if not base_pointer(target) or (step['kind'] == 'FREE' and target.get('kind') in ('STATIC_OBJECT', 'STACK_OBJECT')):
                                step.update(kind='UNKNOWN', reason='LIFETIME_BOUND_TARGET_NOT_BASE')
                        for name in ('target', 'value', 'expression'):
                            if isinstance(
                                step.get(name),
                                dict
                            ) and step[name].get('kind') == 'UNKNOWN':
                                step.update(kind='UNKNOWN', reason=step[name]['reason'])
                        state['steps'].append(step)
                        following.append(state)
                    if len(following) > self.limit:
                        raise ExpansionLimit('LIFETIME_CALL_PATH_PRODUCT_LIMIT')
                states = following
                if any(len(state['steps']) > 512 for state in states):
                    raise ExpansionLimit('LIFETIME_EXPANDED_STEP_LIMIT')
            for state in states:
                returned = bind(
                    path.get('return_value'),
                    state,
                    pointer=path.get('return_kind') == 'POINTER'
                ) if path.get('return_value') is not None else None
                trace = dict(status='SUPPORTED', model_version='FINITE_LIFETIME_V1', steps=state['steps'],
                           return_kind=path.get('return_kind', 'VOID'), return_value=returned)
                if 'return_integer' in path:
                    trace['return_integer'] = path['return_integer']
                elif returned and _constant(returned) == 0:
                    trace['return_integer'] = 0
                if not trace['steps']:
                    trace['steps'] = [dict(kind='BOUNDARY', boundary='EMPTY_ENTRY', access_site_id=scoped(make_id(
                        'LIFETIME_EMPTY_ENTRY',
                        key
                    )),
                                        origin_function_id=key[0], call_path=list(call_path))]
                excluded = any(step['kind'] == 'GUARD' and _constant(step.get('expression')) is not None and
                             bool(_constant(step['expression'])) != step['required'] for step in trace['steps'])
                blockers = [{name:step[name] for name in (
                    'reason',
                    'callee',
                    'function',
                    'file',
                    'directory',
                    'line',
                    'access_site_id',
                    'caller_access_site_id',
                    'origin_access_site_id',
                    'origin_function_id',
                    'call_path'
                ) if name in step}
                          for step in trace['steps'] if step['kind'] == 'UNKNOWN']
                results.append(dict(trace=trace, steps=trace['steps'], return_kind=trace['return_kind'], return_value=returned,
                                    selections=state['selections'], blockers=blockers, excluded=excluded))
                if len(results) > self.limit:
                    raise ExpansionLimit('LIFETIME_FUNCTION_PATH_LIMIT')
        return results


def verify_paths(indexed, scenario, solver, catalog, concrete):
    """逐个复核有限路径组合；只在全部组合被排除时报告 UNSAT。"""
    def unknown(reason, **extra):
        """统一报告不完整的路径或调用效果，不把部分路径排除扩大为整体安全。"""
        return dict(
            result='Unknown',
            reason=reason,
            verdict='Unknown',
            retain_candidate=True,
            **extra
        )
    expander = TraceExpander(indexed, scenario.get('analysis_run_id'))
    try:
        if scenario.get('scope') != 'FINITE_LIFETIME_ENTRIES_V1' or scenario.get('allocation_outcome') != 'SUCCESS':
            raise ExpansionLimit('FINITE_SCOPE_AND_SUCCESS_ASSUMPTION_REQUIRED')
        domains = active_domains(scenario)
        bindings = callback_bindings(scenario)
        invocations = scenario.get('invocations', [])
        if not 1 <= len(invocations) <= 16:
            raise ExpansionLimit('INVOCATION_LIMIT_OR_EMPTY_SCENARIO')
        ids = [item['invocation_id'] for item in invocations]
        if len(set(ids)) != len(ids) or any(not isinstance(
            value,
            str
        ) or not value for value in ids) or any(not item.get('evidence') for item in invocations):
            raise ExpansionLimit('INVOCATION_ID_OR_EVIDENCE_INVALID')
        derived, operations = hotplug_order(indexed, scenario, catalog, defer_returns=True)
        def check_order(edges):
            """检查有限偏序是否可拓扑排序，环形约束不能作为有效执行证据。"""
            graph = {}
            degree = {}
            for left, right in edges:
                graph.setdefault(left, set())
                graph.setdefault(right, set())
                degree.setdefault(left, 0)
                degree.setdefault(right, 0)
                if right not in graph[left]:
                    graph[left].add(right)
                    degree[right] += 1
            pending = [key for key, value in degree.items() if value == 0]
            visited = 0
            while pending:
                key = pending.pop()
                visited += 1
                for child in graph[key]:
                    degree[child] -= 1
                    if not degree[child]:
                        pending.append(child)
            if visited != len(degree):
                raise ExpansionLimit('BASE_LIFECYCLE_ORDER_INCONSISTENT_OR_UNKNOWN')
        order = []
        for edge in scenario.get('before', [])+derived:
            if edge['before'] not in ids or edge['after'] not in ids or not edge.get('evidence'):
                raise ExpansionLimit('ENTRY_ORDER_EVIDENCE_INVALID')
            order.append((edge['before'], edge['after']))
        for operation in operations:
            order.extend((
                left,
                callback['invocation_id']
            ) for left in operation['after_invocations'] for callback in operation['callbacks'])
        check_order(order)
        event_order = []
        for edge in scenario.get('event_before', []):
            keys = []
            for name in ('before', 'after'):
                value = edge[name]
                if value['invocation_id'] not in ids or not isinstance(
                    value['access_site_id'],
                    str
                ) or not value['access_site_id'] or not edge.get('evidence'):
                    raise ExpansionLimit('ENTRY_EVENT_ORDER_EVIDENCE_INVALID')
                keys.append((value['invocation_id'], value['access_site_id']))
            event_order.append(tuple(keys))
        check_order(event_order)
        certificate = verify_removal_certificate(indexed, scenario, catalog)
        if certificate is not None:
            return certificate
        callback_cpus = {callback['invocation_id']:operation['cpu'] for operation in operations for callback in operation['callbacks']}
        choices = []
        budgets = []
        for invocation in scenario['invocations']:
            definitions = expander.functions.get(
                (invocation['function_id'], invocation['module_id']),
                []
            )
            trace = definitions[0].get('lifetime_trace', {}) if len(definitions) == 1 else {}
            budgets.append(max(1, len(trace.get('paths', []))))
        count = 1
        for amount in budgets:
            count *= amount
        if count > 128:
            raise ExpansionLimit('LIFETIME_SCENARIO_PATH_PRODUCT_LIMIT')
        changed = True
        while changed:
            changed = False
            for index in range(len(budgets)):
                if count*2 <= 128:
                    budgets[index] *= 2
                    count *= 2
                    changed = True
        budget_by_id = {
            invocation['invocation_id']:budget for invocation,
            budget in zip(scenario['invocations'], budgets)
        }
        choices_by_id = {}
        # 这只是参数绑定的计算顺序，不给提交函数返回与回调执行添加时序边。
        ordered = callback_order(scenario['invocations'], bindings)
        signatures = []
        for invocation in ordered:
            budget = budget_by_id[invocation['invocation_id']]
            args = None
            if invocation.get('integer_arguments'):
                indexes = [int(key) for key in invocation['integer_arguments']]
                if min(indexes) < 0 or max(indexes) > 255:
                    raise ExpansionLimit('INTEGER_ARGUMENT_INVALID')
                maximum = max(indexes)
                args = [dict(type='SCALAR', value=None) for _ in range(maximum+1)]
                for key, value in invocation['integer_arguments'].items():
                    if int(key) < 0 or int(key) > 255 or set(value) != {
                        'constant_unsigned',
                        'width'
                    }:
                        raise ExpansionLimit('INTEGER_ARGUMENT_INVALID')
                    compile_value(value, value['width'], 'root', {})
                    args[int(key)] = dict(type='SCALAR', value=value)
            if invocation['invocation_id'] in callback_cpus:
                cpu = dict(
                    constant_unsigned=str(callback_cpus[invocation['invocation_id']]),
                    width=32
                )
                if args and args[0]['value'] not in (None, cpu):
                    raise ExpansionLimit('CPUHP_CALLBACK_ARGUMENT_CONFLICT')
                args = args or [dict(type='SCALAR', value=None)]
                args[0] = dict(type='SCALAR', value=cpu)
            binding = bindings.get(invocation['invocation_id'])
            if binding:
                args, signature = callback_arguments(binding, choices_by_id, invocation, expander)
                signatures.append(signature)
            variants = expander.expand(
                (invocation['function_id'], invocation['module_id']),
                args,
                budget=budget
            )
            stamp_allocations(variants, invocation['invocation_id'])
            if binding:
                for variant in variants:
                    boundary = dict(kind='DEFERRED_CALLBACK_BEGIN', access_site_id=make_id(
                        'DEFERRED_CALLBACK_BEGIN',
                        invocation['invocation_id']
                    ),
                        enqueue_invocation_id=binding['enqueue_invocation_id'], enqueue_access_site_id=signature['access_site_id'],
                        flavor=signature['flavor'], domain_id=signature['domain_id'])
                    if 'trace' in variant:
                        variant['steps'].insert(0, boundary)
                        ending = dict(
                            boundary,
                            kind='DEFERRED_CALLBACK_END',
                            access_site_id=make_id(
                                'DEFERRED_CALLBACK_END',
                                invocation['invocation_id']
                            )
                        )
                        variant['steps'].append(ending)
            choices_by_id[invocation['invocation_id']] = variants
        validate_heads(signatures)
        choices = [choices_by_id[item['invocation_id']] for item in scenario['invocations']]
        count = 1
        for variants in choices:
            count *= len(variants)
            if count > 128:
                raise ExpansionLimit('LIFETIME_SCENARIO_PATH_PRODUCT_LIMIT')
    except (KeyError, TypeError, ValueError) as error:
        return unknown(str(error))
    records = []
    for selection in product(*choices):
        selected = {
            invocation['invocation_id']:variant.get('trace') for invocation,
            variant in zip(scenario['invocations'], selection)
        }
        excluded = any(variant.get('excluded') or _range_guard_excludes(
            variant.get('steps', []),
            domains
        ) for variant in selection)
        blockers = [item for variant in selection for item in variant.get('blockers', [])]
        # 整个函数不可枚举时的原始缺口也计入覆盖，不能丢掉该入口。
        for variant in selection:
            if 'trace' not in variant:
                blockers.extend(dict(
                    reason=step.get('reason', 'NOT_EXPORTED'),
                    function=step.get('function')
                ) for step in variant['steps'])
        missing_target = False
        if scenario.get('target_pair') and all(variant.get('trace') is not None for variant in selection):
            # 字段解引用也是容器访问，目标可能是后端生成的合成 USE。
            missing_target = any(not any(step.get('access_site_id') == target['access_site_id'] for step in storage_uses(selected[target['invocation_id']]['steps']))
                               for target in scenario['target_pair'].values())
        if excluded:
            result = dict(
                result='UNSAT',
                reason='PROVEN_PATH_GUARD_FALSE',
                verdict='Unknown',
                retain_candidate=False
            )
        elif blockers:
            # 不完整调用展开可能隐藏目标事件；缺失不能作为未执行的证明。
            result = unknown('LIFETIME_PATH_HAS_UNMODELED_EFFECTS', blockers=blockers)
        elif missing_target:
            result = dict(
                result='UNSAT',
                reason='TARGET_PAIR_NOT_EXECUTED_ON_PATH',
                verdict='Unknown',
                retain_candidate=False
            )
        else:
            expected = {
                (item['enqueue_invocation_id'], item['enqueue_access_site_id'])
                for item in bindings.values()
            }
            observed = {
                (label, step['access_site_id'])
                for label, trace in selected.items()
                for step in trace['steps']
                if step['kind'] == 'DEFERRED_ENQUEUE'
            }
            if expected - observed:
                # 所给回调必须来自所绑定提交；未执行提交的完整路径不能同时执行该回调。
                result = dict(result='UNSAT', verdict='Unknown', retain_candidate=False, reason='BOUND_CALLBACK_SOURCE_NOT_EXECUTED')
                records.append(dict(
                    selections=[item for variant in selection for item in variant['selections']],
                    validation=result,
                ))
                continue
            try:
                validate_submissions(selected, bindings)
            except ValueError as error:
                result = unknown(str(error))
                records.append(dict(
                    selections=[item for variant in selection for item in variant['selections']],
                    validation=result,
                ))
                continue
            kinds = {step['kind'] for trace in selected.values() for step in trace['steps']}
            memory_use = bool(kinds & {'USE', 'HEAP_SLOT_LOAD', 'HEAP_SLOT_STORE', 'DEFERRED_ENQUEUE'})
            if 'FREE' not in kinds or not memory_use:
                result = dict(
                    result='UNSAT',
                    reason='NO_FREE_USE_PAIR_ON_PATH',
                    verdict='Unknown',
                    retain_candidate=False
                )
            else:
                result = concrete(indexed, scenario, solver, catalog, selected)
        records.append(dict(
            selections=[item for variant in selection for item in variant['selections']],
            validation=result
        ))
    statuses = [record['validation']['result'] for record in records]
    status = 'SAT' if 'SAT' in statuses else 'UNSAT' if statuses and all(value == 'UNSAT' for value in statuses) else 'Unknown'
    witness = next(
        (record['validation'] for record in records if record['validation']['result'] == 'SAT'),
        {}
    )
    reasons = {}
    for record in records:
        result = record['validation']
        for item in result.get(
            'blockers',
            []
        ) or ([dict(reason=result.get(
            'reason',
            'UNKNOWN'
        ))] if result['result'] == 'Unknown' else []):
            reason = item['reason']
            reasons[reason] = reasons.get(reason, 0)+1
    return dict(result=status, verdict='Unknown', retain_candidate=status != 'UNSAT',
                scope=scenario.get('scope'), path_summary=dict(
                    paths=len(records),
                    sat=statuses.count('SAT'),
                    unsat=statuses.count('UNSAT'),
                    unknown=statuses.count('Unknown')
                ),
                invocation_path_budgets=dict(zip(
                    (item['invocation_id'] for item in scenario['invocations']),
                    budgets
                )),
                blocking_reasons=reasons, path_results=records, counterexample=witness.get('counterexample'),
                assumptions=['bounded acyclic paths and direct uniquely defined calls only',
                             'scalar memory/pure-intrinsic reads use independent defined bit-vectors (overapproximation)',
                             'successful allocation epochs and supplied entry/ordering assumptions',
                             'unknown effect paths prevent an all-path exclusion'],
                reason='FINITE_LIFETIME_PATH_REVIEW', interpretation='candidate on a supported expanded path' if status == 'SAT' else
                'excluded within all bounded expanded paths' if status == 'UNSAT' else 'unmodeled paths retained')
