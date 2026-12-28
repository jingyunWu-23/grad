"""固定 x86-64 目标的计数更新与 BH helper 审计；局部效果不产生协议安全结论。"""
from collections import deque
import re

from percpu.ack_source_audit import ControlGraph, sites
from percpu.caller_conditions import CallerConditions
from percpu.network_lifecycle import source_function
from percpu.replay import digest_file
from percpu.scalar_values import compile_value
from percpu.predicates import PredicateError

CONTROL = dict(kind='LOCAL_SSA', operand='@__preempt_count')
FLAGS = '~{dirflag},~{fpsr},~{flags}'
FORMS = {
    f'asm "incl %gs:$0", "=*m,*m,{FLAGS}"': ('ADD', [0, 1], 1),
    f'asm "addl $1, %gs:$0", "=*m,ri,*m,{FLAGS}"': ('ADD', [0, 2], None),
    f'asm "subl $1, %gs:$0", "=*m,ri,*m,{FLAGS}"': ('SUB', [0, 2], None),
    f'asm "decl %gs:$0", "=*m,*m,{FLAGS}"': ('SUB', [0, 1], 1),
    f'asm sideeffect "decl %gs:$0", "=*m,={{@cce}},*m,~{{memory}},{FLAGS}"': ('SUB', [0, 1], 1),
}
TARGET_FUNCTIONS = ('__netif_receive_skb_core', 'napi_threaded_poll_loop', '__local_bh_enable_ip')
REQUIRED_GAPS = ['INITIAL_STATE_NOT_PROVEN', 'TASK_IRQ_BALANCE_NOT_PROVEN',
                 'CPU_INSTANCE_CONTINUITY_NOT_PROVEN', 'MASK_CARRY_BOUNDS_NOT_PROVEN']


def position(step):
    """块和指令号只在所属函数与模块内有意义。"""
    return step['block_index'], step['instruction_index']


def unknown(reason, **extra):
    """语义或预算缺口始终保留候选，不以审计成功代替安全证明。"""
    return dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=reason, **extra)


def decode_update(call):
    """按完整 GS i32 模板及绑定位数解析加减；动态操作数必须是受限定宽 AST。"""
    template = call.get('target', {}).get('operand')
    if template not in FORMS:
        raise ValueError('COUNTER_TEMPLATE_UNSUPPORTED')
    operation, indices, fixed = FORMS[template]
    if call.get('kind') != 'CALL':
        raise ValueError('COUNTER_CALL_REQUIRED')
    pointers = call.get('pointer_arguments', [])
    if [item.get('index') for item in pointers] != indices:
        raise ValueError('COUNTER_OPERAND_TIES_INVALID')
    for item in pointers:
        address = item.get('raw_address', {})
        if item.get('value') != CONTROL or address.get('base') != CONTROL or type(address.get('byte_offset')) is not int or address['byte_offset'] != 0:
            raise ValueError('COUNTER_ADDRESS_MISMATCH')
    scalars = call.get('scalar_arguments', [])
    if fixed is None:
        if len(scalars) != 1 or scalars[0].get('parameter_index') != 1 or type(scalars[0].get('width')) is not int or scalars[0]['width'] != 32:
            raise ValueError('COUNTER_I32_OPERAND_REQUIRED')
        operand = scalars[0].get('expression')
        try:
            compile_value(operand, 32, call.get('function_id', 'counter'), {})
        except (PredicateError, TypeError) as error:
            raise ValueError('COUNTER_OPERAND_UNSUPPORTED') from error
    else:
        if scalars:
            raise ValueError('COUNTER_UNEXPECTED_SCALAR')
        operand = dict(constant_unsigned=str(fixed), width=32)
    zero = '{@cce}' in template
    if (zero and call.get('integer_result_width') != 8) or (not zero and ('integer_result_width' in call or 'result' in call)):
        raise ValueError('COUNTER_RESULT_WIDTH_MISMATCH')
    result = dict(operation=operation, operand=operand, width=32,
                  arithmetic='MODULO_2_32', cpu_selector='CURRENT_AT_INSTRUCTION',
                  zero_flag='POST_EQUALS_ZERO' if zero else None,
                  protocol_invariant_proven=False, cross_cpu_atomicity_proven=False)
    if set(operand) == {'constant_unsigned', 'width'}:
        value = int(operand['constant_unsigned'])
        result['delta_unsigned'] = (value if operation == 'ADD' else -value) % 2**32
    return result


def prefix_frontier(function, start, endpoints, budget=4096):
    """有限位置图在首端点停止，分别记录出口、循环和调用义务；不推断实际终止。"""
    if type(budget) is not int or budget < 1:
        raise ValueError('COUNTER_BUDGET_INVALID')
    graph = ControlGraph(function)
    nodes = {position(step): step for step in sites(function)}
    if len(nodes) != sum(len(block['steps']) for block in graph.blocks.values()):
        raise ValueError('COUNTER_DUPLICATE_POSITION')
    begin = position(start)
    if begin not in nodes or nodes[begin] != start or not set(endpoints) <= nodes.keys():
        raise ValueError('COUNTER_SITE_NOT_BOUND')
    if begin[0] not in graph.reachable:
        raise ValueError('COUNTER_START_UNREACHABLE')
    edges = {}
    for number, block in graph.blocks.items():
        for index, step in enumerate(block['steps']):
            point = number, step['instruction_index']
            edges[point] = ([(number, block['steps'][index + 1]['instruction_index'])]
                            if index + 1 < len(block['steps']) else
                            [(child, graph.blocks[child]['steps'][0]['instruction_index']) for child in graph.edges[number]])
    pending = list(edges[begin])
    visited = set()
    endings = set()
    exits = []
    while pending:
        point = pending.pop()
        if point in visited:
            continue
        visited.add(point)
        if len(visited) > budget:
            raise ValueError('COUNTER_PATH_BUDGET')
        if point in endpoints:
            endings.add(point)
            continue
        if not edges[point]:
            exits.append(nodes[point])
        pending.extend(edges[point])
    interior = visited - endings
    degree = dict.fromkeys(interior, 0)
    for point in interior:
        for child in edges[point]:
            if child in interior:
                degree[child] += 1
    ready = deque(point for point, count in degree.items() if count == 0)
    removed = set()
    while ready:
        point = ready.popleft()
        removed.add(point)
        for child in edges[point]:
            if child in degree:
                degree[child] -= 1
                if degree[child] == 0:
                    ready.append(child)
    return dict(start=start, necessary_guards=graph.guards(begin[0]),
                endpoint_sites=[dict(site=nodes[point], necessary_guards=graph.guards(point[0])) for point in sorted(endings)],
                normal_exits_before_endpoint=exits, cycle_before_endpoint=bool(interior - removed),
                visited_positions=len(visited), position_budget=budget,
                call_effect_obligations=[nodes[point] for point in sorted(interior) if nodes[point]['kind'] == 'CALL'],
                normal_cfg_only=True, full_path_balance_proven=False,
                cpu_instance_continuity_proven=False)


def call_argument(call, index):
    """仅返回唯一明确的标量实参表达式，诊断表达式不等于可验证表达式。"""
    values = [item for item in call.get('scalar_arguments', []) if item.get('parameter_index') == index]
    return values[0].get('expression') if len(values) == 1 else None


def specialize_operand(node, parameters, budget=256):
    """在显式 helper 实参下计算定宽常量；读取、分支选择与无界表达式仍拒绝。"""
    remaining = [budget]

    def evaluate(value):
        """只解释无符号模算术，不把表达式求值扩展成真实调用实例关系。"""
        remaining[0] -= 1
        if remaining[0] < 0 or not isinstance(value, dict) or value.get('width') != 32:
            raise ValueError('COUNTER_SPECIALIZATION_UNSUPPORTED')
        if set(value) == {'constant_unsigned', 'width'}:
            return int(value['constant_unsigned'])
        if set(value) == {'parameter_index', 'width'} and value['parameter_index'] in parameters:
            result = parameters[value['parameter_index']]
            if type(result) is int and 0 <= result < 2**32:
                return result
        if set(value) == {'op', 'args', 'width'} and len(value.get('args', [])) == 2:
            left, right = map(evaluate, value['args'])
            operators = {'ADD': lambda: left + right, 'SUB': lambda: left - right,
                         'BAND': lambda: left & right, 'BOR': lambda: left | right,
                         'BXOR': lambda: left ^ right}
            if value['op'] in operators:
                return operators[value['op']]() % 2**32
        raise ValueError('COUNTER_SPECIALIZATION_UNSUPPORTED')

    try:
        compile_value(node, 32, 'counter-specialization', {})
    except (PredicateError, TypeError) as error:
        raise ValueError('COUNTER_SPECIALIZATION_UNSUPPORTED') from error
    return evaluate(node)


def local_function_audit(function, budget):
    """核对加一到减一、BH 禁用到 enable 调用；helper 和中间效果不默认无害。"""
    updates = []
    gaps = []
    calls = sites(function, 'CALL')
    for call in calls:
        if '__preempt_count' not in str(call.get('pointer_arguments', [])):
            continue
        try:
            updates.append(dict(site=call, transition=decode_update(call)))
        except ValueError as error:
            gaps.append(dict(site=call, reason=str(error)))
    prefixes = []
    for update in updates:
        delta = update['transition'].get('delta_unsigned')
        if delta not in (1, 512):
            continue
        if delta == 1:
            endpoints = {position(item['site']) for item in updates if item['transition'].get('delta_unsigned') == 0xffffffff}
            kind = 'LOCAL_MINUS_ONE'
        else:
            endpoints = {position(call) for call in calls if call.get('target', {}).get('name') == '__local_bh_enable_ip'
                         and call_argument(call, 1) == dict(constant_unsigned='512', width=32)}
            kind = 'OPAQUE_ENABLE_HELPER_512'
        try:
            prefix = prefix_frontier(function, update['site'], endpoints, budget)
            prefix['endpoint_semantics'] = kind
            prefixes.append(prefix)
        except ValueError as error:
            prefixes.append(unknown(str(error), start=update['site']))
    # helper 的动态 cnt-1、最后减一以及 softirq/调度调用逐项保留，不假定总效果相消。
    helpers = [dict(site=call, arguments=call.get('scalar_arguments', [])) for call in calls
               if call.get('target', {}).get('name') in ('do_softirq', '__do_softirq', 'preempt_schedule',
                   'preempt_schedule_thunk', '__preempt_schedule', '__local_bh_enable_ip', '__local_bh_enable')]
    helper_effects = []
    if function['function'] == '__local_bh_enable_ip':
        graph = ControlGraph(function)
        for item in updates:
            effect = dict(site=item['site'], transition=item['transition'],
                          necessary_guards=graph.guards(item['site']['block_index']),
                          specialization_precondition='PARAMETER_1_EQUALS_512',
                          actual_call_instance_bound=False)
            try:
                amount = specialize_operand(item['transition']['operand'], {1: 512})
                effect['specialized_delta_unsigned'] = (amount if item['transition']['operation'] == 'ADD' else -amount) % 2**32
            except ValueError as error:
                effect['specialization_gap'] = str(error)
            helper_effects.append(effect)
        # 所有 helper 调用均保存效果义务，不能漏掉间接静态调度调用。
        helpers = [dict(site=call, necessary_guards=graph.guards(call['block_index'])) for call in calls]
    return dict(function_id=function['function_id'], module_id=function['module_id'], function=function['function'],
                updates=updates, prefixes=prefixes, unsupported_counter_sites=gaps,
                helper_or_schedule_calls=helpers, conditional_helper_effects=helper_effects,
                unknown_conditions=REQUIRED_GAPS,
                result='Unknown', protocol_invariant_proven=False)


def audit_counters(indexed, source, config, *, functions=TARGET_FUNCTIONS, budget=4096):
    """源校验和、目标配置和模块架构同时绑定；所有结果仅作局部审计证据。"""
    from pathlib import Path
    configuration = set(Path(config).read_text().splitlines())
    if not {'CONFIG_X86_64=y', 'CONFIG_SMP=y', 'CONFIG_PREEMPT_COUNT=y'} <= configuration or 'CONFIG_PREEMPT_RT=y' in configuration:
        return unknown('COUNTER_TARGET_CONFIG_UNSUPPORTED', functions=[])
    digest = digest_file(config)
    modules = {item['module_id']: item for item in indexed if item.get('kind') == 'module'}
    selected = [item for item in indexed if item.get('kind') == 'function' and item.get('function') in functions]
    catalog = {}
    for item in selected:
        catalog.setdefault((item['function_id'], item['module_id']), []).append(item)
    records = []
    bindings = {}
    caller = CallerConditions(indexed, None, depth=2, paths=8)
    for identity, definitions in sorted(catalog.items()):
        if len(definitions) != 1:
            records.append(unknown('COUNTER_FUNCTION_AMBIGUOUS', function_id=identity[0], module_id=identity[1]))
            continue
        function = definitions[0]
        module = modules.get(identity[1], {})
        if module.get('config_hash') != digest or not re.fullmatch(r'x86_64-[A-Za-z0-9_-]*linux[A-Za-z0-9_-]*', module.get('triple', '')):
            records.append(unknown('COUNTER_MODULE_TARGET_MISMATCH', function_id=identity[0], module_id=identity[1]))
            continue
        try:
            bound = source_function(function, source)
            bindings[bound['path']] = bound
            record = local_function_audit(function, budget)
            traces, truncated = caller.traces(identity)
            record['direct_callers'] = [dict(edges=edges, gaps=gaps) for edges, gaps in traces]
            record['caller_depth'] = 2
            record['caller_path_limit'] = 8
            record['caller_budget_exceeded'] = truncated
            records.append(record)
        except ValueError as error:
            records.append(unknown(str(error), function_id=identity[0], module_id=identity[1]))
    return dict(scope='TARGET_X86_64_LOCAL_COUNTER_EFFECTS_ONLY', functions=records,
                missing_functions=sorted(set(functions) - {item['function'] for item in selected}),
                source_bindings=list(bindings.values()), config_sha256=digest,
                supported_invariants=0, confirmed_vulnerabilities=0,
                result='Unknown', retain_candidate=True, unknown_conditions=REQUIRED_GAPS)
