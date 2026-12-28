"""绑定 shutdown 置位和 reset 状态守卫，取消后的排队需独立并发证据。"""
from pathlib import Path
import hashlib
import re

from percpu.ack_source_audit import ControlGraph, argument, sites
from percpu.napi_objects import parameter
from percpu.network_lifecycle import source_function


LOCK_ORB = 'asm sideeffect ".pushsection .smp_locks,\\22a\\22\\0A.balign 4\\0A.long 671f - .\\0A.popsection\\0A671:\\0A\\09lock orb ${1:b},$0", "=*m,iq,*m,~{memory},~{dirflag},~{fpsr},~{flags}"'
STATE_ENUM = 'enum e1000_state_t { __E1000_TESTING, __E1000_RESETTING, __E1000_ACCESS_SHARED_RESOURCE, __E1000_DOWN };'


def exact_down_set(call):
    """完整 x86 lock orb 模板只认证同地址双操作数及精确 DOWN 掩码。"""
    if call.get('kind') != 'CALL' or call.get('target') != dict(kind='LOCAL_SSA', operand=LOCK_ORB):
        return None
    pointers = call.get('pointer_arguments', [])
    scalars = call.get('scalar_arguments', [])
    if len(pointers) != 2 or [item.get('index') for item in pointers] != [0, 2] or len(scalars) != 1:
        return None
    raw = pointers[0].get('raw_address', {})
    if raw != pointers[1].get('raw_address') or pointers[0].get('value') != pointers[1].get('value'):
        return None
    if not isinstance(raw.get('base'), dict) or type(raw.get('byte_offset')) is not int:
        return None
    scalar = scalars[0]
    if scalar.get('parameter_index') != 1 or scalar.get('width') != 32 or scalar.get('expression') != dict(constant_unsigned='8', width=32):
        return None
    if call.get('normal_cfg_terminator') or call.get('integer_result_width') or call.get('result'):
        return None
    return raw


def zero_tests(expression):
    """只在真合取中提取必需的清位条件，假合取不能推导任一分量。"""
    if expression.get('op') == 'BAND' and expression.get('width') == 1:
        values = expression.get('args', [])
        if len(values) == 2:
            return zero_tests(values[0]) + zero_tests(values[1])
    if expression.get('op') != 'EQ' or expression.get('width') != 1:
        return []
    values = expression.get('args', [])
    if len(values) != 2 or values[1].get('constant_unsigned') != '0':
        return []
    masked = values[0]
    args = masked.get('args', [])
    if masked.get('op') != 'BAND' or masked.get('width') != 64 or len(args) != 2:
        return []
    read, mask = args
    if mask != dict(constant_unsigned='8', width=64) or read.get('width') != 64:
        return []
    if type(read.get('read_block_index')) is not int or type(read.get('read_instruction_index')) is not int:
        return []
    return [read]


def down_clear_guards(function, call, base, offset):
    """将必要真分支绑定到实际 volatile 状态读取；不能靠字段名猜测对象。"""
    graph = ControlGraph(function)
    result = []
    for guard in graph.guards(call['block_index']):
        if guard['required'] is not True:
            continue
        expression = guard['condition'].get('diagnostic_expression', {})
        for read in zero_tests(expression):
            block = graph.blocks.get(read['read_block_index'], {})
            records = [item for item in block.get('integer_memory', []) if item.get('kind') == 'LOAD'
                       and item.get('instruction_index') == read['read_instruction_index'] and item.get('width') == 64
                       and item.get('volatile') is True and item.get('atomic') is False and item.get('ordinary') is False
                       and item.get('raw_address', {}).get('base') == base
                       and item['raw_address'].get('byte_offset') == offset]
            if len(records) == 1:
                result.append(dict(guard=guard, snapshot=records[0], scope='LOCAL_REQUIRED_CLEAR_SNAPSHOT'))
    return result


def audit_shutdown_guards(events, source, layout, module):
    """保留全部排队入口，局部 DOWN 守卫不等价于取消后无重排队。"""
    report = dict(verdict='Unknown', prevents_future_requeue_proven=False,
                  cross_entry_instance_equal_proven=False, producers=[], complete_reset_producer_set_proven=False)
    try:
        modules = [item for item in events if item.get('kind') == 'module' and item.get('module_id') == module]
        if len(modules) != 1 or modules[0].get('triple', '').split('-')[0] != 'x86_64':
            raise ValueError('SHUTDOWN_IR_ARCHITECTURE_UNSUPPORTED')
        header = Path(source) / 'drivers/net/ethernet/intel/e1000e/e1000.h'
        match = re.search(r'enum e1000_state_t\s*\{[^}]+\}\s*;', header.read_text())
        if not match or re.sub(r'\s+', '', match.group()) != re.sub(r'\s+', '', STATE_ENUM):
            raise ValueError('SHUTDOWN_STATE_ENUM_CHANGED')
        functions = [item for item in events if item.get('kind') == 'function' and item['module_id'] == module]
        remove = [item for item in functions if item['function'] == 'e1000_remove']
        reset = [item for item in functions if item['function'] == 'e1000_reset_task']
        if len(remove) != 1 or len(reset) != 1:
            raise ValueError('SHUTDOWN_FUNCTION_NOT_UNIQUE')
        remove, reset = remove[0], reset[0]
        bindings = [source_function(remove, source), source_function(reset, source)]
        graph = ControlGraph(remove)
        frees = sites(remove, 'CALL', 'free_netdev')
        if len(frees) != 1:
            raise ValueError('SHUTDOWN_FREE_RECEIVER_NOT_UNIQUE')
        root = argument(frees[0], 0)['raw_address']['base']
        setters = [(call, exact_down_set(call)) for call in sites(remove, 'CALL') if exact_down_set(call)]
        setters = [(call, raw) for call, raw in setters if raw['base'] == root]
        if len(setters) != 1:
            raise ValueError('SHUTDOWN_DOWN_SET_NOT_UNIQUE')
        setter, raw = setters[0]
        adapter_offset = raw['byte_offset'] - layout['private_offset']
        cancels = [call for call in sites(remove, 'CALL', 'cancel_work_sync') if
            argument(call, 0).get('raw_address', {}).get('base') == root
            and argument(call, 0)['raw_address'].get('byte_offset') == layout['private_offset'] + 120]
        if len(cancels) != 1 or not graph.precedes(setter, cancels[0]):
            raise ValueError('SHUTDOWN_SET_CANCEL_ORDER_UNKNOWN')
        reinit = sites(reset, 'CALL', 'e1000e_reinit_locked')
        if len(reinit) != 1:
            raise ValueError('SHUTDOWN_RESET_REINIT_NOT_UNIQUE')
        consumer_guards = down_clear_guards(reset, reinit[0], parameter(0), adapter_offset - 120)
        if not consumer_guards:
            raise ValueError('SHUTDOWN_RESET_CLEAR_GUARD_NOT_BOUND')
        for function in functions:
            calls = sites(function, 'CALL', 'queue_work_on')
            if not calls:
                continue
            binding = source_function(function, source)
            bindings.append(binding)
            for call in calls:
                raw_work = argument(call, 2).get('raw_address', {})
                offset = raw_work.get('byte_offset')
                known = offset in (120, layout['private_offset'] + 120)
                state_offset = adapter_offset + (0 if offset == 120 else layout['private_offset'])
                guards = down_clear_guards(function, call, raw_work.get('base'), state_offset) if known else []
                report['producers'].append(dict(function=function['function'], call=call, work_address=raw_work,
                    reset_layout_candidate=known, local_down_clear_guards=guards,
                    work_instance_equal_proven=False, upstream_activation_protection_proven=False))
        report.update(source_bindings=bindings,
            state_header=dict(path=str(header), sha256=hashlib.sha256(header.read_bytes()).hexdigest()),
            shutdown_set=setter, reset_cancel=cancels[0], state_adapter_offset=adapter_offset,
            set_precedes_cancel=True, reset_reinit_requires_down_clear=consumer_guards,
            missing=['PRODUCER_UPSTREAM_SHUTDOWN_AND_SERIALIZATION', 'GUARD_READ_TO_QUEUE_ORDER',
                     'SAME_WORK_INSTANCE_AND_ALLOCATION_LIFETIME', 'NO_POST_CANCEL_ENQUEUE'])
    except (ValueError, KeyError, TypeError, OSError) as error:
        report['reason'] = str(error)
    return report
