"""审计 reset 重新配置的字段重写与 NAPI 空闲观察，不将等待误作持续停用。"""
import hashlib
from pathlib import Path
import re

from percpu.ack_source_audit import ControlGraph, argument, sites
from percpu.napi_objects import parameter, passes
from percpu.network_lifecycle import source_function
from percpu.source_contexts import function_body
from percpu.napi_followup import callback_bh_review, release_protocol_review
from percpu.shutdown_guards import audit_shutdown_guards
from percpu.upstream_shutdown import audit_upstream_shutdown


SYNC_BODY_SHA256 = 'a6cd4c6c817a1937e4bf78cd142dc7f0fe6ee6e6f69029f62695261d8ab17f8e'


def bit_test(step):
    """只解析直接读取快照的单比特与零比较，不替代一般整数求解。"""
    expression = step.get('condition', {}).get('diagnostic_expression', {})
    if expression.get('op') != 'EQ' or expression.get('width') != 1:
        return None
    values = expression.get('args', [])
    if len(values) != 2 or values[1].get('constant_unsigned') != '0':
        return None
    masked = values[0]
    if masked.get('op') != 'BAND' or len(masked.get('args', [])) != 2:
        return None
    read, mask = masked['args']
    width = read.get('width')
    if width not in (32, 64) or masked.get('width') != width or mask.get('width') != width:
        return None
    text = mask.get('constant_unsigned', '')
    if not isinstance(text, str) or not text.isdecimal():
        return None
    number = int(text)
    if number <= 0 or number >= (1 << width) or number & (number - 1):
        return None
    if type(read.get('read_block_index')) is not int or type(read.get('read_instruction_index')) is not int:
        return None
    return dict(block=read['read_block_index'], instruction=read['read_instruction_index'], width=width, mask=number)


def memory_snapshot(function, reference):
    """volatile 地址只作观察身份，原子或未知元数据不纳入普通状态等待模板。"""
    graph = ControlGraph(function)
    block = graph.blocks.get(reference['block'], {})
    records = [item for item in block.get('integer_memory', []) if item.get('kind') == 'LOAD'
               and item.get('instruction_index') == reference['instruction'] and item.get('width') == reference['width']]
    if len(records) != 1:
        raise ValueError('NAPI_STATE_SNAPSHOT_NOT_UNIQUE')
    record = records[0]
    if record.get('volatile') is not True or record.get('atomic') is not False or record.get('ordinary') is not False:
        raise ValueError('NAPI_STATE_VOLATILE_NONATOMIC_LOAD_REQUIRED')
    raw = record.get('raw_address', {})
    if raw.get('base') != parameter(0) or type(raw.get('byte_offset')) is not int:
        raise ValueError('NAPI_STATE_ADDRESS_UNRESOLVED')
    location = dict(block_index=reference['block'], instruction_index=reference['instruction'])
    return dict(record=record, location=location, byte_offset=raw['byte_offset'])


def wait_until_clear(function):
    """识别等待循环退出时的清位观察；绝不推导禁止未来激活。"""
    graph = ControlGraph(function)
    matches = []
    returns = sites(function, 'RETURN')
    for branch in sites(function, 'BRANCH'):
        reference = bit_test(branch)
        if not reference or reference['mask'] != 1:
            continue
        try:
            snapshot = memory_snapshot(function, reference)
        except ValueError:
            continue
        if snapshot['location']['block_index'] != branch['block_index']:
            continue
        if snapshot['location']['instruction_index'] >= branch['instruction_index']:
            continue
        wait_block = graph.blocks[branch['false_block']]
        steps = wait_block['steps']
        if len(steps) != 2 or steps[0].get('kind') != 'CALL' or steps[1].get('kind') != 'JUMP':
            continue
        call = steps[0]
        if call.get('target') != dict(kind='FUNCTION', name='msleep', local=False) or steps[1]['block'] != branch['block_index']:
            continue
        if call.get('pointer_arguments') != [] or call.get('scalar_arguments') != [dict(parameter_index=0, width=32,
                expression=dict(constant_unsigned='1', width=32), diagnostic_expression=dict(constant_unsigned='1', width=32))]:
            continue
        exit_block = branch['true_block']
        if branch['block_index'] not in graph.dominators.get(exit_block, set()):
            continue
        if not returns or any(exit_block not in graph.dominators.get(item['block_index'], set()) for item in returns):
            continue
        matches.append(dict(snapshot=snapshot, branch=branch, sleep_call=call, clear_exit_block=exit_block,
            mask=1, observed_clear_before_normal_return=True, termination_proven=False,
            future_activation_prevention_proven=False, scope='VOLATILE_SNAPSHOT_AT_LOOP_EXIT_ONLY'))
    if len(matches) != 1:
        raise ValueError('NAPI_IDLE_WAIT_NOT_UNIQUE_OR_NOT_DOMINATING_RETURNS')
    return matches[0]


def poll_state_slot(function):
    """把轮询状态读取绑定到同帧 NAPI 接收对象及真实间接 poll 调用的必要守卫。"""
    graph = ControlGraph(function)
    calls = [call for call in sites(function, 'CALL') if call.get('target', {}).get('kind') == 'LOCAL_SSA'
             and str(call['target'].get('operand', '')).startswith('%') and passes(call, 0, parameter(0))]
    matches = []
    for call in calls:
        for guard in graph.guards(call['block_index']):
            branches = [step for step in sites(function, 'BRANCH') if step['block_index'] == guard['block_index']
                        and step['instruction_index'] == guard['instruction_index']]
            if len(branches) != 1:
                continue
            reference = bit_test(branches[0]) if guard['required'] is False else None
            expression = branches[0].get('condition', {}).get('diagnostic_expression', {})
            # LLVM 可将最低位测试规范化为 trunc i64 到 i1，真分支表示该位已置位。
            if guard['required'] is True and expression.get('op') == 'TRUNC' and expression.get('width') == 1:
                values = expression.get('args', [])
                if len(values) == 1 and values[0].get('width') in (32, 64):
                    read = values[0]
                    if type(read.get('read_block_index')) is int and type(read.get('read_instruction_index')) is int:
                        reference = dict(block=read['read_block_index'], instruction=read['read_instruction_index'],
                                         width=read['width'], mask=1)
            if reference and reference['mask'] == 1:
                snapshot = memory_snapshot(function, reference)
                matches.append(dict(snapshot=snapshot, guard=guard, poll_call=call))
    if len(matches) != 1:
        raise ValueError('NAPI_POLL_STATE_GATE_NOT_UNIQUE')
    return matches[0]


def audit_reset_chain(events, source, config, clean_report):
    """按字段重写、BH、释放顺序审计，所有跨入口与持续保护缺口显式保留。"""
    report = dict(verdict='Unknown', observations=[], complete_field_preservation_proven=False,
                  continuous_bh_protection_proven=False, final_release_proven=False)
    try:
        configuration = set(Path(config).read_text().splitlines())
        if not {'CONFIG_X86_64=y', 'CONFIG_SMP=y'} <= configuration or 'CONFIG_PREEMPT_RT=y' in configuration:
            raise ValueError('RESET_TARGET_CONFIGURATION_UNSUPPORTED')
        header = Path(source) / 'include/linux/netdevice.h'
        body = re.sub(r'\s+', '', function_body(header.read_text(), 'napi_synchronize'))
        if hashlib.sha256(body.encode()).hexdigest() != SYNC_BODY_SHA256:
            raise ValueError('RESET_REVIEWED_SYNC_BODY_CHANGED')
        functions = [item for item in events if item.get('kind') == 'function']
        selected = []
        for name in ('e1000_reset_task', 'e1000e_reinit_locked', 'e1000e_down', 'e1000_configure', '__napi_poll', 'e1000_remove'):
            matches = [item for item in functions if item.get('function') == name]
            if len(matches) != 1:
                raise ValueError('RESET_FUNCTION_NOT_UNIQUE:' + name)
            selected.append(matches[0])
        reset, reinit, down, configure, poll, remove = selected
        if len({item['module_id'] for item in (reset, reinit, down, configure, remove)}) != 1:
            raise ValueError('RESET_LOCAL_MODULE_MISMATCH')
        bindings = [source_function(item, source) for item in selected]
        layout = clean_report['observations']
        if len(layout) != 1:
            raise ValueError('RESET_RECEIVER_LAYOUT_NOT_UNIQUE')
        wait = wait_until_clear(down)
        gate = poll_state_slot(poll)
        expected = layout[0]['adapter_napi_offset'] + gate['snapshot']['byte_offset']
        if wait['snapshot']['byte_offset'] != expected:
            raise ValueError('RESET_NAPI_WAIT_OBJECT_OFFSET_MISMATCH')
        down_calls = [call for call in sites(reinit, 'CALL', 'e1000e_down') if call.get('defined') is True and passes(call, 0, parameter(0))]
        configure_calls = [call for call in sites(reinit, 'CALL', 'e1000_configure') if call.get('defined') is True and passes(call, 0, parameter(0))]
        if len(down_calls) != 1 or len(configure_calls) != 1 or not ControlGraph(reinit).precedes(down_calls[0], configure_calls[0]):
            raise ValueError('RESET_DOWN_CONFIGURE_ORDER_NOT_PROVEN')
        reset_calls = sites(reset, 'CALL', 'e1000e_reinit_locked')
        if len(reset_calls) != 1 or argument(reset_calls[0], 0).get('raw_address') is None:
            raise ValueError('RESET_WORK_RECEIVER_UNRESOLVED')
        raw = argument(reset_calls[0], 0)['raw_address']
        if raw.get('base') != parameter(0) or raw.get('byte_offset') != -120:
            raise ValueError('RESET_WORK_RECEIVER_OFFSET_MISMATCH')
        modules = [item for item in events if item.get('kind') == 'module' and item.get('module_id') == configure['module_id']]
        if len(modules) != 1 or modules[0].get('triple', '').split('-')[0] != 'x86_64':
            raise ValueError('RESET_IR_ARCHITECTURE_UNSUPPORTED')
        report['module4'] = callback_bh_review(functions, layout[0]['initialization']['writes'], source, configure['module_id'])
        report['module5'] = release_protocol_review(events, functions, source, layout[0], configure['module_id'])
        report['shutdown'] = audit_shutdown_guards(events, source, layout[0], configure['module_id'])
        report['upstream'] = audit_upstream_shutdown(events, source, layout[0], report['shutdown'])
        report['observations'].append(dict(source_bindings=bindings,
            sync_header=dict(path=str(header.resolve()), sha256=hashlib.sha256(header.read_bytes()).hexdigest()),
            reset_to_reinit=reset_calls[0], down_call=down_calls[0], configure_call=configure_calls[0],
            field_rewrites=layout[0]['initialization']['writes'], wait=wait, poll_state_gate=gate,
            same_field_role_offset=expected, down_precedes_reconfigure=True,
            same_runtime_napi_instance_proven=False, future_activation_prevention_proven=False,
            reason='IDLE_OBSERVATION_DOES_NOT_PREVENT_REACTIVATION', verdict='Unknown'))
    except (ValueError, KeyError, TypeError, OSError) as error:
        report['reason'] = str(error)
    return report
