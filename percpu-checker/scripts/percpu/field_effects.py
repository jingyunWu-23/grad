"""收敛目标 x86 指令的直接字段效果，分配角色不替代跨帧实例和存活证明。"""
from percpu.ack_source_audit import ControlGraph, sites
from percpu.napi_objects import parameter


X86_WRITEL = 'asm sideeffect "movl $0,$1", "r,*m,~{memory},~{dirflag},~{fpsr},~{flags}"'
X86_READL = 'asm sideeffect "movl $1,$0", "=r,*m,~{memory},~{dirflag},~{fpsr},~{flags}"'


def exact_read_only_movl(call, verified_x86_64=False):
    """严格识别单条内存到寄存器指令；memory clobber 不是任意运行时写入。"""
    if not verified_x86_64 or call.get('kind') != 'CALL':
        return False
    if call.get('target') != dict(kind='LOCAL_SSA', operand=X86_READL):
        return False
    if call.get('integer_result_width') != 32 or 'result' in call or call.get('normal_cfg_terminator'):
        return False
    if call.get('defined') is not False or call.get('external') is not False:
        return False
    if call.get('unsupported') != 'EXCEPTIONAL_OR_ASM_CALL' or call.get('scalar_arguments') != []:
        return False
    pointers = call.get('pointer_arguments', [])
    if len(pointers) != 1 or pointers[0].get('index') != 0:
        return False
    raw = pointers[0].get('raw_address', {})
    return isinstance(raw.get('base'), dict) and type(raw.get('byte_offset')) is int



def exact_write_movl(call, verified_x86_64=False):
    """严格导出单条四字节写的地址；目标是否别名仍须另证。"""
    if not verified_x86_64 or call.get('kind') != 'CALL':
        return False
    if call.get('target') != dict(kind='LOCAL_SSA', operand=X86_WRITEL):
        return False
    if 'result' in call or 'integer_result_width' in call or call.get('normal_cfg_terminator'):
        return False
    if call.get('defined') is not False or call.get('external') is not False:
        return False
    if call.get('unsupported') != 'EXCEPTIONAL_OR_ASM_CALL':
        return False
    pointers = call.get('pointer_arguments', [])
    scalars = call.get('scalar_arguments', [])
    if len(pointers) != 1 or pointers[0].get('index') != 1 or len(scalars) != 1:
        return False
    if scalars[0].get('parameter_index') != 0 or scalars[0].get('width') != 32:
        return False
    raw = pointers[0].get('raw_address', {})
    return isinstance(raw.get('base'), dict) and type(raw.get('byte_offset')) is int

def allocation_size(call):
    """只接受本轮实际 allocator 的显式常量请求大小，不推断未知标量。"""
    if call.get('target') != dict(kind='FUNCTION', name='__kmalloc_cache_noprof', local=False):
        return None
    if call.get('external') is not True or call.get('defined') is not False or not call.get('result'):
        return None
    arguments = [item for item in call.get('scalar_arguments', []) if item.get('parameter_index') == 2]
    if len(arguments) != 1:
        return None
    expression = arguments[0].get('expression', {})
    if set(expression) != {'constant_unsigned', 'width'} or expression['width'] != 64 or arguments[0].get('width') != 64:
        return None
    value = expression['constant_unsigned']
    if not isinstance(value, str) or not value.isdecimal():
        return None
    number = int(value)
    return number if 0 < number < (1 << 63) else None


def ring_allocation_role(function, write, initialization):
    """将 ring 写的接收快照连到初始化字段与 allocator；不自动认证最后写入来源。"""
    if function['module_id'] != initialization['module_id']:
        raise ValueError('FIELD_EFFECT_LOCAL_MODULE_MISMATCH')
    graph = ControlGraph(function)
    raw = write.get('raw_address', {})
    offset = raw.get('byte_offset')
    width = write.get('raw_bytes')
    if type(offset) is not int or type(width) is not int or width <= 0:
        raise ValueError('FIELD_EFFECT_WRITE_RANGE_UNKNOWN')
    loads = [step for step in sites(function, 'LOAD') if step.get('result') == raw.get('base')
             and step.get('object') == parameter(0) and step.get('object_type') == 'struct.e1000_adapter'
             and type(step.get('offset')) is int and graph.precedes(step, write)]
    origin_graph = ControlGraph(initialization)
    matches = []
    for load in loads:
        publications = [step for step in sites(initialization, 'WRITE') if step.get('object') == parameter(0)
                        and step.get('object_type') == 'struct.e1000_adapter' and step.get('offset') == load['offset']
                        and step.get('bytes') == 8 and step.get('value')]
        for publication in publications:
            for call in sites(initialization, 'CALL'):
                size = allocation_size(call)
                if size is None or publication['value'] != call['result'] or not origin_graph.precedes(call, publication):
                    continue
                if offset < 0 or offset + width > size:
                    continue
                matches.append(dict(load=load, publication=publication, allocation=call,
                    requested_bytes=size, write=write, write_within_requested_range=True,
                    result='CONDITIONAL_ALLOCATOR_FIELD_ORIGIN', unconditional_no_alias_proven=False,
                    required_assumptions=['SAME_ADAPTER_INSTANCE_ACROSS_FRAMES',
                        'ALLOCATION_PUBLICATION_REACHES_RING_LOAD_WITHOUT_CLOBBER',
                        'ALLOCATOR_CONTRACT_AND_LIVE_DISTINCT_ALLOCATION_INSTANCES']))
    if len(matches) != 1:
        raise ValueError('FIELD_EFFECT_RING_ORIGIN_NOT_UNIQUE_OR_OUT_OF_RANGE')
    return matches[0]


def refine_field_effects(function, initialization, effects, verified_x86_64=False):
    """分离只读与精确写指令；写地址和条件分配角色仍保留未决别名义务。"""
    result = []
    for branch in effects:
        resolved = []
        precise_writes = []
        remaining = []
        aliases = []
        for call in branch['unknown_call_effects']:
            if exact_read_only_movl(call, verified_x86_64):
                resolved.append(dict(call=call, result='EXACT_X86_READ_ONLY_INSTRUCTION',
                    direct_field_write=False, direct_bh_counter_write=False,
                    scope='SINGLE_INSTRUCTION_NORMAL_EXECUTION_NOT_DMA_OR_CALLEES'))
            elif exact_write_movl(call, verified_x86_64):
                raw = call['pointer_arguments'][0]['raw_address']
                loads = [step for step in sites(function, 'LOAD') if step.get('result') == raw['base']
                         and ControlGraph(function).precedes(step, call)]
                precise_writes.append(dict(call=call, result='EXACT_X86_FOUR_BYTE_WRITE',
                    raw_address=raw, bytes=4, address_source_loads=loads,
                    no_alias_proven=False, scope='DIRECT_WRITE_ADDRESS_NOT_GLOBAL_NONINTERFERENCE'))
            else:
                remaining.append(call)
        for write in branch['unknown_alias_writes']:
            try:
                origin = ring_allocation_role(function, write, initialization)
                aliases.append(origin)
            except (ValueError, KeyError, TypeError) as error:
                aliases.append(dict(write=write, result='Unknown', reason=str(error), unconditional_no_alias_proven=False))
        result.append(dict(write=branch['write'], resolved_read_only_calls=resolved,
            precise_write_effects=precise_writes, remaining_call_effects=remaining, alias_origin_obligations=aliases,
            concurrent_no_overwrite_proven=False, continuous_bh_protection_proven=False))
    return result
