"""区分 ring 分配成功交接与失败清理，保留跨入口来源、覆盖和存活义务。"""
from percpu.ack_source_audit import ControlGraph, sites
from percpu.field_effects import exact_read_only_movl
from percpu.napi_objects import parameter
from percpu.napi_suffix import instruction_region
from percpu.network_lifecycle import null_guard


def success_routes(function, allocation):
    """绑定共享返回 PHI 与实际 NULL 分支，不用源码注释猜测成功状态。"""
    graph = ControlGraph(function)
    returns = sites(function, 'RETURN')
    if len(returns) != 1:
        raise ValueError('RING_RETURN_NOT_UNIQUE')
    returned = returns[0]
    if any(step['kind'] != 'RETURN' for step in graph.blocks[returned['block_index']]['steps']):
        raise ValueError('RING_RETURN_TAIL_EFFECTS_UNSUPPORTED')
    reference = returned.get('integer_expression', {})
    if reference.get('width') != 32:
        raise ValueError('RING_RETURN_WIDTH_UNSUPPORTED')
    phis = [item for item in function['callback_flow'].get('integer_sources', [])
            if item.get('kind') == 'PHI_SNAPSHOT' and item.get('block_index') == reference.get('read_block_index')
            and item.get('instruction_index') == reference.get('read_instruction_index') and item.get('width') == 32]
    if len(phis) != 1 or phis[0]['block_index'] != returned['block_index']:
        raise ValueError('RING_RETURN_PHI_NOT_BOUND')
    parents = {number for number, targets in graph.edges.items() if returned['block_index'] in targets}
    incoming = phis[0]['incoming']
    if {item['predecessor'] for item in incoming} != parents or len(incoming) != len(parents):
        raise ValueError('RING_RETURN_PREDECESSOR_COVERAGE_UNKNOWN')
    zeros = []
    failures = []
    for item in incoming:
        expression = item.get('expression', {})
        if set(expression) != {'constant_unsigned', 'width'} or expression['width'] != 32:
            raise ValueError('RING_RETURN_EDGE_NOT_CONSTANT')
        text = expression['constant_unsigned']
        if not isinstance(text, str) or not text.isdecimal() or not 0 <= int(text) < (1 << 32):
            raise ValueError('RING_RETURN_EDGE_OUT_OF_RANGE')
        (zeros if int(text) == 0 else failures).append(item['predecessor'])
    if not zeros or not failures:
        raise ValueError('RING_SUCCESS_AND_FAILURE_EDGES_REQUIRED')
    matches = []
    for branch in sites(function, 'BRANCH'):
        null = null_guard(branch, allocation['result'])
        if null is None or not graph.precedes(allocation, branch):
            continue
        nonnull = branch['false_block'] if null == branch['true_block'] else branch['true_block']
        if branch['block_index'] in graph.walk(null) or branch['block_index'] in graph.walk(nonnull):
            continue
        null_reachable = graph.walk(null, blocked=branch['block_index'])
        nonnull_reachable = graph.walk(nonnull, blocked=branch['block_index'])
        if all(number in nonnull_reachable and number not in null_reachable
               and branch['block_index'] in graph.dominators[number] for number in zeros):
            matches.append(dict(branch=branch, null_successor=null, nonnull_successor=nonnull,
                zero_return_predecessors=sorted(zeros), nonzero_return_predecessors=sorted(failures),
                allocation_result_nonnull_on_zero_return=True, ring_field_last_writer_proven=False))
    if len(matches) != 1:
        raise ValueError('RING_SUCCESS_NULL_GUARD_NOT_UNIQUE')
    return matches[0]


def corridor_effects(function, begin, end, slot_offset, include_begin=False, verified_x86_64=False):
    """审计指定端点之间的导出效果，不将未知调用或别名写当成无覆盖。"""
    coordinate = lambda step: (step['block_index'], step['instruction_index'])
    first = coordinate(begin)
    last = coordinate(end)
    if first == last:
        steps = []
    else:
        region = instruction_region(function, first, last)
        steps = [step for step in region['steps'] if coordinate(step) != last]
        if include_begin:
            steps.insert(0, begin)
    direct = []
    aliases = []
    calls = []
    unsupported = []
    readonly = []
    for step in steps:
        if step['kind'] == 'CALL':
            if exact_read_only_movl(step, verified_x86_64):
                readonly.append(step)
            else:
                calls.append(step)
        elif step['kind'] == 'UNSUPPORTED':
            unsupported.append(step)
        elif step['kind'] == 'WRITE':
            raw = step.get('raw_address', {})
            offset = raw.get('byte_offset')
            width = step.get('raw_bytes')
            if raw.get('base') != parameter(0) or type(offset) is not int or type(width) is not int or width <= 0:
                aliases.append(step)
            elif offset < slot_offset + 8 and slot_offset < offset + width:
                direct.append(step)
    return dict(begin=list(first), end=list(last), direct_slot_clobbers=direct, unknown_alias_writes=aliases,
        unknown_call_effects=calls, unsupported_effects=unsupported, exact_read_only_calls=readonly,
        no_overwrite_in_exported_corridor_proven=not any((direct, aliases, calls, unsupported)),
        scope='INTRA_FRAME_NORMAL_CFG_WITHOUT_EXTERNAL_INTERFERENCE', lifetime_proven=False)


def audit_ring_reaching(function, initialization, origin, verified_x86_64=False):
    """依次审计成功发布、读取前缀和读取后写入，成功路径不混入失败清理。"""
    report = dict(verdict='Unknown', segments=[], cross_entry_last_writer_proven=False,
                  same_allocation_generation_proven=False, final_release_proven=False)
    try:
        if function['module_id'] != initialization['module_id']:
            raise ValueError('RING_REACHING_MODULE_MISMATCH')
        publication = origin['publication']
        slot = origin['load']['offset']
        routes = success_routes(initialization, origin['allocation'])
        report['return_routes'] = routes
        graph = ControlGraph(initialization)
        for predecessor in routes['zero_return_predecessors']:
            terminal = graph.blocks[predecessor]['steps'][-1]
            if terminal['kind'] not in {'JUMP', 'BRANCH', 'SWITCH'}:
                raise ValueError('RING_RETURN_EDGE_TERMINATOR_EFFECT_UNKNOWN')
            end = dict(terminal, block_index=predecessor)
            segment = corridor_effects(initialization, publication, end, slot,
                                       verified_x86_64=verified_x86_64)
            report['segments'].append(dict(role='PUBLICATION_TO_ZERO_RETURN_EDGE', **segment))
        entry_step = dict(ControlGraph(function).blocks[0]['steps'][0], block_index=0)
        segment = corridor_effects(function, entry_step, origin['load'], slot, include_begin=True,
                                   verified_x86_64=verified_x86_64)
        report['segments'].append(dict(role='CONFIGURE_ENTRY_TO_RING_SNAPSHOT', **segment))
        segment = corridor_effects(function, origin['load'], origin['write'], slot,
                                   verified_x86_64=verified_x86_64)
        report['segments'].append(dict(role='RING_SNAPSHOT_TO_RING_WRITE', **segment))
    except (ValueError, KeyError, TypeError) as error:
        report['reason'] = str(error)
    return report
