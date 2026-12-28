"""把精确写地址连接到真实 ioremap 发布；范围、存活与跨入口实例不作缺省假设。"""
from percpu.ack_source_audit import ControlGraph, sites
from percpu.field_effects import exact_write_movl
from percpu.napi_objects import parameter
from percpu.network_lifecycle import null_guard


def mapping_origin(probe, function, call, layout, verified_x86_64=False):
    """匹配读取快照、adapter 字段和分配根内发布，不凭 writel 名称排除别名。"""
    if not verified_x86_64 or not exact_write_movl(call, True):
        raise ValueError('MMIO_EXACT_X86_WRITE_REQUIRED')
    if probe['module_id'] != function['module_id']:
        raise ValueError('MMIO_MODULE_MISMATCH')
    graph = ControlGraph(function)
    address = call['pointer_arguments'][0]['raw_address']
    loads = [step for step in sites(function, 'LOAD') if step.get('result') == address['base']
             and step.get('object') == parameter(0) and step.get('object_type') == 'struct.e1000_adapter'
             and type(step.get('offset')) is int and graph.precedes(step, call)]
    if len(loads) != 1:
        raise ValueError('MMIO_DIRECT_FIELD_LOAD_UNRESOLVED_OR_DYNAMIC_DERIVATION')
    load = loads[0]
    origin_graph = ControlGraph(probe)
    root = layout['allocation']['result']
    offset = layout['private_offset'] + load['offset']
    matches = []
    for publication in sites(probe, 'WRITE'):
        raw = publication.get('raw_address', {})
        if raw.get('base') != root or raw.get('byte_offset') != offset or publication.get('raw_bytes') != 8:
            continue
        for mapping in sites(probe, 'CALL'):
            if mapping.get('target') != dict(kind='FUNCTION', name='ioremap', local=False):
                continue
            if mapping.get('external') is not True or mapping.get('defined') is not False or not mapping.get('result'):
                continue
            if publication.get('raw_value') != mapping['result'] or not origin_graph.precedes(mapping, publication):
                continue
            if not origin_graph.precedes(layout['allocation'], mapping) or not origin_graph.precedes(publication, layout['registration']):
                continue
            guards = []
            for branch in sites(probe, 'BRANCH'):
                null = null_guard(branch, mapping['result'])
                if null is None or not origin_graph.precedes(mapping, branch):
                    continue
                target = layout['registration']['block_index']
                other = branch['false_block'] if null == branch['true_block'] else branch['true_block']
                if branch['block_index'] not in origin_graph.dominators.get(target, set()):
                    continue
                if target in origin_graph.walk(other, blocked=branch['block_index']) and target not in origin_graph.walk(null, blocked=branch['block_index']):
                    guards.append(branch)
            matches.append(dict(result='CONDITIONAL_IOREMAP_FIELD_ORIGIN', mapping=mapping,
                publication=publication, field_load=load, write_call=call, bytes=4,
                register_byte_offset=address['byte_offset'], mapping_arguments=mapping.get('scalar_arguments', []),
                nonnull_registration_guards=guards, mapping_nonnull_before_registration_proven=bool(guards),
                mapping_range_proven=False, mapping_lifetime_proven=False, unconditional_no_alias_proven=False,
                required_assumptions=['SAME_ADAPTER_INSTANCE_ACROSS_ENTRIES',
                    'MAPPING_PUBLICATION_REACHES_LOAD_WITHOUT_CLOBBER', 'MAPPING_LIVE_AND_WRITE_WITHIN_RANGE']))
    if len(matches) != 1:
        raise ValueError('MMIO_MAPPING_PUBLICATION_NOT_UNIQUE')
    return matches[0]


def audit_mapping_writes(probe, function, calls, layout, verified_x86_64=False):
    """每个实际指令位置独立保存缺口，动态地址不按邻近常量地址补证。"""
    result = []
    for call in calls:
        try:
            result.append(mapping_origin(probe, function, call, layout, verified_x86_64))
        except (ValueError, KeyError, TypeError) as error:
            result.append(dict(result='Unknown', reason=str(error), write_call=call,
                               unconditional_no_alias_proven=False))
    return result
