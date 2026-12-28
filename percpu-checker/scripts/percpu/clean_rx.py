"""用真实地址运算连接 clean_rx 初始化与读取；跨入口实例和并发覆盖另列义务。"""
from percpu.ack_source_audit import ControlGraph, argument, sites
from percpu.napi_objects import parameter
from percpu.napi_suffix import instruction_region
from percpu.network_lifecycle import source_function
from percpu.field_effects import refine_field_effects
from percpu.ring_reaching import audit_ring_reaching
from percpu.mmio_origins import audit_mapping_writes


def raw_argument(call, index):
    """指针实参必须有常量原始地址，未知地址不能按 SSA 名称补算偏移。"""
    raw = argument(call, index).get('raw_address', {})
    if not isinstance(raw.get('base'), dict) or type(raw.get('byte_offset')) is not int:
        raise ValueError('CLEAN_RX_ARGUMENT_ADDRESS_UNKNOWN')
    return raw


def initialization_cover(function):
    """检查同一 typed 指针槽的函数常量写入是否覆盖所有普通返回路径。"""
    graph = ControlGraph(function)
    writes = [step for step in sites(function, 'WRITE') if step.get('object_type') == 'struct.e1000_adapter'
              and step.get('object') == parameter(0) and step.get('bytes') == 8
              and step.get('value', {}).get('kind') == 'FUNCTION'
              and step['value'].get('name') in {'e1000_clean_rx_irq_ps', 'e1000_clean_jumbo_rx_irq', 'e1000_clean_rx_irq'}]
    keys = {(step['offset'], step['object_type']) for step in writes}
    if len(writes) != 3 or len(keys) != 1 or len({step['value']['name'] for step in writes}) != 3:
        raise ValueError('CLEAN_RX_INITIALIZERS_NOT_THREE_UNIQUE_BRANCHES')
    blocked = {step['block_index'] for step in writes}
    pending = [0]
    reachable = set()
    while pending:
        block = pending.pop()
        if block in reachable or block in blocked:
            continue
        reachable.add(block)
        pending.extend(graph.edges[block])
    uncovered = [number for number in reachable if graph.blocks[number]['steps'][-1]['kind'] == 'RETURN']
    return dict(writes=writes, offset=writes[0]['offset'],
                all_normal_returns_pass_initializer=not uncovered, uncovered_returns=sorted(uncovered),
                guards=[dict(write=step, necessary_guards=graph.guards(step['block_index'])) for step in writes],
                termination_proven=False, subsequent_no_overwrite_proven=False)



def post_initialization_effects(function, cover):
    """逐写入到返回审计覆盖，不忽略未知别名写、汇编或调用效果。"""
    returns = sites(function, 'RETURN')
    observations = []
    for write in cover['writes']:
        collected = {}
        errors = []
        for end in returns:
            try:
                region = instruction_region(function, (write['block_index'], write['instruction_index']),
                                            (end['block_index'], end['instruction_index']))
                for step in region['steps']:
                    collected[(step['block_index'], step['instruction_index'])] = step
            except ValueError as error:
                if str(error) != 'NAPI_REGION_END_UNREACHABLE':
                    errors.append(str(error))
        direct = []
        aliases = []
        calls = []
        unsupported = []
        for step in collected.values():
            if step['kind'] == 'CALL':
                calls.append(step)
            elif step['kind'] == 'UNSUPPORTED':
                unsupported.append(step)
            elif step['kind'] == 'WRITE':
                raw = step.get('raw_address', {})
                offset = raw.get('byte_offset')
                width = step.get('raw_bytes')
                if raw.get('base') != parameter(0) or type(offset) is not int or type(width) is not int or width <= 0:
                    aliases.append(step)
                elif offset < cover['offset'] + 8 and cover['offset'] < offset + width:
                    direct.append(step)
        observations.append(dict(write=write, same_base_direct_clobbers=direct, unknown_alias_writes=aliases,
            unknown_call_effects=calls, unsupported_effects=unsupported, region_errors=errors,
            no_overwrite_in_exported_normal_cfg_proven=bool(collected) and not any((direct, aliases, calls, unsupported, errors)),
            scope='AFTER_THIS_WRITE_TO_NORMAL_RETURNS_WITHOUT_EXTERNAL_INTERFERENCE'))
    return observations

def receiver_layout(probe, opener, poll, initializer):
    """逐边核对实际实参与地址偏移，只证明同实例假设下的仿射布局兼容。"""
    cover = initialization_cover(initializer)
    configure = [call for call in sites(opener, 'CALL') if call.get('target') == dict(kind='FUNCTION', name=initializer['function'], local=True)
                 and call.get('defined') is True and raw_argument(call, 0)['base'] == parameter(0)]
    if len(configure) != 1:
        raise ValueError('CLEAN_RX_PRIVATE_ARGUMENT_NOT_UNIQUE')
    private_offset = raw_argument(configure[0], 0)['byte_offset']
    if private_offset <= 0:
        raise ValueError('CLEAN_RX_PRIVATE_OFFSET_INVALID')
    allocations = [call for call in sites(probe, 'CALL') if call.get('target') == dict(kind='FUNCTION', name='alloc_etherdev_mqs', local=False) and call.get('result')]
    if len(allocations) != 1:
        raise ValueError('CLEAN_RX_ALLOCATION_NOT_UNIQUE')
    allocation = allocations[0]
    root = allocation['result']
    registrations = [call for call in sites(probe, 'CALL') if call.get('target') == dict(kind='FUNCTION', name='netif_napi_add', local=True)
                     and raw_argument(call, 0)['base'] == root and raw_argument(call, 0)['byte_offset'] == 0
                     and raw_argument(call, 1)['base'] == root]
    if len(registrations) != 1:
        raise ValueError('CLEAN_RX_REGISTERED_NAPI_ADDRESS_NOT_UNIQUE')
    registration = registrations[0]
    napi_offset = raw_argument(registration, 1)['byte_offset']
    if napi_offset < private_offset:
        raise ValueError('CLEAN_RX_NAPI_OUTSIDE_PRIVATE_PREFIX')
    graph = ControlGraph(probe)
    owner_writes = [step for step in sites(probe, 'WRITE') if step.get('raw_value') == root
                    and step.get('raw_bytes') == 8 and step.get('raw_address', {}).get('base') == root
                    and type(step['raw_address'].get('byte_offset')) is int
                    and graph.precedes(allocation, step) and graph.precedes(step, registration)]
    poll_graph = ControlGraph(poll)
    matches = []
    for write in owner_writes:
        owner_offset = write['raw_address']['byte_offset']
        loads = [step for step in sites(poll, 'LOAD') if step.get('raw_address', {}).get('base') == parameter(0)
                 and step['raw_address'].get('byte_offset') == owner_offset - napi_offset and step.get('result')]
        for owner in loads:
            for load in sites(poll, 'LOAD'):
                raw = load.get('raw_address', {})
                if raw.get('base') != owner['result'] or raw.get('byte_offset') != private_offset + cover['offset']:
                    continue
                if not load.get('result') or not poll_graph.precedes(owner, load):
                    continue
                for call in sites(poll, 'CALL'):
                    if call.get('target') != load['result'] or not poll_graph.precedes(load, call):
                        continue
                    region = instruction_region(poll, (load['block_index'], load['instruction_index']),
                                                (call['block_index'], call['instruction_index']))
                    # 端点调用本身的效果仍未知；这里只核对字段快照到调用前的导出效果。
                    middle = [step for step in region['steps'] if (step['block_index'], step['instruction_index']) != tuple(region['end'])]
                    gaps = [step for step in middle if step['kind'] in {'WRITE', 'CALL', 'UNSUPPORTED'}]
                    matches.append(dict(owner_write=write, owner_read=owner, callback_read=load, callback_call=call,
                        snapshot_to_call_effect_gaps=gaps, snapshot_to_call_has_no_exported_effect_gap=not gaps))
    if not matches:
        raise ValueError('CLEAN_RX_RECEIVER_LAYOUT_NOT_CONNECTED')
    owners = {(item['owner_write']['block_index'], item['owner_write']['instruction_index'],
               item['owner_read']['block_index'], item['owner_read']['instruction_index']) for item in matches}
    if len(owners) != 1:
        raise ValueError('CLEAN_RX_OWNER_MAPPING_AMBIGUOUS')
    return dict(result='CONDITIONAL_AFFINE_RECEIVER_LAYOUT', initialization=cover,
                allocation=allocation, registration=registration, configure_call=configure[0],
                private_offset=private_offset, napi_allocation_offset=napi_offset,
                adapter_napi_offset=napi_offset - private_offset, callback_field_offset=cover['offset'],
                matches=matches, allocation_instance_equal_proven=False, no_overwrite_proven=False,
                required_assumptions=['CALLBACK_NAPI_IS_REGISTERED_ALLOCATION', 'OPEN_NETDEV_IS_SAME_LIVE_ALLOCATION',
                                      'SAVED_NETDEV_FIELD_REACHES_READ_WITHOUT_CLOBBER'], verdict='Unknown')


def audit_clean_rx(events, source):
    """源码绑定后输出条件布局、分支覆盖与覆盖调用义务，不改变漏洞判定。"""
    functions = [item for item in events if item.get('kind') == 'function']
    report = dict(verdict='Unknown', observations=[], continuous_bh_protection_proven=False,
                  final_release_proven=False, concurrent_no_overwrite_proven=False)
    try:
        selected = []
        for name in ('e1000_probe', 'e1000e_open', 'e1000e_poll', 'e1000_configure'):
            matches = [item for item in functions if item.get('function') == name]
            if len(matches) != 1:
                raise ValueError('CLEAN_RX_FUNCTION_NOT_UNIQUE:' + name)
            selected.append(matches[0])
        if len({item['module_id'] for item in selected}) != 1:
            raise ValueError('CLEAN_RX_LOCAL_MODULE_MISMATCH')
        bindings = [source_function(item, source) for item in selected]
        result = receiver_layout(*selected)
        initialization = result['initialization']
        configure = selected[3]
        initialization['post_write_effects'] = post_initialization_effects(configure, initialization)
        origins = [item for item in functions if item.get('function') == 'e1000_sw_init'
                   and item['module_id'] == configure['module_id']]
        if len(origins) == 1:
            bindings.append(source_function(origins[0], source))
            modules = [item for item in events if item.get('kind') == 'module'
                       and item.get('module_id') == configure['module_id']]
            x86 = len(modules) == 1 and modules[0].get('triple', '').split('-')[0] == 'x86_64'
            initialization['field_effect_refinement'] = refine_field_effects(
                configure, origins[0], initialization['post_write_effects'], verified_x86_64=x86)
            refined = initialization['field_effect_refinement']
            if refined:
                initialization['mapping_write_origins'] = audit_mapping_writes(
                    selected[0], configure, [item['call'] for item in refined[0]['precise_write_effects']],
                    result, verified_x86_64=x86)
                initialization['ring_reaching'] = [audit_ring_reaching(configure, origins[0], origin,
                    verified_x86_64=x86) for origin in refined[0]['alias_origin_obligations']
                    if origin.get('result') == 'CONDITIONAL_ALLOCATOR_FIELD_ORIGIN']
        else:
            initialization['field_effect_refinement_reason'] = 'RING_INITIALIZATION_FUNCTION_MISSING_OR_AMBIGUOUS'
        owner = result['matches'][0]['owner_write']
        registration = result['registration']
        region = instruction_region(selected[0], (owner['block_index'], owner['instruction_index']),
                                    (registration['block_index'], registration['instruction_index']))
        result['owner_publication_region'] = region
        result['owner_publication_call_obligations'] = [step for step in region['steps'] if step['kind'] == 'CALL']
        report['observations'].append(dict(source_bindings=bindings, **result))
    except (ValueError, KeyError, TypeError, OSError) as error:
        report['reason'] = str(error)
    return report
