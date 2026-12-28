"""连接工作初始化、保存、排队及回调字段，布局相容不等于跨入口分配实例相等。"""
from copy import deepcopy

from percpu.handoff_model import static_evidence


def raw_origin(function, value):
    """保留初始化基指针的实际返回/读取/PHI 来源，不按分配 API 名字猜成功实例。"""
    for block in function.get('callback_flow', {}).get('blocks', []):
        for phi in block.get('pointer_phis', []):
            if phi['result'] == value:
                return dict(kind='POINTER_PHI_REQUIRES_SELECTED_PREDECESSOR', block_index=block['index'], phi=deepcopy(phi))
        for step in block['steps']:
            if step.get('result') == value:
                return dict(kind='CALL_RETURN_SNAPSHOT' if step['kind'] == 'CALL' else 'FIELD_OR_SSA_SNAPSHOT',
                            block_index=block['index'], step=deepcopy(step), allocation_epoch_proven=False)
    return dict(kind='PARAMETER_OR_OPAQUE_BOUNDARY', value=value, allocation_epoch_proven=False)


def interval_gap(steps, save, call, address, width):
    """只核对同一块内保存后的已导出潜在覆盖，未知地址/宽度及调用都保留缺口。"""
    gaps = []
    for step in steps:
        if not save['instruction_index'] < step['instruction_index'] < call['instruction_index']:
            continue
        if step['kind'] == 'CALL':
            gaps.append('CALL_BETWEEN_SAVE_AND_SCHEDULE')
        elif step['kind'] == 'WRITE':
            other = step.get('raw_address', {})
            size = step.get('raw_bytes')
            position = other.get('byte_offset')
            same = other.get('base') == address['base']
            disjoint = same and type(position) is int and (position >= address['byte_offset'] + width or
                       type(size) is int and position + size <= address['byte_offset'])
            if not disjoint:
                gaps.append('WRITE_MAY_OVERLAP_SAVED_FIELD')
    return gaps


def _map_work_records(events, evidence, model):
    """内部使用已校验的源码观察，原始地址绝不写回通用别名或生命周期状态。"""
    offsets = model['offsets']
    width = model['owner_model']['pointer_bytes']
    delta = offsets['checker_adapter_skb_offset'] - offsets['checker_adapter_work_offset']
    functions = {(item['function_id'], item['module_id']): item for item in events if item.get('kind') == 'function'}
    edges = {(item['function_id'], item['module_id'], item['block_index'], item['instruction_index']): item
             for item in events if item.get('kind') == 'call_edge'}
    initializations = []
    schedules = []
    for record in evidence['records']:
        key = record['function_id'], record['module_id']
        function = functions[key]
        step = record['step']
        if record['role'] == 'WORK_CALLBACK_INITIALIZATION':
            raw = step.get('raw_address', {})
            callbacks = [item for item in functions.values() if item['module_id'] == key[1] and item['function'] == 'e1000e_tx_hwtstamp_work']
            if len(callbacks) != 1 or step.get('raw_bytes') != width or 'base' not in raw:
                continue
            work = dict(base=raw['base'], byte_offset=raw['byte_offset'] - offsets['checker_work_func_offset'])
            initializations.append(dict(store=record, work_address=work,
                                        adapter_base_offset=work['byte_offset'] - offsets['checker_adapter_work_offset'],
                                        receiver_origin=raw_origin(function, raw['base']), callback_function_id=callbacks[0]['function_id'],
                                        result='Unknown', runtime_instance_proven=False))
        if step['kind'] != 'CALL' or step.get('target', {}).get('name') != 'queue_work_on':
            continue
        edge = edges.get(key + (record['block_index'], step['instruction_index']), {})
        arguments = {argument['index']: argument for argument in edge.get('pointer_arguments', [])}
        address = arguments.get(2, {}).get('address', {})
        if address.get('status') != 'PARAMETER_RELATIVE':
            continue
        current = dict(base=address['root'], byte_offset=address['byte_offset'])
        if function['function'] == 'e1000e_tx_hwtstamp_work' and current == dict(base=dict(kind='PARAMETER', index=0), byte_offset=0):
            schedules.append(dict(kind='RESCHEDULE_CURRENT_CALLBACK_WORK', schedule=record, work_address=current,
                                  saved_field=None, result='Unknown', runtime_instance_proven=False))
        elif function['function'] == 'e1000_xmit_frame':
            expected = dict(base=current['base'], byte_offset=current['byte_offset'] + delta)
            steps = function['callback_flow']['blocks'][record['block_index']]['steps']
            for save in steps:
                raw = save.get('raw_address', {})
                if save['kind'] != 'WRITE' or save.get('raw_bytes') != width or save['instruction_index'] >= step['instruction_index']:
                    continue
                if any(raw.get(name) != value for name, value in expected.items()):
                    continue
                gaps = interval_gap(steps, save, step, expected, width)
                schedules.append(dict(kind='SAVE_BEFORE_SCHEDULE_IN_SAME_BLOCK', schedule=record, work_address=current,
                                      saved_field=deepcopy(save), saved_address=expected, coverage_gaps=gaps,
                                      no_exported_potential_clobber=not gaps, result='Unknown', runtime_instance_proven=False))
    pairs = []
    for init in initializations:
        for schedule in schedules:
            if init['store']['module_id'] != schedule['schedule']['module_id']:
                continue
            pairs.append(dict(initialization=init, schedule=schedule,
                              relation='COMPATIBLE_WORK_CALLBACK_AND_LAYOUT_ONLY', allocation_epoch_proven=False,
                              entry_path_cooccurrence_proven=False, no_concurrent_mutation_proven=False,
                              required=['SAME_ADAPTER_ALLOCATION_EPOCH_AT_INIT_AND_QUEUE', 'WORK_INITIALIZATION_REACHES_SCHEDULE',
                                        'QUEUE_OUTCOME_AND_CALLBACK_INVOCATION_RECORDS', 'LIVE_SKB_REFERENCE_AND_OWNER_EVIDENCE']))
    return dict(scope='SOURCE_BOUND_WORK_INITIALIZATION_QUEUE_AND_FIELD_RELATIONS_NOT_DYNAMIC_INSTANCE_PROOF',
                result='Unknown', runtime_instance_proven=False, initializations=initializations, schedules=schedules, pairs=pairs)


def analyze_work_mapping(events, model, config_hash):
    """公开入口先校验字段和源契约，再导出不同入口之间的待证明实例关系。"""
    evidence = static_evidence(events, model, config_hash)
    if evidence.get('model_validation', {}).get('result') != 'VALIDATED_HANDOFF_CONTRACT':
        return dict(result='Unknown', model_validation=evidence.get('model_validation'), pairs=[])
    result = _map_work_records(events, evidence, model)
    result['model_validation'] = evidence['model_validation']
    return result
