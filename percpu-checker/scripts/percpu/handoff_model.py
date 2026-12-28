"""源绑定 IDR/工作字段交接模型；目标 offsetof 探针不证明运行时对象身份。"""
import hashlib
import json
from pathlib import Path
import re

from percpu.identity import make_id
from percpu.ownership_model import validate_model as validate_owner, probe_integer
from percpu.replay import digest_file
from percpu.source_contexts import function_body


PROBES = {'adapter': ('checker_adapter_skb_offset', 'checker_adapter_work_offset', 'checker_work_func_offset'),
          'idr': ('checker_ack_idr_offset', 'checker_ack_lock_offset', 'checker_skb_cb_offset') + tuple(
              f'checker_status_{field}_byte_{index}' for field in ('idr', 'id') for index in range(8))}


def source_snapshot(source):
    """固定生产、正常消费、失败清理及销毁路径函数体和关联头文件。"""
    contracts = json.loads((Path(__file__).resolve().parents[2] / 'configs/handoff_contracts.json').read_text())['functions']
    names = {entry['source'] for entry in contracts.values()} | {'lib/idr.c', 'include/linux/idr.h', 'kernel/workqueue.c', 'include/linux/workqueue.h', 'include/net/mac80211.h'}
    for name, entry in contracts.items():
        body = re.sub(r'\s+', '', function_body((source / entry['source']).read_text(), name))
        if hashlib.sha256(body.encode()).hexdigest() != entry['body_sha256']:
            raise ValueError('HANDOFF_REVIEWED_BODY_CHANGED:' + name)
    for directory in ('net/mac80211', 'drivers/net/ethernet/intel/e1000e'):
        names.update(str(path.relative_to(source)) for path in (source / directory).glob('*.h'))
    return {name: digest_file(source / name) for name in sorted(names)}


def create_model(owner, config_hash, probes):
    """合并两份真实目标头文件探针；字段偏移不能从宿主或惯例推测。"""
    if validate_owner(owner, config_hash)['result'] != 'VALIDATED_OWNER_FIELD_CONTRACT':
        raise ValueError('HANDOFF_OWNER_MODEL_INVALID')
    if {probe['family'] for probe in probes} != set(PROBES) or len(probes) != 2:
        raise ValueError('HANDOFF_PROBE_FAMILIES_REQUIRED')
    offsets = {}
    evidence = []
    for probe in probes:
        events = [json.loads(line) for line in Path(probe['raw']).read_text().splitlines()]
        for name in PROBES[probe['family']]:
            offsets[name] = probe_integer(events, name)
        evidence.append(dict(family=probe['family'], artifacts={name: dict(path=str(Path(probe[name]).resolve()), sha256=digest_file(probe[name]))
                                                                 for name in ('source', 'ir', 'raw')}))
    images = {field: bytes(offsets[f'checker_status_{field}_byte_{index}'] for index in range(8)) for field in ('idr', 'id')}
    occupied = [index for image in images.values() for index, value in enumerate(image) if value]
    if not occupied:
        raise ValueError('STATUS_PROBE_EMPTY_BITFIELD')
    word_offset = min(occupied) // 4 * 4
    if max(occupied) >= word_offset + 4:
        raise ValueError('STATUS_BITFIELDS_OUTSIDE_ONE_WORD')
    masks = {field: int.from_bytes(image[word_offset:word_offset + 4], 'little') for field, image in images.items()}
    if not masks['id'] or not masks['idr']:
        raise ValueError('STATUS_PROBE_ZERO_MASK')
    shift = (masks['id'] & -masks['id']).bit_length() - 1
    if masks['id'] >> shift != 0x1fff or masks['idr'] & (masks['idr'] - 1) or masks['idr'] & masks['id']:
        raise ValueError('STATUS_MASKS_OUTSIDE_REVIEWED_13BIT_ID_LAYOUT')
    status_layout = dict(word_offset=word_offset, skb_word_offset=offsets['checker_skb_cb_offset'] + word_offset,
                         id_mask=masks['id'], id_shift=shift, idr_mask=masks['idr'], word_bits=32)
    result = dict(scope='REVIEWED_FINITE_HANDOFFS_NOT_AUTHENTICATED_RUNTIME_CAPTURE', config_hash=config_hash,
                  status_layout=status_layout, owner_model=owner, source_hashes=source_snapshot(Path(owner['source'])), offsets=offsets, probes=evidence)
    result['model_id'] = make_id('HANDOFF_MODEL', result)
    return result


def validate_model(model, config_hash):
    """重新核对源契约和全部探针，修改 JSON 偏移后重算 ID 也不能绕过检查。"""
    try:
        content = {key: value for key, value in model.items() if key != 'model_id'}
        if model['model_id'] != make_id('HANDOFF_MODEL', content) or model['config_hash'] != config_hash:
            raise ValueError('HANDOFF_MODEL_ID_OR_CONFIG_MISMATCH')
        probes = []
        for probe in model['probes']:
            for artifact in probe['artifacts'].values():
                if digest_file(artifact['path']) != artifact['sha256']:
                    raise ValueError('HANDOFF_PROBE_CHANGED')
            probes.append(dict(family=probe['family'], **{key: value['path'] for key, value in probe['artifacts'].items()}))
        if create_model(model['owner_model'], config_hash, probes) != model:
            raise ValueError('HANDOFF_SOURCE_OR_OFFSETS_CHANGED')
    except (OSError, KeyError, TypeError, ValueError, AttributeError) as error:
        return dict(result='Unknown', reason=str(error))
    return dict(result='VALIDATED_HANDOFF_CONTRACT', model_id=model['model_id'])


def static_evidence(events, model, config_hash):
    """导出真实调用、参数和 work 相对字段证据；基对象相等和路径顺序仍须复核。"""
    validation = validate_model(model, config_hash)
    if validation['result'] != 'VALIDATED_HANDOFF_CONTRACT':
        return dict(result='Unknown', model_validation=validation, records=[])
    source = Path(model['owner_model']['source'])
    contracts = json.loads((Path(__file__).resolve().parents[2] / 'configs/handoff_contracts.json').read_text())['functions']
    records = []
    delta = model['offsets']['checker_adapter_skb_offset'] - model['offsets']['checker_adapter_work_offset']
    for function in events:
        if function.get('kind') != 'function':
            continue
        candidates = {entry['source'] for entry in contracts.values()}
        expected = Path(function.get('source', '')).resolve()
        if expected not in {(source / name).resolve() for name in candidates}:
            continue
        algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(function.get('source_checksum_kind'))
        if not algorithm or Path(function.get('source', '')).resolve() != expected.resolve() or hashlib.new(algorithm, expected.read_bytes()).hexdigest() != function.get('source_checksum'):
            continue
        for block in function.get('callback_flow', {}).get('blocks', []):
            for step in block['steps']:
                role = None
                if step['kind'] == 'CALL' and step.get('target', {}).get('name') in ('idr_alloc', 'idr_remove', 'skb_clone_sk', 'queue_work_on', 'cancel_work_sync', 'skb_tstamp_tx', 'skb_complete_wifi_ack'):
                    role = 'SOURCE_BOUND_HANDOFF_CALL'
                raw = step.get('raw_address', {})
                if function['function'] == 'e1000e_tx_hwtstamp_work' and raw.get('base') == dict(kind='PARAMETER', index=0) and raw.get('byte_offset') == delta:
                    role = 'WORK_RELATIVE_SKB_FIELD'
                if step.get('object_type') == 'struct.e1000_adapter' and step.get('offset') == model['offsets']['checker_adapter_skb_offset']:
                    role = 'ADAPTER_SKB_FIELD'
                if step['kind'] == 'WRITE' and step.get('raw_value', {}).get('kind') == 'FUNCTION' and step['raw_value'].get('name') == 'e1000e_tx_hwtstamp_work':
                    role = 'WORK_CALLBACK_INITIALIZATION'
                if role:
                    records.append(dict(role=role, reviewed_function_body=function['function'] in contracts, function=function['function'], function_id=function['function_id'], module_id=function['module_id'],
                                        block_index=block['index'], step=step, result='Unknown', runtime_instance_proven=False))
    return dict(result='Unknown', model_validation=validation, work_relative_skb_offset=delta, records=records,
                required=['SAME_RECEIVER_ALLOCATION_EPOCH', 'FEASIBLE_PUBLISH_TO_READ_PATH', 'NO_CONCURRENT_OVERWRITE_OR_FREE'])
