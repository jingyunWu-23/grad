"""目标字段布局与已审阅 owner/clone/socket/file 契约，不把字段吻合当作运行时对象相等。"""
import hashlib
import json
from pathlib import Path
import re

from percpu.identity import make_id
from percpu.replay import digest_file
from percpu.skb_protocol import validate_model as validate_skb_model
from percpu.source_contexts import function_body


FIELDS = {
    'skb_owner': ('struct.sk_buff', 'checker_skb_sk_offset'),
    'skb_destructor': ('struct.sk_buff', 'checker_skb_destructor_offset'),
    'socket_core': ('struct.socket', 'checker_socket_sk_offset'),
    'file_socket': ('struct.file', 'checker_file_private_offset'),
    'file_ops': ('struct.file', 'checker_file_ops_offset'),
}
SUPPORT = ('include/net/sock.h', 'include/linux/fs.h', 'include/linux/net.h', 'include/linux/file.h')


def contracts():
    """完整函数体指纹固定，clone 清空 owner 与普通 header copy 保留目标字段不能混淆。"""
    path = Path(__file__).resolve().parents[2] / 'configs/ownership_contracts.json'
    return json.loads(path.read_text())['functions']


def source_snapshot(source):
    """校验审阅体并绑定关联头文件，未声称自动证明整个 fd/网络关闭实现。"""
    for name, entry in contracts().items():
        body = re.sub(r'\s+', '', function_body((source / entry['source']).read_text(), name))
        if hashlib.sha256(body.encode()).hexdigest() != entry['body_sha256']:
            raise ValueError('OWNERSHIP_REVIEWED_BODY_CHANGED:' + name)
    names = {entry['source'] for entry in contracts().values()} | set(SUPPORT)
    return {name: digest_file(source / name) for name in sorted(names)}


def probe_integer(events, name):
    """只接受唯一函数的精确常量返回，不从宿主结构或惯用偏移猜目标字段。"""
    functions = [event for event in events if event.get('kind') == 'function' and event['function'] == name]
    if len(functions) != 1:
        raise ValueError('OWNERSHIP_PROBE_NOT_UNIQUE:' + name)
    value = functions[0].get('lifetime_trace', {}).get('return_integer')
    if type(value) is not int or value < 0 or value >= 2 ** 20:
        raise ValueError('OWNERSHIP_PROBE_INTEGER_NOT_EXACT:' + name)
    return value


def create_model(source, config, probe_source, ir, raw, skb_model):
    """同时绑定 skb 契约、目标 offsetof 探针及 owner 语义所需源快照。"""
    config_hash = digest_file(config)
    if validate_skb_model(skb_model, config_hash)['result'] != 'VALIDATED_REVIEWED_CONTRACT':
        raise ValueError('OWNERSHIP_SKB_MODEL_INVALID')
    if source.resolve() != Path(skb_model['source']).resolve():
        raise ValueError('OWNERSHIP_SOURCE_ROOT_MISMATCH')
    events = [json.loads(line) for line in raw.read_text().splitlines() if line.strip()]
    fields = {role: dict(object_type=kind, offset=probe_integer(events, name)) for role, (kind, name) in FIELDS.items()}
    width = probe_integer(events, 'checker_owner_pointer_bytes')
    if width != 8:
        raise ValueError('OWNERSHIP_POINTER_WIDTH_OUTSIDE_TARGET')
    result = dict(scope='SOURCE_BOUND_FIELDS_AND_LOGICAL_ALLOCATION_EPOCHS_NOT_COMPLETE_NETWORK_FREE_PROOF',
                  source=str(source.resolve()), config_hash=config_hash, source_hashes=source_snapshot(source),
                  contracts=contracts(), pointer_bytes=width, fields=fields, skb_model=skb_model)
    for name, path in [('probe_source', probe_source), ('probe_ir', ir), ('probe_raw', raw)]:
        result[name] = str(path.resolve())
        result[name + '_sha256'] = digest_file(path)
    result['model_id'] = make_id('OWNERSHIP_MODEL', result)
    return result


def validate_model(model, config_hash):
    """字段常量、所有契约、源码和探针都需一致，不能只重算模型 ID 绕过漂移。"""
    try:
        if not isinstance(model, dict):
            raise ValueError('OWNERSHIP_MODEL_NOT_OBJECT')
        content = {key: value for key, value in model.items() if key != 'model_id'}
        if model['model_id'] != make_id('OWNERSHIP_MODEL', content) or model['config_hash'] != config_hash:
            raise ValueError('OWNERSHIP_MODEL_ID_OR_CONFIG_MISMATCH')
        for name in ('probe_source', 'probe_ir', 'probe_raw'):
            if digest_file(model[name]) != model[name + '_sha256']:
                raise ValueError('OWNERSHIP_PROBE_CHANGED')
        rebuilt = create_model(Path(model['source']), Path(model['skb_model']['config']),
                               Path(model['probe_source']), Path(model['probe_ir']), Path(model['probe_raw']), model['skb_model'])
        if rebuilt != model:
            raise ValueError('OWNERSHIP_SOURCE_OR_LAYOUT_CHANGED')
    except (OSError, KeyError, ValueError, TypeError, AttributeError) as error:
        return dict(result='Unknown', reason=str(error))
    return dict(result='VALIDATED_OWNER_FIELD_CONTRACT', model_id=model['model_id'])


def field_evidence(events, model, config_hash):
    """提取真实 IR 中带类型的 owner/文件字段读写，仍要求同接收对象与到达证明。"""
    validated = validate_model(model, config_hash)
    if validated['result'] != 'VALIDATED_OWNER_FIELD_CONTRACT':
        return dict(result='Unknown', model_validation=validated, records=[])
    records = []
    for function in events:
        if function.get('kind') != 'function':
            continue
        for block in function.get('callback_flow', {}).get('blocks', []):
            for step in block['steps']:
                if step['kind'] not in ('LOAD', 'WRITE') or 'object_type' not in step:
                    continue
                for role, field in model['fields'].items():
                    if step['object_type'] != field['object_type'] or step.get('offset') != field['offset']:
                        continue
                    records.append(dict(role=role, function=function['function'], function_id=function['function_id'],
                                        module_id=function['module_id'], block_index=block['index'], step=step,
                                        access_width_status='POINTER_WIDTH' if step['kind'] == 'LOAD' or step.get('bytes') == model['pointer_bytes'] else 'PARTIAL_OR_UNKNOWN_WRITE',
                                        result='Unknown', required=['PATH_REACHES_ACCESS', 'SAME_RECEIVER_ALLOCATION_EPOCH',
                                                                  'WRITE_REACHES_READ_WITHOUT_ALIAS_OVERWRITE', 'ALLOCATION_STILL_LIVE']))
    return dict(scope='TYPED_IR_FIELD_ACCESS_EVIDENCE_NOT_AUTOMATIC_RUNTIME_ALIAS', result='Unknown',
                infer_context=False, model_validation=validated, fields=model['fields'], records=records)
