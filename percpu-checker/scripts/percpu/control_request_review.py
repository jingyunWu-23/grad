"""复核 __preempt_count 离线请求的输入完整性，不凭 API 名称构造受支持不变量。"""
import hashlib
import json
from pathlib import Path

from percpu.model_interface import schema_validate, validate_response
from percpu.replay import digest_file


def review_control_request(request, accesses, entities):
    """逐 ID 校验字段、操作和源码；缺计数转移协议时显式返回语义 Unknown。"""
    schema_validate(request, 'q3_invariant', 'input')
    allowed = request['allowed_entities']
    if len(allowed['field_ids']) != 1:
        raise ValueError('CONTROL_REVIEW_SINGLE_FIELD_REQUIRED')
    field_id = allowed['field_ids'][0]
    if request['entity_catalog'][field_id].get('width') != 32 or entities.get(field_id, {}).get('width') != 32:
        raise ValueError('CONTROL_REVIEW_32BIT_FIELD_REQUIRED')
    evidence = []
    missing_updates = []
    operations = []
    for identifier in allowed['access_event_ids']:
        exported = request['entity_catalog'][identifier]
        event = accesses.get(identifier)
        if not event or event.get('symbol') != '__preempt_count' or event.get('resource_id') != request['resource_id']:
            raise ValueError('CONTROL_REVIEW_RESOURCE_BINDING_MISMATCH')
        for key in ('field_id', 'function_id', 'source_location_id'):
            if event.get(key) != exported.get(key):
                raise ValueError('CONTROL_REVIEW_ACCESS_IDENTITY_MISMATCH')
        operation = exported.get('operation')
        if operation not in ('READ', 'RMW') or event.get('operation', '').upper() != operation:
            raise ValueError('CONTROL_REVIEW_OPERATION_UNSUPPORTED')
        location_id = exported['source_location_id']
        location = entities.get(location_id, {})
        described = request['entity_catalog'][location_id]
        if location.get('kind') != 'SOURCE_LOCATION':
            raise ValueError('CONTROL_REVIEW_SOURCE_ENTITY_MISSING')
        path = (Path(location['directory']) / location['file']).resolve()
        if path != Path(described['file']).resolve() or location['line'] != described['line']:
            raise ValueError('CONTROL_REVIEW_SOURCE_IDENTITY_MISMATCH')
        algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(location.get('checksum_kind'))
        if not algorithm or hashlib.new(algorithm, path.read_bytes()).hexdigest() != location.get('checksum'):
            raise ValueError('CONTROL_REVIEW_SOURCE_CHECKSUM_MISMATCH')
        lines = path.read_text().splitlines()
        if not 1 <= location['line'] <= len(lines) or lines[location['line'] - 1].strip() != described['source_code']:
            raise ValueError('CONTROL_REVIEW_SOURCE_TEXT_MISMATCH')
        evidence.append(dict(access_event_id=identifier, operation=operation, path=str(path),
            line=location['line'], sha256=digest_file(path), source_code=described['source_code']))
        operations.append(operation)
        if operation == 'RMW' and 'value_expression' not in exported and 'constant_value' not in exported:
            missing_updates.append(identifier)
    if 'READ' not in operations or 'RMW' not in operations:
        raise ValueError('CONTROL_REVIEW_READ_AND_UPDATE_REQUIRED')
    response = {key: request[key] for key in ('schema_version', 'analysis_run_id', 'resource_id', 'task_type')}
    response.update(function_ids=list(allowed['function_ids']), invariants=[], overall_status='UNKNOWN',
        uncertainties=['COUNTER_UPDATE_TRANSITIONS_AND_BIT_MASK_PROTOCOL_NOT_BOUND',
                       'TASK_IRQ_ENTRY_EXIT_BALANCE_AND_INITIAL_STATE_NOT_PROVEN'])
    validation = validate_response(request, json.dumps(response))
    if validation.get('code') != 'SEMANTIC_UNKNOWN' or validation.get('retain_candidate') is not True:
        raise ValueError('CONTROL_REVIEW_UNKNOWN_RESPONSE_VALIDATION_FAILED')
    return dict(response=response, validation=validation, source_evidence=evidence,
        missing_rmw_transition_event_ids=missing_updates, supported_invariant_produced=False,
        verdict='Unknown', runtime_instance_evidence=False)
