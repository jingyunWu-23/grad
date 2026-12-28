"""在线/离线共用的响应校验器；结构、ID、证据和类型失败均保留静态候选。"""
import json
from pathlib import Path
from typing import Protocol

from jsonschema import Draft202012Validator, ValidationError

from percpu.predicates import PredicateError, compile_predicate

SCHEMAS = Path(__file__).resolve().parents[2] / 'schemas'


class ModelProvider(Protocol):
    """定义语义提供者的文本响应接口，不预设在线模型。"""
    def respond(self, request: dict) -> str:
        """返回待验证的原始响应文本，不将提供者输出视为可信结论。"""
        ...


class OfflineProvider:
    """读取显式指定的离线响应，身份与内容仍需后续验证。"""
    def __init__(self, response_path):
        """保存响应文件路径，不在构造时默认接受内容。"""
        self.response_path = Path(response_path)

    def respond(self, request):
        """返回待验证的原始响应文本，不将提供者输出视为可信结论。"""
        return self.response_path.read_text()


def strict_json(text):
    """拒绝重复键及非有限数字，避免同一输入出现多种解释。"""
    def pairs(items):
        """逐键拒绝重复 JSON 成员，防止覆盖身份或证据字段。"""
        result = {}
        for key, value in items:
            if key in result:
                raise ValueError('duplicate JSON key: ' + key)
            result[key] = value
        return result

    def invalid(value):
        """拒绝 NaN 与无穷大等不属于严格 JSON 的数字。"""
        raise ValueError('non-finite JSON number: ' + value)

    return json.loads(text, object_pairs_hook=pairs, parse_constant=invalid)


def schema_validate(value, prefix, direction):
    """按任务与方向选择本地 schema，先验证结构再解释语义。"""
    schema = json.loads((SCHEMAS / f'{prefix}_{direction}.schema.json').read_text())
    Draft202012Validator(schema).validate(value)


class ReferenceError(ValueError):
    """表示实体、运行、资源或实际访问绑定失配。"""
    pass


def validate_response(request, raw):
    """依次核验结构、身份、实际访问证据与谓词类型，语义不足仍保留候选。"""
    def failure(code, reason):
        """返回可诊断的拒绝原因，拒绝响应不能自动排除静态候选。"""
        return {'accepted': False, 'code': code, 'reason': reason,
                'verdict': 'Unknown', 'retain_candidate': True}
    prefix = 'q1_migration' if request.get('task_type') == 'percpu_migration_context_analysis' else 'q3_invariant'
    try:
        schema_validate(request, prefix, 'input')
        evidence = request.get('analysis_evidence')
        if evidence is not None:
            if evidence['analysis_run_id'] != request['analysis_run_id']:
                raise ValueError('analysis evidence run mismatch')
            if not set(evidence['observation_event_ids']) <= set(request['allowed_entities']['access_event_ids']):
                raise ValueError('analysis evidence observation outside allowed entities')
        response = strict_json(raw)
        if prefix == 'q3_invariant' and isinstance(response, dict) and isinstance(response.get('invariants'), list) and len(response['invariants']) > 1:
            # 先校验公共信封，再逐条检查；一个坏谓词不吞掉其他独立有效候选。
            schema_validate(dict(response, invariants=[]), prefix, 'output')
            if len(response['invariants']) > 128:
                raise ValueError('invariant batch limit exceeded')
            return validate_invariant_batch(request, response)
        schema_validate(response, prefix, 'output')
    except ValidationError as error:
        # 不格式化完整不可信实例，深嵌套响应可能使错误的 pretty-print 再次递归溢出。
        return failure('SCHEMA_INVALID', 'schema validation failed: ' + str(error.validator))
    except (ValueError, RecursionError) as error:
        return failure('SCHEMA_INVALID', str(error))
    try:
        catalog = request['entity_catalog']
        allowed = request['allowed_entities']

        def reference(entity_id, kind):
            """核验实体位于允许集合并属于当前运行与资源。"""
            if entity_id not in allowed[kind.lower() + '_ids']:
                raise ReferenceError('ID outside allowed set: ' + entity_id)
            entity = catalog.get(entity_id)
            if not entity or entity['kind'] != kind.upper() or entity['analysis_run_id'] != request['analysis_run_id']:
                raise ReferenceError('entity kind/run mismatch: ' + entity_id)
            if kind != 'resource' and entity.get(
                'resource_id',
                request['resource_id']
            ) != request['resource_id']:
                raise ReferenceError('resource mismatch: ' + entity_id)
            return entity

        for kind, ids in allowed.items():
            for entity_id in ids:
                reference(entity_id, kind[:-4])
        for key in ('analysis_run_id', 'resource_id', 'task_type'):
            if response[key] != request[key]:
                raise ReferenceError('request identity mismatch: ' + key)
        reference(response['resource_id'], 'resource')
        native = request.get('protocol_evidence', {}).get('native_static_evidence', {})
        for binding in native.get('region_accesses', []):
            access = reference(binding['access_event_id'], 'access_event')
            reference(binding['function_id'], 'function')
            operation = 'WRITE' if binding['role'].endswith('WRITE') else 'READ'
            if (access.get('function_id') != binding['function_id'] or
                    access.get('access_site_id') != binding['access_site_id'] or access['operation'] != operation):
                raise ReferenceError('native protocol access binding mismatch')

        def evidence(item):
            """确认函数、字段、源码位置和操作均对应同一实际访问事件。"""
            access = reference(item['access_event_id'], 'access_event')
            for key, kind in [('function_id', 'function'), ('field_id', 'field'),
                              ('source_location_id', 'source_location')]:
                reference(item[key], kind)
                if access.get(key) != item[key]:
                    raise ReferenceError('access evidence binding mismatch: ' + key)
            if access.get('operation') != item['operation']:
                raise ReferenceError('access operation mismatch')
            return access

        if prefix == 'q1_migration':
            if response['acquire_id'] != request['acquire_id'] or set(response['use_event_ids']) != set(request['use_event_ids']):
                raise ReferenceError('acquire/use chain mismatch')
            reference(response['acquire_id'], 'acquire')
            for event_id in response['use_event_ids']:
                if reference(event_id, 'access_event').get('acquire_id') != response['acquire_id']:
                    raise ReferenceError('use not derived from acquisition')
            for item in response['evidence']:
                evidence(item)
                if item['access_event_id'] not in response['use_event_ids']:
                    raise ReferenceError('evidence outside acquire/use chain')
            supported = response['result']['classification'] != 'UNKNOWN' and bool(response['evidence'])
        else:
            for function in response['function_ids']:
                reference(function, 'function')
            supported = bool(response['invariants'])
            for invariant in response['invariants']:
                fields = invariant['related_field_ids']
                widths = {}
                for field in fields:
                    entity = reference(field, 'field')
                    if 'width' not in entity:
                        raise PredicateError('field scalar width unavailable')
                    widths[field] = entity['width']
                observed = set()
                executions = set()
                snapshots = {}
                for event_id in invariant['observation_event_ids']:
                    access = reference(event_id, 'access_event')
                    if access['operation'] not in (
                        'READ',
                        'RMW'
                    ) or access['function_id'] not in response['function_ids']:
                        raise ReferenceError('observation must be a read in the function set')
                    execution = access.get('access_execution_id', event_id)
                    if execution in executions:
                        raise ReferenceError('one actual read cannot observe multiple mutually exclusive target bindings')
                    executions.add(execution)
                    observed.add(access['field_id'])
                    snapshots[event_id] = ('observation_' + str(len(snapshots)), widths.get(access['field_id']), access['field_id'])
                for item in invariant['supporting_evidence']:
                    evidence(item)
                    if item['function_id'] not in response['function_ids'] or item['field_id'] not in fields:
                        raise ReferenceError('evidence outside invariant fields/functions')
                if observed != set(fields):
                    raise ReferenceError('all predicate fields require actual observation events')
                _, kind, referenced = compile_predicate(invariant['predicate_ast'], widths,
                                                        {
                                                            field: 'f' + str(i) for i,
                                                            field in enumerate(fields)
                                                        }, snapshots)
                if kind != 'bool' or referenced != set(fields):
                    raise PredicateError('predicate must be boolean and match related fields')
                supported &= invariant['semantic_status'] == 'SUPPORTED' and bool(invariant['supporting_evidence'])
    except (ReferenceError, KeyError) as error:
        return failure('REFERENCE_INVALID', str(error))
    except (PredicateError, RecursionError) as error:
        return failure('PREDICATE_INVALID', str(error))
    if not supported:
        return failure('SEMANTIC_UNKNOWN', 'no supported semantic evidence')
    return {'accepted': True, 'code': 'VALIDATED_CANDIDATE', 'response': response,
            'verdict': 'Unknown', 'retain_candidate': True}


def validate_invariant_batch(request, response):
    """逐不变量保留原始序号、拒绝原因及独立响应；重复身份不能混为同一条证明。"""
    identifiers = [item.get('invariant_id') if isinstance(item, dict) else None for item in response['invariants']]
    results = []
    accepted = []
    for ordinal, invariant in enumerate(response['invariants']):
        identifier = identifiers[ordinal]
        if isinstance(identifier, str) and identifiers.count(identifier) > 1:
            checked = dict(accepted=False, code='DUPLICATE_INVARIANT_ID', reason='invariant identity is not unique',
                           verdict='Unknown', retain_candidate=True)
        else:
            checked = validate_response(request, json.dumps(dict(response, invariants=[invariant])))
        results.append(dict(invariant_index=ordinal, invariant_id=identifier, validation=checked))
        if checked['accepted']:
            accepted.append(invariant)
    return dict(accepted=bool(accepted), code='VALIDATED_CANDIDATES' if len(accepted) == len(results) else
                'PARTIALLY_VALIDATED_CANDIDATES' if accepted else 'NO_VALIDATED_INVARIANTS',
                response=dict(response, invariants=accepted), invariant_results=results,
                original_invariant_count=len(results), verdict='Unknown', retain_candidate=True)


def run_offline(request_path, response_path, output):
    """保存原始输入、响应和验证结果，支持离线复核与追溯。"""
    request = strict_json(Path(request_path).read_text())
    raw = OfflineProvider(response_path).respond(request)
    result = validate_response(request, raw)
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    (output / 'input.json').write_text(json.dumps(request, ensure_ascii=False, indent=2))
    (output / 'llm_output.json').write_text(raw)
    (output / 'validation.json').write_text(json.dumps(result, ensure_ascii=False, indent=2))
    return result
