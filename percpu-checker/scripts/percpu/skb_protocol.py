"""源码绑定的 skb 有限队列/逻辑引用协议；不自动推定真实交接、并发序或入口上下文。"""
from collections import Counter
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

from percpu.identity import make_id
from percpu.replay import digest_file
from percpu.source_contexts import function_body
from percpu.purge import expand_purges


ASSUMPTIONS = (
    'observed_apis_resolve_to_reviewed_kernel_definitions', 'complete_event_order', 'distinct_object_and_queue_instances', 'queue_operations_serialized',
    'no_unlisted_queue_or_reference_mutation', 'references_not_saturated',
    'valid_head_state_and_destructor_socket_invariant', 'shell_allocation_valid_until_last_release', 'supplied_assignment_conditions_hold',
    'no_unlisted_destructor_mutation', 'callback_preserves_skb_shell_and_references',
)
PROBES = {
    'checker_skb_queue_push': 'skb_queue_tail',
    'checker_skb_queue_pop': 'skb_dequeue',
    'checker_skb_acquire': 'skb_get',
    'checker_skb_drop': 'consume_skb',
    'checker_skb_orphan': 'skb_orphan',
}
SUPPORT_SOURCES = (
    'include/linux/refcount.h', 'arch/x86/include/asm/atomic.h',
    'include/linux/spinlock.h', 'include/linux/spinlock_types.h',
)


def reviewed_contracts():
    """固定已审阅函数体指纹，源码仅保留同名或几个锚点不能通过。"""
    path = Path(__file__).resolve().parents[2] / 'configs/skb_protocol_contracts.json'
    return json.loads(path.read_text())['functions']


def source_contract(source, config):
    """限定实际版本/配置并逐体核对；这仍是显式 API 契约，不是原子汇编语义证明。"""
    makefile = (source / 'Makefile').read_text()
    version = tuple(int(re.search(r'^' + key + r'\s*=\s*(\d+)', makefile, re.M)[1]) for key in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL'))
    options = config.read_text().splitlines()
    if version != (7, 2, 6) or any(name not in options for name in ('CONFIG_X86_64=y', 'CONFIG_SMP=y', 'CONFIG_NET=y', 'CONFIG_INET=y')) or 'CONFIG_PREEMPT_RT=y' in options:
        raise ValueError('SKB_PROTOCOL_TARGET_OUTSIDE_REVIEWED_SCOPE')
    bodies = reviewed_contracts()
    for name, contract in bodies.items():
        body = re.sub(r'\s+', '', function_body((source / contract['source']).read_text(), name))
        if hashlib.sha256(body.encode()).hexdigest() != contract['body_sha256']:
            raise ValueError('SKB_PROTOCOL_BODY_CHANGED:' + name)
    names = sorted({item['source'] for item in bodies.values()} | set(SUPPORT_SOURCES))
    return {name: digest_file(source / name) for name in names}


def create_model(source, config, probe_source, ir, raw):
    """保存真实头文件探针及全部源契约；观察不能代替跨入口实例绑定。"""
    hashes = source_contract(source, config)
    events = [json.loads(line) for line in raw.read_text().splitlines() if line.strip()]
    observations = {}
    for name, api in PROBES.items():
        functions = [item for item in events if item.get('kind') == 'function' and item['function'] == name]
        if len(functions) != 1:
            raise ValueError('SKB_PROTOCOL_PROBE_FUNCTION_NOT_UNIQUE:' + name)
        facts = []
        for item in functions[0].get('skb_protocol_observations', []):
            if item['api'] != api:
                continue
            if item.get('evidence') == 'DIRECT_NAME_SIGNATURE_OBSERVATION':
                if item.get('signature_compatible') is True and item.get('external_symbol') is True:
                    facts.append(item)
            elif item.get('evidence') in ('DEBUG_SCOPE_ARGUMENTS_UNRESOLVED', 'DEBUG_INLINE_UNIQUE_PARAMETER_OBSERVATION'):
                path = Path(item.get('directory', '')) / item.get('file', '')
                expected = source / reviewed_contracts()[api]['source']
                algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(item.get('source_checksum_kind'))
                if algorithm and path.resolve() == expected.resolve() and hashlib.new(algorithm, expected.read_bytes()).hexdigest() == item.get('source_checksum'):
                    facts.append(item)
        if not facts:
            raise ValueError('SKB_PROTOCOL_PROBE_API_NOT_OBSERVED:' + api)
        observations[name] = facts
    model = dict(scope='REVIEWED_SKB_LOGICAL_QUEUE_REFERENCE_CONTRACTS_NOT_ATOMIC_IR_PROOF',
                 source=str(source.resolve()), config=str(config.resolve()), config_sha256=digest_file(config),
                 source_hashes=hashes, contracts=reviewed_contracts(), observations=observations)
    for name, path in [('probe_source', probe_source), ('probe_ir', ir), ('probe_raw', raw)]:
        model[name] = str(path.resolve())
        model[name + '_sha256'] = digest_file(path)
    model['model_id'] = make_id('SKB_PROTOCOL_MODEL', model)
    return model


def validate_model(model, config_hash):
    """重新验证模型标识、配置、源码和探针；失配只返回 Unknown。"""
    try:
        if not isinstance(model, dict):
            raise ValueError('SKB_PROTOCOL_MODEL_NOT_OBJECT')
        content = {key: value for key, value in model.items() if key != 'model_id'}
        if model['model_id'] != make_id('SKB_PROTOCOL_MODEL', content) or model['scope'] != 'REVIEWED_SKB_LOGICAL_QUEUE_REFERENCE_CONTRACTS_NOT_ATOMIC_IR_PROOF':
            raise ValueError('SKB_PROTOCOL_MODEL_ID_OR_SCOPE_MISMATCH')
        if model['config_sha256'] != config_hash or digest_file(model['config']) != config_hash:
            raise ValueError('SKB_PROTOCOL_CONFIG_MISMATCH')
        if model['contracts'] != reviewed_contracts() or source_contract(Path(model['source']), Path(model['config'])) != model['source_hashes']:
            raise ValueError('SKB_PROTOCOL_SOURCE_MISMATCH')
        for name in ('probe_source', 'probe_ir', 'probe_raw'):
            if digest_file(model[name]) != model[name + '_sha256']:
                raise ValueError('SKB_PROTOCOL_PROBE_CHANGED')
        rebuilt = create_model(Path(model['source']), Path(model['config']), Path(model['probe_source']), Path(model['probe_ir']), Path(model['probe_raw']))
        if rebuilt != model:
            raise ValueError('SKB_PROTOCOL_PROBE_OBSERVATIONS_MISMATCH')
    except (OSError, KeyError, TypeError, ValueError, IndexError, AttributeError) as error:
        return dict(result='Unknown', reason=str(error))
    return dict(result='VALIDATED_REVIEWED_CONTRACT', model_id=model['model_id'])


def protocol_observations(events):
    """汇总静态 API 观察，明确不从同名队列、参数或内联作用域自动配对实例。"""
    records = []
    for event in events:
        if event.get('kind') != 'function':
            continue
        for fact in event.get('skb_protocol_observations', []):
            records.append(dict(fact, function=event['function'], function_id=event['function_id'], module_id=event['module_id']))
    return dict(scope='STATIC_API_OBSERVATIONS_NOT_PROTOCOL_INSTANCE_BINDINGS', result='Unknown',
                infer_context=False, count=len(records), counts_by_api=dict(Counter(item['api'] for item in records)),
                records=records, required=['OFFLINE_OBJECT_QUEUE_INSTANCE_BINDINGS', 'COMPLETE_RELEVANT_EVENT_ORDER',
                                         'INITIAL_LOGICAL_REFERENCE_OWNERS', 'REVIEWED_TARGET_CONTRACT'])


class ProtocolState:
    """有限显式事件的 FIFO/引用所有权状态机，队列移交不会隐式增加引用。"""

    def __init__(self, scenario):
        """初始化逻辑引用而非强行读取物理 users；快速最后引用路径可能不写零。"""
        if type(scenario.get('schema_version')) is not int or scenario['schema_version'] != 1:
            raise ValueError('SKB_PROTOCOL_SCHEMA_UNSUPPORTED')
        if any(scenario.get('assumptions', {}).get(name) is not True for name in ASSUMPTIONS):
            raise ValueError('SKB_PROTOCOL_EXPLICIT_ASSUMPTIONS_REQUIRED')
        self.objects = deepcopy(scenario.get('objects', {}))
        queues = scenario.get('queues', [])
        if not self.objects or len(self.objects) > 16 or not isinstance(queues, list) or len(queues) > 16 or len(queues) != len(set(queues)):
            raise ValueError('SKB_PROTOCOL_OBJECT_OR_QUEUE_BUDGET')
        if any(not isinstance(name, str) or not name or name.startswith('@queue/') for name in list(self.objects) + queues) or set(self.objects) & set(queues):
            raise ValueError('SKB_PROTOCOL_INVALID_INSTANCE_IDENTITY')
        self.queues = {name: [] for name in queues}
        self.bindings = {}
        self.callbacks = []
        self.trace = []
        for obj in self.objects.values():
            owners = obj.get('owners')
            if not isinstance(owners, dict) or not owners or any(not isinstance(owner, str) or not owner or owner.startswith('@queue/') or type(count) is not int or count < 1 for owner, count in owners.items()):
                raise ValueError('SKB_PROTOCOL_INITIAL_REFERENCE_OWNERS_UNKNOWN')
            refs = sum(owners.values())
            if type(obj.get('references')) is not int or obj['references'] != refs or not 1 <= refs <= 1024:
                raise ValueError('SKB_PROTOCOL_INITIAL_REFERENCE_COUNT_UNKNOWN_OR_SATURATED')
            if obj.get('destructor') is not None:
                raise ValueError('SKB_PROTOCOL_INITIAL_DESTRUCTOR_MUST_BE_EXPLICITLY_ASSIGNED')
            obj.update(lifecycle='LIVE', queued=None, generation=0, destructor=None)

    def object_id(self, actor, value):
        """出队返回绑定按 actor 隔离；同名局部变量不跨入口自动合并。"""
        if isinstance(value, str) and value.startswith('$'):
            key = actor, value
            if key not in self.bindings:
                raise ValueError('SKB_PROTOCOL_LOCAL_BINDING_UNKNOWN')
            return self.bindings[key]
        return value

    def require_owner(self, actor, identity):
        """无持有引用、已释放对象和队列内借用不能冒充拥有者。"""
        if identity not in self.objects:
            raise ValueError('SKB_PROTOCOL_OBJECT_INSTANCE_UNKNOWN')
        obj = self.objects[identity]
        if obj['lifecycle'] != 'LIVE':
            raise ValueError('SKB_PROTOCOL_OBJECT_ALREADY_RELEASED')
        if obj['owners'].get(actor, 0) < 1:
            raise ValueError('SKB_PROTOCOL_ACTOR_HAS_NO_REFERENCE')
        return obj

    def drop_owner(self, obj, owner):
        """删除一份逻辑引用；队列所有权转移与引用销毁分别调用。"""
        obj['owners'][owner] -= 1
        if not obj['owners'][owner]:
            del obj['owners'][owner]

    def callback(self, identity, obj, event_id, reason):
        """回调执行时壳仍存活；orphan 清槽但不释放壳，最后引用路径随后释放。"""
        if obj['destructor'] is not None:
            self.callbacks.append(dict(event_id=event_id, object=identity, target=obj['destructor'],
                                       generation=obj['generation'], reason=reason, shell_alive_at_entry=True,
                                       logical_references=obj['references'], verdict='Unknown'))
            obj['destructor'] = None

    def apply(self, event, event_id):
        """每个操作检查实例/所有权，不支持的操作立即保留前缀并返回 Unknown。"""
        actor = event.get('actor')
        if not isinstance(actor, str) or not actor or actor.startswith('@queue/'):
            raise ValueError('SKB_PROTOCOL_ACTOR_INVALID')
        operation = event.get('op')
        identity = self.object_id(actor, event.get('object'))
        if operation == 'DEQUEUE':
            queue = event.get('queue')
            binding = event.get('result')
            if queue not in self.queues or not isinstance(binding, str) or not binding.startswith('$'):
                raise ValueError('SKB_PROTOCOL_DEQUEUE_BINDING_OR_QUEUE_UNKNOWN')
            identity = self.queues[queue][0] if self.queues[queue] else None
            if 'expect' in event and identity != event['expect']:
                raise ValueError('SKB_PROTOCOL_FIFO_INSTANCE_MISMATCH')
            if identity is not None:
                obj = self.objects[identity]
                self.queues[queue].pop(0)
                self.drop_owner(obj, '@queue/' + queue)
                obj['owners'][actor] = obj['owners'].get(actor, 0) + 1
                obj['queued'] = None
            self.bindings[actor, binding] = identity
        elif operation == 'CONSUME' and identity is None:
            pass
        else:
            obj = self.require_owner(actor, identity)
            if operation == 'SET_DESTRUCTOR':
                target = event.get('target')
                if target is not None and (not isinstance(target, str) or not re.fullmatch(r'[A-Za-z_][A-Za-z_0-9]*', target)):
                    raise ValueError('SKB_PROTOCOL_DESTRUCTOR_TARGET_UNKNOWN')
                obj['generation'] += 1
                obj['destructor'] = target
            elif operation == 'GET':
                owner = event.get('new_owner', actor)
                if not isinstance(owner, str) or not owner or owner.startswith('@queue/') or obj['references'] >= 1024:
                    raise ValueError('SKB_PROTOCOL_REFCOUNT_OVERFLOW_OR_OWNER_UNKNOWN')
                obj['owners'][owner] = obj['owners'].get(owner, 0) + 1
                obj['references'] += 1
            elif operation == 'ENQUEUE':
                queue = event.get('queue')
                if queue not in self.queues or obj['queued'] is not None:
                    raise ValueError('SKB_PROTOCOL_QUEUE_UNKNOWN_OR_ALREADY_LINKED')
                self.drop_owner(obj, actor)
                obj['owners']['@queue/' + queue] = 1
                obj['queued'] = queue
                self.queues[queue].append(identity)
            elif operation == 'CONSUME':
                self.drop_owner(obj, actor)
                obj['references'] -= 1
                if obj['references'] == 0:
                    if obj['queued'] is not None:
                        raise ValueError('SKB_PROTOCOL_LAST_RELEASE_WHILE_LINKED')
                    self.callback(identity, obj, event_id, 'LAST_LOGICAL_REFERENCE')
                    obj['lifecycle'] = 'RELEASED'
            elif operation == 'ORPHAN':
                self.callback(identity, obj, event_id, 'ORPHAN_WITH_LIVE_REFERENCES')
            else:
                raise ValueError('SKB_PROTOCOL_OPERATION_UNSUPPORTED')
        for obj in self.objects.values():
            if obj['references'] != sum(obj['owners'].values()):
                raise ValueError('SKB_PROTOCOL_REFERENCE_CONSERVATION_FAILED')
        self.trace.append(dict(event_id=event_id, operation=operation, actor=actor, object=identity,
                               references=None if identity is None else self.objects[identity]['references'],
                               lifecycle=None if identity is None else self.objects[identity]['lifecycle']))


def verify_protocol(scenario, model, config_hash):
    """完整源契约与显式离线事件都满足才验证有限协议，语义 verdict 始终 Unknown。"""
    validated = validate_model(model, config_hash)
    if validated['result'] != 'VALIDATED_REVIEWED_CONTRACT':
        return dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=validated.get('reason'), model=validated)
    return _verify_protocol_with_model_id(scenario, model['model_id'])


def _verify_protocol_with_model_id(scenario, model_id):
    """内部批量解释入口；调用者必须先验证相同模型，避免每个拓扑序重复读大探针。"""
    state = None
    try:
        scenario = expand_purges(scenario, ordered=True)
        if scenario.get('model_id') != model_id:
            raise ValueError('SKB_PROTOCOL_SCENARIO_MODEL_MISMATCH')
        events = scenario.get('events')
        if not isinstance(events, list) or len(events) > 128:
            raise ValueError('SKB_PROTOCOL_EVENT_BUDGET_OR_UNKNOWN_ORDER')
        state = ProtocolState(scenario)
        for event_id, event in enumerate(events):
            if not isinstance(event, dict):
                raise ValueError('SKB_PROTOCOL_EVENT_NOT_OBJECT')
            state.apply(event, event_id)
    except (ValueError, KeyError, TypeError, AttributeError) as error:
        return dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=str(error),
                    trace=state.trace if state else [], callbacks=state.callbacks if state else [])
    return dict(result='VERIFIED_LISTED_PROTOCOL', verdict='Unknown', retain_candidate=True, infer_context=False,
                scope='ORDERED_COMPLETE_OFFLINE_PROTOCOL_NOT_AUTOMATIC_QUEUE_DISCOVERY',
                model_id=model_id, assumptions=list(ASSUMPTIONS), trace=state.trace,
                callbacks=state.callbacks, final_objects=state.objects, final_queues=state.queues,
                physical_users_value='NOT_MODELED_LAST_REFERENCE_FASTPATH_MAY_NOT_STORE_ZERO')
