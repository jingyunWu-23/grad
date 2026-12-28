"""恢复队列地址与出队返回值的结构关系；不从相同字段偏移推导跨入口实例相等。"""
import hashlib
from pathlib import Path

from percpu.identity import make_id
from percpu.purge import expand_purges
from percpu.skb_protocol import verify_protocol, _verify_protocol_with_model_id


QUEUE_APIS = {
    'skb_queue_tail': 'ENQUEUE', '__skb_queue_tail': 'ENQUEUE',
    'skb_dequeue': 'DEQUEUE', '__skb_dequeue': 'DEQUEUE',
}
RELEASE_ARGUMENTS = {'consume_skb': 0, '__kfree_skb': 0, 'sk_skb_reason_drop': 1}


def root_layout_key(address):
    """类型大小和编译时文件校验和都一致才比较布局，缺失时不猜。"""
    layout = address.get('root_layout', {})
    if layout.get('status') != 'DEBUG_STRUCTURE_LAYOUT':
        return None
    algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(layout.get('source_checksum_kind'))
    path = Path(layout.get('directory', '')) / layout.get('file', '')
    try:
        if not algorithm or hashlib.new(algorithm, path.read_bytes()).hexdigest() != layout.get('source_checksum'):
            return None
    except OSError:
        return None
    return layout['name'], layout['size_bits'], str(path.resolve()), layout['source_checksum']


def queue_pointer(event, observation):
    """每个参数根保留函数/模块作用域；内联实例缺参数时只记录覆盖缺口。"""
    if observation.get('evidence') == 'DIRECT_NAME_SIGNATURE_OBSERVATION' and (
        observation.get('signature_compatible') is not True or observation.get('external_symbol') is not True
    ):
        return None, 'QUEUE_API_SIGNATURE_OR_SYMBOL_UNSUPPORTED'
    arguments = {item['index']: item for item in observation.get('pointer_arguments', [])}
    if 0 not in arguments:
        return None, 'QUEUE_ARGUMENT_NOT_RECOVERED'
    address = arguments[0].get('address', {})
    if address.get('status') != 'PARAMETER_RELATIVE':
        return None, 'QUEUE_ROOT_NOT_PARAMETER_RELATIVE'
    layout = root_layout_key(address)
    if layout is None:
        return None, 'QUEUE_ROOT_LAYOUT_NOT_BOUND'
    offset = address.get('byte_offset')
    if type(offset) is not int or offset < 0 or offset * 8 >= layout[1]:
        return None, 'QUEUE_OFFSET_OUTSIDE_ROOT_LAYOUT'
    root = address['root']
    root_identity = dict(function_id=event['function_id'], module_id=event['module_id'],
                         parameter_index=root['index'])
    return dict(root=root_identity, layout=list(layout), byte_offset=offset,
                address_space=address['address_space'], pointer=arguments[0]['value']), None


def release_bindings(event):
    """同一函数帧内按实际 SSA 值连接出队返回与释放实参，不推导最后引用条件。"""
    results = []
    dequeues = [item for item in event.get('skb_protocol_observations', [])
                if item['api'] in ('skb_dequeue', 'sock_dequeue_err_skb') and item.get('return_value') and
                item.get('external_symbol') is True and item.get('signature_compatible') is True]
    for block in event.get('callback_flow', {}).get('blocks', []):
        for step in block['steps']:
            target = step.get('target', {})
            name = target.get('name')
            if step.get('kind') != 'CALL' or target.get('kind') != 'FUNCTION' or name not in RELEASE_ARGUMENTS or target.get('local'):
                continue
            arguments = {item['index']: item['value'] for item in step.get('pointer_arguments', [])}
            for dequeue in dequeues:
                if arguments.get(RELEASE_ARGUMENTS[name]) != dequeue['return_value']:
                    continue
                results.append(dict(function=event['function'], function_id=event['function_id'],
                                    module_id=event['module_id'], dequeue=dequeue, release_api=name,
                                    release_block_index=block['index'], release_instruction_index=step['instruction_index'],
                                    evidence_status='EXACT_SSA_RETURN_PASSED_TO_RELEASE_ARGUMENT',
                                    result='Unknown', infer_context=False,
                                    required=['IF_RELEASE_CALL_EXECUTES', 'VALID_NON_POISON_SSA',
                                              'REVIEWED_RELEASE_API_BINDING', 'LAST_REFERENCE_CONDITION',
                                              'NO_INTERVENING_OBJECT_LIFETIME_END']))
    return results


def bind_queue_instances(events, limit=128):
    """生成根相等条件下的同地址候选；不同入口不会因参数序号或偏移相同自动合并。"""
    producers = []
    consumers = []
    unresolved = []
    releases = []
    for event in events:
        if event.get('kind') != 'function':
            continue
        releases.extend(release_bindings(event))
        for observation in event.get('skb_protocol_observations', []):
            role = QUEUE_APIS.get(observation['api'])
            if role is None:
                continue
            address, reason = queue_pointer(event, observation)
            identity = dict(function=event['function'], function_id=event['function_id'],
                            module_id=event['module_id'], observation=observation)
            if address is None:
                unresolved.append(dict(identity, result='Unknown', reason=reason))
                continue
            record = dict(identity, address=address)
            if role == 'ENQUEUE':
                producers.append(record)
            else:
                consumers.append(record)
    pairs = []
    overflow = 0
    for producer in producers:
        for consumer in consumers:
            left = producer['address']
            right = consumer['address']
            if any(left[key] != right[key] for key in ('layout', 'byte_offset', 'address_space')):
                continue
            if len(pairs) >= limit:
                overflow += 1
                continue
            pairs.append(dict(candidate_id=make_id('CONDITIONAL_SKB_QUEUE', producer, consumer),
                              producer=producer, consumer=consumer, result='Unknown', infer_context=False,
                              evidence_status='SAME_QUEUE_ADDRESS_IF_RUNTIME_ROOTS_EQUAL',
                              required=['SAME_LIVE_RUNTIME_ROOT_INSTANCE', 'VALID_QUEUE_API_ARGUMENTS',
                                        'RELEVANT_EVENT_ORDER', 'QUEUE_OPERATIONS_SERIALIZED',
                                        'SKB_INSTANCE_AND_REFERENCE_OWNERSHIP', 'NO_UNLISTED_QUEUE_MUTATION'],
                              interpretation='nested inline API observations may describe one operation; not distinct queue events'))
    return dict(scope='PARAMETER_RELATIVE_QUEUE_AND_SSA_RELEASE_EVIDENCE_NOT_RUNTIME_HANDOFF_PROOF',
                result='Unknown', infer_context=False, producers=producers, consumers=consumers,
                conditional_pairs=pairs, unresolved=unresolved, pair_limit=limit,
                overflow_pairs=overflow, dequeue_release_bindings=releases)


def verify_queue_bound_protocol(scenario, model, config_hash, evidence, *, _validated_model_id=None):
    """将结构候选接到离线协议，运行时根相等和实际对象实例仍须显式提供。"""
    attached = []
    try:
        scenario = expand_purges(scenario, ordered=True)
        if evidence.get('config_hash') != config_hash:
            raise ValueError('QUEUE_BINDING_CONFIG_MISMATCH')
        bindings = scenario.get('queue_instance_bindings')
        if not isinstance(bindings, list) or not bindings or len(bindings) > 16:
            raise ValueError('QUEUE_INSTANCE_BINDINGS_REQUIRED_OR_BUDGET')
        candidates = {item['candidate_id']: item for item in evidence['conditional_pairs']}
        queues = set()
        identities = set()
        for binding in bindings:
            candidate = candidates.get(binding.get('candidate_id'))
            if candidate is None:
                raise ValueError('QUEUE_BINDING_CANDIDATE_UNKNOWN_OR_OUTSIDE_BUDGET')
            if candidate['candidate_id'] != make_id('CONDITIONAL_SKB_QUEUE', candidate['producer'], candidate['consumer']):
                raise ValueError('QUEUE_BINDING_CANDIDATE_CHANGED')
            for side in ('producer', 'consumer'):
                endpoint = candidate[side]
                rebuilt, reason = queue_pointer(endpoint, endpoint['observation'])
                if reason or rebuilt != endpoint['address']:
                    raise ValueError('QUEUE_BINDING_LAYOUT_OR_ADDRESS_STALE')
            if any(candidate['producer']['address'][key] != candidate['consumer']['address'][key]
                   for key in ('layout', 'byte_offset', 'address_space')):
                raise ValueError('QUEUE_BINDING_ENDPOINT_ADDRESS_SHAPE_MISMATCH')
            queue = binding.get('queue')
            root = binding.get('root_instance')
            if queue not in scenario['queues'] or queue in queues or not isinstance(root, str) or not root:
                raise ValueError('QUEUE_BINDING_INSTANCE_IDENTITY_INVALID')
            if binding.get('same_runtime_root_assumed') is not True:
                raise ValueError('QUEUE_BINDING_RUNTIME_ROOT_EQUALITY_NOT_SUPPLIED')
            producer = binding.get('producer_actor')
            consumer = binding.get('consumer_actor')
            objects = binding.get('object_instances')
            if not isinstance(producer, str) or not producer or not isinstance(consumer, str) or not consumer:
                raise ValueError('QUEUE_BINDING_ACTOR_UNKNOWN')
            if not isinstance(objects, list) or not objects or any(item not in scenario['objects'] for item in objects):
                raise ValueError('QUEUE_BINDING_SKB_INSTANCES_NOT_SUPPLIED')
            address = candidate['producer']['address']
            identity = root, address['byte_offset'], address['address_space']
            if identity in identities:
                raise ValueError('QUEUE_BINDING_ALIASED_QUEUE_IDS')
            identities.add(identity)
            queues.add(queue)
            for event in scenario['events']:
                if event.get('queue') != queue:
                    continue
                if event.get('op') == 'ENQUEUE' and (event.get('actor') != producer or event.get('object') not in objects):
                    raise ValueError('QUEUE_BINDING_ENQUEUE_ACTOR_OR_OBJECT_MISMATCH')
                if event.get('op') == 'DEQUEUE' and event.get('actor') != consumer:
                    raise ValueError('QUEUE_BINDING_DEQUEUE_ACTOR_MISMATCH')
            attached.append(dict(queue=queue, root_instance=root, candidate_id=candidate['candidate_id'],
                                 producer_root=candidate['producer']['address']['root'],
                                 consumer_root=candidate['consumer']['address']['root'],
                                 runtime_instance_proven=False, supplied_root_equality=True))
        used = {event['queue'] for event in scenario['events'] if event.get('op') in ('ENQUEUE', 'DEQUEUE')}
        if not used <= queues:
            raise ValueError('QUEUE_BINDING_USED_QUEUE_NOT_COVERED')
    except (KeyError, TypeError, ValueError, AttributeError) as error:
        return dict(result='Unknown', verdict='Unknown', retain_candidate=True, infer_context=False,
                    reason=str(error), conditional_queue_bindings=attached)
    if _validated_model_id is not None and _validated_model_id == model.get('model_id'):
        result = _verify_protocol_with_model_id(scenario, _validated_model_id)
    else:
        result = verify_protocol(scenario, model, config_hash)
    result['conditional_queue_bindings'] = attached
    result['runtime_instance_proven'] = False
    result['binding_scope'] = 'STRUCTURE_CHECKED_RUNTIME_ROOT_EQUALITY_SUPPLIED_NOT_PROVEN'
    return result
