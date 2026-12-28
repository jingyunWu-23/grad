"""有限队列/引用事件偏序：枚举所有支持的拓扑序，不把输入列表顺序当作全局执行顺序。"""
from collections import defaultdict
from copy import deepcopy

from percpu.queue_bindings import verify_queue_bound_protocol
from percpu.purge import expand_purges
from percpu.skb_protocol import validate_model, _verify_protocol_with_model_id


def event_graph(scenario):
    """线程内序号和显式同步产生边；唯一已观察出队身份可推出其入队先行关系。"""
    specification = scenario.get('event_order', {})
    if specification.get('complete_relevant_event_set') is not True:
        raise ValueError('ORDER_COMPLETE_RELEVANT_EVENT_SET_NOT_SUPPLIED')
    events = scenario.get('events')
    if not isinstance(events, list) or not 1 <= len(events) <= 12:
        raise ValueError('ORDER_EVENT_SET_EMPTY_OR_BUDGET')
    nodes = {}
    threads = defaultdict(list)
    predecessors = {}
    edges = []
    for event in events:
        identity = event.get('event_id')
        thread = event.get('thread')
        sequence = event.get('sequence')
        if not isinstance(identity, str) or not identity or identity in nodes or not isinstance(thread, str) or not thread or type(sequence) is not int or sequence < 0:
            raise ValueError('ORDER_EVENT_ID_THREAD_OR_SEQUENCE_INVALID')
        nodes[identity] = event
        predecessors[identity] = set()
        threads[thread].append((sequence, identity))

    def edge(before, after, reason):
        """所有边均绑定事件 ID，自环、未知事件和冲突线程序号不能默默忽略。"""
        if before not in nodes or after not in nodes or before == after:
            raise ValueError('ORDER_EDGE_UNKNOWN_OR_SELF_CYCLE')
        if before not in predecessors[after]:
            predecessors[after].add(before)
            edges.append(dict(before=before, after=after, reason=reason))

    for values in threads.values():
        if len({item[0] for item in values}) != len(values):
            raise ValueError('ORDER_DUPLICATE_THREAD_SEQUENCE')
        ordered = sorted(values)
        for left, right in zip(ordered, ordered[1:]):
            edge(left[1], right[1], 'THREAD_PROGRAM_ORDER')
    supplied = specification.get('before', [])
    if not isinstance(supplied, list) or len(supplied) > 64:
        raise ValueError('ORDER_EDGE_BUDGET')
    for relation in supplied:
        edge(relation['before'], relation['after'], 'SUPPLIED_HAPPENS_BEFORE')
    for identity, event in nodes.items():
        if 'observed_dequeued_object' not in event:
            continue
        obj = event['observed_dequeued_object']
        if event.get('op') != 'DEQUEUE' or not isinstance(obj, str) or not obj:
            raise ValueError('ORDER_RECORDED_RETURN_UNSUPPORTED')
        producers = [key for key, item in nodes.items() if item.get('op') == 'ENQUEUE' and
                     item.get('object') == obj and item.get('queue') == event.get('queue')]
        if len(producers) != 1:
            raise ValueError('ORDER_RECORDED_QUEUE_EPISODE_AMBIGUOUS')
        if 'expect' in event and event['expect'] != obj:
            raise ValueError('ORDER_RECORDED_RETURN_EXPECTATION_CONFLICT')
        edge(producers[0], identity, 'RECORDED_UNIQUE_DEQUEUE_IDENTITY_WITH_INITIAL_EMPTY_QUEUE')
    return nodes, predecessors, edges


def linearizations(nodes, predecessors, limit=64, step_limit=10000):
    """只在枚举确实穷尽时给出全序覆盖；预算耗尽和环都不能用空结果判安全。"""
    orders = []
    pending = [((), frozenset())]
    steps = 0
    while pending and len(orders) <= limit and steps < step_limit:
        prefix, seen = pending.pop()
        steps += 1
        if len(seen) == len(nodes):
            orders.append(prefix)
            continue
        available = sorted(key for key in nodes if key not in seen and predecessors[key] <= seen)
        for identity in reversed(available):
            pending.append((prefix + (identity,), seen | {identity}))
    truncated = bool(pending) or len(orders) > limit
    return orders[:limit], truncated, steps


def postcondition(result, query):
    """可要求所有允许顺序最终释放指定对象，避免只验证合法前缀却宣称释放完成。"""
    for identity in query.get('released_objects', []):
        if result['final_objects'].get(identity, {}).get('lifecycle') != 'RELEASED':
            return 'ORDER_REQUIRED_OBJECT_NOT_RELEASED'
    for identity, count in query.get('callback_counts', {}).items():
        if type(count) is not int or count < 0 or count > 128:
            return 'ORDER_CALLBACK_QUERY_INVALID'
        if sum(item['object'] == identity for item in result['callbacks']) != count:
            return 'ORDER_REQUIRED_CALLBACK_COUNT_NOT_MET'
    return None


def verify_event_order(scenario, model, config_hash, queue_evidence=None):
    """验证完整有限事件集的所有允许顺序；捕获完整性和外部同步真实性仍是前提。"""
    validated = validate_model(model, config_hash)
    if validated['result'] != 'VALIDATED_REVIEWED_CONTRACT':
        return dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=validated.get('reason'))
    try:
        scenario = expand_purges(scenario, ordered=False)
        nodes, predecessors, edges = event_graph(scenario)
        query = scenario.get('postcondition', {})
        if not isinstance(query, dict) or any(key not in ('released_objects', 'callback_counts') for key in query):
            raise ValueError('ORDER_POSTCONDITION_UNSUPPORTED')
        known = set(scenario['objects'])
        if not set(query.get('released_objects', [])) <= known or not set(query.get('callback_counts', {})) <= known:
            raise ValueError('ORDER_QUERY_OBJECT_UNKNOWN')
        orders, truncated, steps = linearizations(nodes, predecessors)
        if not orders:
            raise ValueError('ORDER_CYCLE_OR_ENUMERATION_BUDGET')
        checked = []
        counterexamples = []
        for order in orders:
            candidate = deepcopy(scenario)
            candidate['assumptions']['complete_event_order'] = True
            candidate['events'] = [deepcopy(nodes[identity]) for identity in order]
            for event in candidate['events']:
                if 'observed_dequeued_object' in event:
                    event['expect'] = event['observed_dequeued_object']
            if 'queue_instance_bindings' in candidate:
                result = verify_queue_bound_protocol(candidate, model, config_hash, queue_evidence or {},
                                                     _validated_model_id=validated['model_id'])
            else:
                result = _verify_protocol_with_model_id(candidate, validated['model_id'])
            reason = result.get('reason')
            if result['result'] == 'VERIFIED_LISTED_PROTOCOL':
                reason = postcondition(result, query)
            if reason or result['result'] != 'VERIFIED_LISTED_PROTOCOL':
                counterexamples.append(dict(order=list(order), reason=reason, protocol=result))
            checked.append(dict(order=list(order), result=result['result'], postcondition_failure=reason,
                                callbacks=result.get('callbacks', [])))
        after = validate_model(model, config_hash)
        if after != validated:
            raise ValueError('ORDER_MODEL_CHANGED_DURING_ENUMERATION')
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return dict(result='Unknown', verdict='Unknown', retain_candidate=True, infer_context=False, reason=str(error))
    return dict(result='VERIFIED_ALL_FINITE_ORDERS' if not truncated and not counterexamples else 'Unknown',
                verdict='Unknown', retain_candidate=True, infer_context=False, runtime_instance_proven=False,
                scope='ALL_SUPPORTED_ORDERS_OF_SUPPLIED_COMPLETE_EVENT_SET_NOT_GLOBAL_EXECUTION_CLOSURE',
                reason='ORDER_ENUMERATION_BUDGET' if truncated else 'ORDER_INSUFFICIENT_FOR_PROTOCOL_OR_QUERY' if counterexamples else None,
                derived_edges=edges, schedules_checked=len(checked), enumeration_steps=steps, truncated=truncated,
                schedules=checked, counterexamples=counterexamples,
                required=['TRUSTED_RECORDED_RETURN_IDENTITIES_IF_USED', 'COMPLETE_RELEVANT_EVENT_SET',
                          'VALID_SUPPLIED_SYNCHRONIZATION', 'RUNTIME_ROOT_AND_OBJECT_IDENTITY_EVIDENCE',
                          'REVIEWED_REFERENCE_AND_LIFETIME_CONTRACTS'])
