"""有界异步回调绑定：传递静态、新堆或句柄快照，符号 head 由后端证明。"""
from copy import deepcopy

from percpu.heap_fields import heap_identity
from percpu.symbolic_heap import materialized_pointer


MODE = 'ONE_CALLBACK_FOR_LISTED_ENQUEUE'
MAX_CALLBACKS = 4


def callback_bindings(scenario):
    """每次提交绑定一个回调；拒绝重复绑定、同一 head 重排队和无证据前提。"""
    supplied = scenario.get('deferred_callbacks', [])
    if not isinstance(supplied, list) or len(supplied) > MAX_CALLBACKS:
        raise ValueError('ASYNC_RCU_CALLBACK_LIMIT_EXCEEDED')
    invocations = {item['invocation_id']: item for item in scenario['invocations']}
    bindings = {}
    enqueue_sites = set()
    for item in supplied:
        if not isinstance(item, dict):
            raise ValueError('ASYNC_RCU_BINDING_ASSUMPTION_INVALID')
        valid_assumptions = (
            item.get('mode') == MODE
            and item.get('evidence')
            and item.get('head_lifetime') in ('ACTIVE_UNTIL_CALLBACK_COMPLETES', 'LIVE_UNTIL_OWN_CALLBACK_RECLAIMS')
            and item.get('queue_state') == 'UNQUEUED_BEFORE_LISTED_SUBMISSION'
        )
        if not valid_assumptions:
            raise ValueError('ASYNC_RCU_BINDING_ASSUMPTION_INVALID')
        callback = item.get('callback_invocation_id')
        enqueue = item.get('enqueue_invocation_id')
        site = item.get('enqueue_access_site_id')
        valid_entries = (
            callback in invocations
            and enqueue in invocations
            and callback != enqueue
            and isinstance(site, str)
            and bool(site)
        )
        if not valid_entries:
            raise ValueError('ASYNC_RCU_ENTRY_BINDING_INVALID')
        if callback in bindings or (enqueue, site) in enqueue_sites:
            raise ValueError('ASYNC_RCU_DUPLICATE_ENTRY_OR_ENQUEUE_BINDING')
        if invocations[callback].get('integer_arguments'):
            raise ValueError('ASYNC_RCU_CALLBACK_ARGUMENT_OVERRIDE')
        bindings[callback] = item
        enqueue_sites.add((enqueue, site))
    return bindings


def callback_order(invocations, bindings):
    """仅按 head 参数依赖拓扑展开，不添加“父回调返回早于子回调”的时序边。"""
    pending = list(invocations)
    emitted = set()
    ordered = []
    while pending:
        ready = [
            item
            for item in pending
            if item['invocation_id'] not in bindings
            or bindings[item['invocation_id']]['enqueue_invocation_id'] in emitted
        ]
        if not ready:
            raise ValueError('ASYNC_RCU_CALLBACK_DEPENDENCY_CYCLE')
        for item in ready:
            ordered.append(item)
            emitted.add(item['invocation_id'])
            pending.remove(item)
    return ordered


def validate_heads(signatures):
    """确切静态或新堆 head 的字节区间必须互不重叠，同一对象中独立字段可分别排队。"""
    regions = []
    for signature in signatures:
        head = signature['target']
        if head['kind'] not in ('STATIC_OBJECT', 'ALLOCATION'):
            continue
        start = head.get('byte_offset', 0)
        end = start + signature['head_bytes']
        for global_id, other_start, other_end in regions:
            identity = ('STATIC', head['global_id']) if head['kind'] == 'STATIC_OBJECT' else ('HEAP',) + heap_identity(head)
            if identity == global_id and start < other_end and other_start < end:
                raise ValueError('ASYNC_RCU_HEAD_REQUEUE_OR_OVERLAP_UNSUPPORTED')
        identity = ('STATIC', head['global_id']) if head['kind'] == 'STATIC_OBJECT' else ('HEAP',) + heap_identity(head)
        regions.append((identity, start, end))


def validate_submissions(traces, bindings):
    """每个实际提交都须绑定回调，即使当前根入口没有直接 Use 也不能漏掉子回调。"""
    expected = {
        (item['enqueue_invocation_id'], item['enqueue_access_site_id'])
        for item in bindings.values()
    }
    observed = []
    for invocation, trace in traces.items():
        for step in trace['steps']:
            if step['kind'] == 'DEFERRED_ENQUEUE':
                observed.append((invocation, step['access_site_id']))
    if len(observed) != len(set(observed)) or set(observed) != expected:
        raise ValueError('ASYNC_RCU_UNBOUND_OR_MULTIPLE_ENQUEUE')


def callback_arguments(binding, choices, invocation, expander):
    """执行提交的路径须唯一匹配；完整未提交分支按回调绑定条件排除。"""
    variants = choices.get(binding['enqueue_invocation_id'], [])
    signature = None
    for variant in variants:
        if variant.get('excluded'):
            continue
        submits = [
            step
            for step in variant.get('steps', [])
            if step['kind'] == 'DEFERRED_ENQUEUE'
            and step['access_site_id'] == binding['enqueue_access_site_id']
        ]
        if not submits:
            if variant.get('blockers') or any(step['kind'] == 'UNKNOWN' for step in variant.get('steps', [])):
                raise ValueError('ASYNC_RCU_ENQUEUE_PATH_HAS_UNMODELED_EFFECTS')
            continue
        if len(submits) != 1:
            raise ValueError('ASYNC_RCU_ENQUEUE_NOT_UNIQUE_ON_ALL_PATHS')
        submit = submits[0]
        current = {
            key: submit.get(key)
            for key in (
                'access_site_id', 'target', 'callback_id',
                'flavor', 'domain_id', 'head_bytes',
            )
        }
        if signature is not None and signature != current:
            raise ValueError('ASYNC_RCU_HEAD_OR_CALLBACK_PATH_AMBIGUOUS')
        signature = current
    if signature is None or signature['callback_id'] != invocation['function_id']:
        raise ValueError('ASYNC_RCU_CALLBACK_TARGET_MISMATCH')
    definitions = expander.by_id.get(signature['callback_id'], [])
    if len(definitions) != 1 or definitions[0]['module_id'] != invocation['module_id']:
        raise ValueError('ASYNC_RCU_CALLBACK_DEFINITION_UNAVAILABLE_OR_AMBIGUOUS')
    head = deepcopy(signature['target'])
    valid_head = (
        head.get('kind') in ('STATIC_OBJECT', 'ALLOCATION', 'HANDLE_LOAD', 'POINTER_SELECT')
        and not materialized_pointer(head)
        and head.get('byte_offset', 0) >= 0
        and head.get('byte_offset', 0) % 8 == 0
        and signature['head_bytes'] == 16
        and (head['kind'] in ('HANDLE_LOAD', 'POINTER_SELECT') or head.get('object_size', 0) >= head.get('byte_offset', 0) + signature['head_bytes'])
    )
    if not valid_head:
        raise ValueError('ASYNC_RCU_HEAD_IDENTITY_OR_LIFETIME_UNSUPPORTED')
    if head['kind'] == 'ALLOCATION':
        heap_identity(head)
        if binding['head_lifetime'] != 'LIVE_UNTIL_OWN_CALLBACK_RECLAIMS':
            raise ValueError('HEAP_CALLBACK_HEAD_LIFETIME_CONTRACT_REQUIRED')
    elif head['kind'] in ('HANDLE_LOAD', 'POINTER_SELECT'):
        if binding['head_lifetime'] != 'LIVE_UNTIL_OWN_CALLBACK_RECLAIMS':
            raise ValueError('HEAP_CALLBACK_HEAD_LIFETIME_CONTRACT_REQUIRED')
    elif binding['head_lifetime'] != 'ACTIVE_UNTIL_CALLBACK_COMPLETES':
        raise ValueError('STATIC_CALLBACK_HEAD_LIFETIME_CONTRACT_REQUIRED')
    # 只传递 head 地址；payload 仍在回调读取时按字段的实际到达定义求值。
    return [dict(type='POINTER', value=head)], signature


def callback_entries(indexed):
    """汇总注册候选及参数来源，保留缺失定义/未知回调，不自动假设它已经执行。"""
    definitions = {}
    heads = {}
    for event in indexed:
        if event['kind'] != 'function':
            continue
        definitions.setdefault(event['function_id'], []).append(event)
        trace = event.get('lifetime_trace', {})
        for path in trace.get('paths', []):
            for step in path['steps']:
                if step['kind'] == 'DEFERRED_ENQUEUE':
                    alternatives = heads.setdefault(step['access_site_id'], [])
                    if step['target'] not in alternatives:
                        alternatives.append(step['target'])
    result = []
    for event in indexed:
        if event['kind'] not in ('rcu_callback_registration', 'rcu_callback_registration_unknown'):
            continue
        matches = definitions.get(event.get('callback_id'), [])
        result.append(dict(registration=event, entry_status='UNKNOWN_REGISTRATION' if event['kind'].endswith('_unknown') else
            'EXACT_DEFINITION' if len(matches) == 1 else 'DEFINITION_MISSING' if not matches else 'DEFINITION_AMBIGUOUS',
            definition_modules=[entry['module_id'] for entry in matches],
            # 定义存在不代表函数体已支持；为后续工作保留循环/调用等原始覆盖缺口。
            body_coverage=[dict(function=entry['function'], module_id=entry['module_id'],
                raw_trace_status=entry.get('lifetime_trace', {}).get('status', 'NOT_EXPORTED'),
                reason=entry.get('lifetime_trace', {}).get('reason'),
                paths=len(entry.get('lifetime_trace', {}).get('paths', [])),
                unknown_effects=[dict(
                    reason=step.get('reason'),
                    access_site_id=step.get('access_site_id')
                )
                    for path in entry.get(
                        'lifetime_trace',
                        {}
                    ).get('paths', []) for step in path['steps'] if step['kind'] == 'UNKNOWN'],
                direct_calls=[dict(callee=step['callee'], access_site_id=step.get('access_site_id'))
                    for path in entry.get(
                        'lifetime_trace',
                        {}
                    ).get(
                        'paths',
                        []
                    ) for step in path['steps'] if step['kind'] == 'CALL']) for entry in matches],
            head_trace_status='BOUNDED_ALTERNATIVES_EXPORTED' if heads.get(event['access_site_id']) else 'BOUNDED_HEAD_TRACE_UNAVAILABLE',
            execution='REGISTRATION_CANDIDATE_ONLY',
            execution_context='UNKNOWN', parameter_binding=dict(parameter_index=0, source='SUBMITTED_HEAD_POINTER',
                head_alternatives=heads.get(event['access_site_id'], []))))
    return result
