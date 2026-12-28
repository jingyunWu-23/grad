"""沿真实直接调用实参传播队列根；同一来源表达式不等于不同调用中的同一分配实例。"""
from collections import defaultdict
import json


class RootProvenance:
    """保留参数边界、字段读取和调用返回快照，不按变量名或字段位置猜跨入口身份。"""

    def __init__(self, events, depth=6, paths=16):
        """每个根使用独立预算，重复定义和不可见调用者不默认为不存在。"""
        self.depth = depth
        self.paths = paths
        self.functions = {}
        self.definitions = defaultdict(list)
        self.callers = defaultdict(list)
        for event in events:
            if event.get('kind') == 'function':
                key = event['function_id'], event['module_id']
                self.functions[key] = event
                self.definitions[event['function_id']].append(event)
            elif event.get('kind') == 'call_edge':
                self.callers[event.get('callee_id')].append(event)

    def opaque_origin(self, key, value, offset):
        """相同 SSA 读取可以标识同一帧快照，重复读取同一字段不能跨快照合并。"""
        function = self.functions.get(key, {})
        kind = 'OPAQUE_SSA_SNAPSHOT'
        detail = {}
        for block in function.get('callback_flow', {}).get('blocks', []):
            for step in block['steps']:
                if step.get('result') != value:
                    continue
                if step['kind'] == 'LOAD':
                    kind = 'FIELD_READ_SNAPSHOT'
                    detail = {name: step[name] for name in ('object', 'offset') if name in step}
                elif step['kind'] == 'CALL':
                    kind = 'CALL_RETURN_SNAPSHOT'
                    detail = dict(target=step.get('target'))
                detail.update(block_index=block['index'], instruction_index=step['instruction_index'])
        return dict(kind=kind, function_id=key[0], module_id=key[1], value=value,
                    root_offset=offset, snapshot_detail=detail)

    def origins(self, endpoint, *, parameter_index=None, initial_offset=0):
        """仅沿模块/符号唯一的直接调用传播，根偏移按实际 GEP 累加。"""
        root = endpoint['address']['root']
        initial = root['function_id'], root['module_id']
        parameter = root['parameter_index'] if parameter_index is None else parameter_index
        pending = [(initial, parameter, initial_offset, [], {initial})]
        result = []
        overflow = False
        while pending and len(result) < self.paths:
            key, parameter, offset, chain, active = pending.pop()
            incoming = []
            ambiguous = False
            for edge in self.callers[key[0]]:
                if edge.get('callee_defined'):
                    if edge['module_id'] != key[1]:
                        continue
                elif len(self.definitions[key[0]]) != 1:
                    ambiguous = True
                    continue
                incoming.append(edge)
            boundary = dict(kind='PARAMETER_BOUNDARY', function_id=key[0], module_id=key[1],
                            parameter_index=parameter, root_offset=offset)
            if len(chain) >= self.depth or not incoming:
                result.append(dict(origin=boundary, calls=chain,
                                   reason='ROOT_CALL_DEPTH_BOUND' if incoming else 'ROOT_CALLER_AMBIGUOUS' if ambiguous else 'ROOT_OUTSIDE_VISIBLE_CALLERS'))
                continue
            for edge in incoming:
                parent = edge['function_id'], edge['module_id']
                call = {name: edge[name] for name in ('function', 'function_id', 'module_id', 'callee', 'block_index', 'instruction_index')}
                chain_next = chain + [call]
                arguments = {item['index']: item for item in edge.get('pointer_arguments', [])}
                argument = arguments.get(parameter)
                if argument is None:
                    result.append(dict(origin=boundary, calls=chain_next, reason='ROOT_POINTER_ARGUMENT_NOT_EXPORTED'))
                    continue
                address = argument.get('address', {})
                if parent in active:
                    result.append(dict(origin=boundary, calls=chain_next, reason='ROOT_RECURSION_BOUND'))
                elif address.get('status') == 'PARAMETER_RELATIVE':
                    pending.append((parent, address['root']['index'], offset + address['byte_offset'], chain_next, active | {parent}))
                elif address.get('status') == 'GLOBAL_RELATIVE':
                    result.append(dict(origin=dict(kind='GLOBAL_SYMBOL_ADDRESS', symbol=address['root'],
                                                   module_id=parent[1] if address['root'].get('local') else 'external',
                                                   root_offset=offset + address['byte_offset']), calls=chain_next,
                                       reason='LINKER_BINDING_AND_GLOBAL_LIFETIME_NOT_PROVEN'))
                else:
                    result.append(dict(origin=self.opaque_origin(parent, argument['value'], offset), calls=chain_next,
                                       reason='ROOT_SNAPSHOT_INSTANCE_AND_LIFETIME_NOT_PROVEN'))
                if len(result) >= self.paths:
                    overflow = bool(pending) or edge is not incoming[-1]
                    break
        return dict(origins=result[:self.paths], path_limit=self.paths,
                    truncated=overflow or bool(pending), depth_limit=self.depth, complete_caller_coverage=False)

    def analyze(self, queue_evidence):
        """比较来源表达式时仍保留单次共同调用、路径共现与生命周期三个缺口。"""
        records = []
        for pair in queue_evidence['conditional_pairs']:
            producer = self.origins(pair['producer'])
            consumer = self.origins(pair['consumer'])
            payloads = [item for item in pair['producer']['observation'].get('pointer_arguments', []) if item['index'] == 1]
            payload = dict(origins=[], reason='SKB_ARGUMENT_NOT_RECOVERED')
            if payloads:
                address = payloads[0].get('address', {})
                if address.get('status') == 'PARAMETER_RELATIVE':
                    payload = self.origins(pair['producer'], parameter_index=address['root']['index'],
                                           initial_offset=address['byte_offset'])
                else:
                    key = pair['producer']['function_id'], pair['producer']['module_id']
                    payload = dict(origins=[dict(origin=self.opaque_origin(key, payloads[0]['value'], 0),
                                                reason='SKB_SNAPSHOT_INSTANCE_AND_LIFETIME_NOT_PROVEN')])
            common = []
            for left in producer['origins']:
                for right in consumer['origins']:
                    if json.dumps(left['origin'], sort_keys=True) != json.dumps(right['origin'], sort_keys=True):
                        continue
                    common.append(dict(origin=left['origin'], producer_calls=left['calls'], consumer_calls=right['calls'],
                                       relation='SAME_POINTER_EXPRESSION_IF_ONE_COMMON_INVOCATION',
                                       path_cooccurrence_proven=False, allocation_epoch_proven=False))
            records.append(dict(candidate_id=pair['candidate_id'], producer_function=pair['producer']['function'],
                                consumer_function=pair['consumer']['function'], producer=producer, consumer=consumer,
                                producer_skb_origins=payload,
                                consumer_return_to_release=[item for item in queue_evidence['dequeue_release_bindings']
                                    if item['dequeue']['api'] == pair['consumer']['function']],
                                common_origin_expressions=common, runtime_instance_proven=False, result='Unknown',
                                required=['SAME_CONCRETE_COMMON_INVOCATION_OR_CAPTURED_OBJECT_EPOCH',
                                          'PATH_COOCCURRENCE_AND_EVENT_ORDER', 'ROOT_LIFETIME_WITHOUT_ABA_REUSE']))
        return dict(scope='DIRECT_IR_ROOT_PROVENANCE_NOT_CROSS_INVOCATION_INSTANCE_EQUALITY',
                    result='Unknown', infer_context=False, records=records)
